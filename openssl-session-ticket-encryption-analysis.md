# OpenSSL NewSessionTicket 加密/解密与 STEK 轮换深度分析

## 概述

TLS 1.3 的 Stateless Session Ticket 是一个 **自包含的加密 session** — 服务端将完整 SSL_SESSION 序列化后用 AES-256-CBC 加密、HMAC-SHA256 认证，发给客户端。下次连接时客户端原封不动返回，服务端解密即恢复。

**STEK (Session Ticket Encryption Key)** 是这套机制的核心密钥，其轮换策略直接关系安全性。

## 一、STEK 密钥结构

### 1.1 存储位置

**位置**: `ssl_local.h:779-785, 1035`

```c
#define TLSEXT_KEYNAME_LENGTH  16   // key name 长度
#define TLSEXT_TICK_KEY_LENGTH 32   // HMAC/AES key 长度

typedef struct ssl_ctx_ext_secure_st {
    unsigned char tick_hmac_key[32];  // HMAC-SHA256 完整性密钥
    unsigned char tick_aes_key[32];   // AES-256-CBC 加密密钥
} SSL_CTX_EXT_SECURE;

// SSL_CTX.ext 中:
struct {
    unsigned char tick_key_name[16];  // 密钥标识 (明文放在 ticket 前)
    SSL_CTX_EXT_SECURE *secure;       // 加密密钥 (secure heap 分配)
};
```

### 1.2 密钥组成 (总共 80 字节)

```
┌──────────────────┬──────────────────┬──────────────────┐
│  key_name (16B)  │ tick_hmac_key(32B)│ tick_aes_key(32B)│
├──────────────────┼──────────────────┼──────────────────┤
│  密钥标识符      │ HMAC-SHA256 key  │ AES-256-CBC key  │
│  明文传输        │ 认证密钥         │ 加密密钥         │
└──────────────────┴──────────────────┴──────────────────┘
```

### 1.3 初始化

**位置**: `ssl_lib.c:3287-3294`

```c
// SSL_CTX_new() 中自动随机生成:
RAND_bytes_ex(libctx, ret->ext.tick_key_name, 16, 0);      // 公开标识
RAND_priv_bytes_ex(libctx, ret->ext.secure->tick_hmac_key, 32, 0);  // 私钥 (secure heap)
RAND_priv_bytes_ex(libctx, ret->ext.secure->tick_aes_key, 32, 0);   // 私钥 (secure heap)
```

注意: 使用 `RAND_priv_bytes_ex` 而非 `RAND_bytes_ex`，密钥存储在 secure heap 中，防止 swap/core dump 泄露。

## 二、Ticket 加密 (construct_stateless_ticket)

**位置**: `statem_srvr.c:3654-3838`

### 2.1 完整流程

```
┌─ NewSessionTicket 构造 ────────────────────────────────────┐
│                                                             │
│  1. i2d_SSL_SESSION(session) → senc (DER 编码的 session)    │
│  2. 选择加密参数:                                           │
│     ├─ 有回调: ticket_key_evp_cb(enc=1) → key_name, iv, ctx│
│     └─ 无回调: 使用默认 STEK + 随机 IV                      │
│  3. 组装 ticket:                                            │
│     [key_name(16)] [iv(16)] [AES-256-CBC(senc)] [HMAC(32)]  │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 默认加密路径 (无回调)

```c
// statem_srvr.c:3766-3791
EVP_CIPHER *cipher = EVP_CIPHER_fetch(s->ctx->libctx, "AES-256-CBC", ...);

iv_len = EVP_CIPHER_get_iv_length(cipher);  // 16 bytes
RAND_bytes_ex(s->ctx->libctx, iv, iv_len, 0);   // 随机 IV

EVP_EncryptInit_ex(ctx, cipher, NULL,
                   tctx->ext.secure->tick_aes_key, iv);      // AES-256-CBC 初始化

ssl_hmac_init(hctx, tctx->ext.secure->tick_hmac_key, 32, "SHA256");  // HMAC 初始化

memcpy(key_name, tctx->ext.tick_key_name, 16);  // 复制 key name
```

### 2.3 Ticket 二进制格式

```
┌────────────────────────────────────────────────────────┐
│  NewSessionTicket.ticket 字段内容:                       │
├────────────┬──────┬─────────────────────┬──────────────┤
│ key_name   │  IV  │  Encrypted Session  │ HMAC-SHA256  │
│  16 bytes  │ 16B  │  可变长度 (CBC 对齐)│  32 bytes    │
├────────────┼──────┼─────────────────────┼──────────────┤
│ 明文       │ 明文 │ AES-256-CBC 密文    │ 认证标签     │
└────────────┴──────┴─────────────────────┴──────────────┘
         │                    │                    │
         │                    │                    │
         ▼                    ▼                    ▼
    识别用哪个STEK     i2d_SSL_SESSION       HMAC(key_name+iv+密文)
```

### 2.4 HMAC 覆盖范围

```c
// statem_srvr.c:3814-3818
ssl_hmac_update(hctx, (unsigned char *)s->init_buf->data + macoffset,
                macendoffset - macoffset);
// HMAC 输入 = key_name + IV + 加密后的 session data
// 即: HMAC 覆盖 ticket 中除自身外的所有内容
```

### 2.5 Session 序列化内容

```c
i2d_SSL_SESSION(s->session, &p);  // ASN.1 DER 编码
```

包含:
- `master_key` (PSK 值)
- `cipher` (密码套件)
- `time` / `timeout`
- `ext.tick_age_add`
- `ext.max_early_data`
- `ext.alpn_selected`
- 证书链 (如果有)
- 其他 session 属性

## 三、Ticket 解密 (tls_decrypt_ticket)

**位置**: `t1_lib.c:1776-2010`

### 3.1 完整流程

```
┌─ Ticket 解密 ──────────────────────────────────────────────┐
│                                                             │
│  1. 长度检查: eticklen >= KEYNAME_LEN + IV_LEN              │
│  2. 密钥选择:                                               │
│     ├─ 有回调: ticket_key_evp_cb(enc=0, key_name, iv)       │
│     │   → 回调设置 cipher ctx + hmac ctx                    │
│     │   → rv=2: 需要 renew ticket (密钥即将过期)            │
│     └─ 无回调: memcmp(key_name) 匹配默认 STEK               │
│  3. HMAC 验证: 计算 HMAC → CRYPTO_memcmp 对比尾部           │
│  4. AES 解密: EVP_DecryptUpdate + EVP_DecryptFinal          │
│  5. 反序列化: d2i_SSL_SESSION → 得到 SSL_SESSION            │
│  6. 回调通知: decrypt_ticket_cb (可选后处理)                 │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 Key Name 匹配

```c
// t1_lib.c:1862-1867
if (memcmp(etick, tctx->ext.tick_key_name, TLSEXT_KEYNAME_LENGTH) != 0) {
    ret = SSL_TICKET_NO_DECRYPT;  // key name 不匹配 → 无法解密
    goto end;
}
```

**作用**: 当服务端轮换了 STEK，旧 ticket 的 key_name 与当前 STEK 不匹配，直接快速失败，无需尝试解密。

### 3.3 验证顺序 (先 MAC 后解密)

```c
// 先验证 HMAC (Encrypt-then-MAC 模式):
ssl_hmac_update(hctx, etick, eticklen);       // 对 key_name+iv+密文 计算 HMAC
ssl_hmac_final(hctx, tick_hmac, NULL, ...);
if (CRYPTO_memcmp(tick_hmac, etick + eticklen, mlen)) {  // 比较
    ret = SSL_TICKET_NO_DECRYPT;
    goto end;
}

// MAC 通过后才解密:
EVP_DecryptUpdate(ctx, sdec, &slen, p, eticklen);
EVP_DecryptFinal(ctx, sdec + slen, &declen);
```

**安全性**: Encrypt-then-MAC 防止 padding oracle 攻击。

### 3.4 TLS 1.3 自动 Renew

```c
// t1_lib.c:1883-1884
if (SSL_IS_TLS13(s))
    renew_ticket = 1;  // TLS 1.3 总是发新 ticket
```

TLS 1.3 中即使 ticket 解密成功，也总会发新 NewSessionTicket（one-time use 语义）。

### 3.5 返回状态码

| 状态码 | 含义 | 后续动作 |
|--------|------|----------|
| `SSL_TICKET_EMPTY` | 空 ticket | TLS 1.3: fatal error |
| `SSL_TICKET_NO_DECRYPT` | 无法解密 (key_name不匹配/HMAC失败/解密失败) | 跳过此 PSK identity |
| `SSL_TICKET_SUCCESS` | 成功 | 使用恢复的 session |
| `SSL_TICKET_SUCCESS_RENEW` | 成功但需刷新 | 使用 session + 发新 ticket |
| `SSL_TICKET_FATAL_ERR_MALLOC` | 内存错误 | abort 连接 |
| `SSL_TICKET_FATAL_ERR_OTHER` | 其他致命错误 | abort 连接 |

## 四、STEK 轮换机制

### 4.1 默认行为 — 无内置轮换

OpenSSL 默认 **不自动轮换** STEK:
- 在 `SSL_CTX_new()` 时随机生成
- 整个 CTX 生命周期内保持不变
- 进程重启 → 新的随机 STEK (旧 ticket 全部失效)

### 4.2 手动设置/获取 STEK

**位置**: `s3_lib.c:3808-3843`

```c
// 获取当前 STEK (80 字节):
unsigned char keys[80];
SSL_CTX_ctrl(ctx, SSL_CTRL_GET_TLSEXT_TICKET_KEYS, 80, keys);
// keys = [key_name(16) | hmac_key(32) | aes_key(32)]

// 设置新 STEK:
SSL_CTX_ctrl(ctx, SSL_CTRL_SET_TLSEXT_TICKET_KEYS, 80, new_keys);

// 宏封装:
SSL_CTX_get_tlsext_ticket_keys(ctx, keys, 80);
SSL_CTX_set_tlsext_ticket_keys(ctx, keys, 80);
```

**用途**: 多服务器集群共享相同 STEK，确保任一服务器发的 ticket 在其他服务器上也能解密。

### 4.3 回调方式轮换 (推荐)

**位置**: `ssl_local.h:1043-1046`

```c
// 注册回调:
SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, my_ticket_key_cb);

// 回调签名:
int my_ticket_key_cb(SSL *ssl,
                     unsigned char *key_name,  // 16 字节 key 标识
                     unsigned char *iv,         // IV (加密时由回调生成)
                     EVP_CIPHER_CTX *ctx,       // 加密/解密上下文
                     EVP_MAC_CTX *hctx,         // HMAC 上下文
                     int enc)                   // 1=加密(发ticket), 0=解密(收ticket)
```

**回调返回值语义**:

| enc=1 (加密) | enc=0 (解密) | 含义 |
|---|---|---|
| 1 | — | 成功，使用设置的 key |
| 0 | — | 不发 ticket |
| <0 | — | 错误 |
| — | 1 | 成功，使用当前 key |
| — | 2 | 成功，但 key 即将过期，需 renew |
| — | 0 | 找不到对应 key |
| — | <0 | 错误 |

### 4.4 典型轮换实现模式

```c
// 维护多个 STEK (当前 + 历史):
struct ticket_key {
    unsigned char key_name[16];
    unsigned char hmac_key[32];
    unsigned char aes_key[32];
    time_t created;
};

#define MAX_KEYS 3  // 当前 + 2个历史
static struct ticket_key keys[MAX_KEYS];
static int current_key = 0;

int ticket_key_callback(SSL *ssl, unsigned char *name, unsigned char *iv,
                        EVP_CIPHER_CTX *ctx, EVP_MAC_CTX *hctx, int enc) {
    if (enc) {
        // 加密: 使用最新的 key
        memcpy(name, keys[current_key].key_name, 16);
        RAND_bytes(iv, 16);
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL,
                           keys[current_key].aes_key, iv);
        EVP_MAC_init(hctx, keys[current_key].hmac_key, 32, ...);
        return 1;
    } else {
        // 解密: 遍历所有 key，用 key_name 匹配
        for (int i = 0; i < MAX_KEYS; i++) {
            if (memcmp(name, keys[i].key_name, 16) == 0) {
                EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL,
                                   keys[i].aes_key, iv);
                EVP_MAC_init(hctx, keys[i].hmac_key, 32, ...);
                // 如果是旧 key，返回 2 触发 renew
                return (i == current_key) ? 1 : 2;
            }
        }
        return 0;  // 未找到
    }
}
```

### 4.5 轮换时间建议

| 策略 | 轮换频率 | key_name 保留时间 | 说明 |
|------|----------|-------------------|------|
| 高安全 | 1 小时 | 当前 + 过去2小时 | 前向安全窗口小 |
| 标准 | 12-24 小时 | 当前 + 过去48小时 | 常见生产配置 |
| 简单 | 不轮换 | 进程生命周期 | 仅适用于测试 |

## 五、decrypt_ticket_cb — 解密后回调

**位置**: `t1_lib.c:1975-2010`

```c
// 注册:
SSL_CTX_set_session_ticket_cb(ctx, NULL, decrypt_cb, NULL);

// 调用时机: ticket 解密完成后 (无论成功失败)
int decrypt_cb(SSL *s, SSL_SESSION *sess, const unsigned char *keyname,
               size_t keyname_len, SSL_TICKET_STATUS status, void *arg) {
    // status 包含解密结果
    // 返回值控制最终行为:
    //   SSL_TICKET_RETURN_ABORT: 终止连接
    //   SSL_TICKET_RETURN_IGNORE: 忽略 ticket，全新握手
    //   SSL_TICKET_RETURN_IGNORE_RENEW: 忽略但发新 ticket
    //   SSL_TICKET_RETURN_USE: 使用恢复的 session
    //   SSL_TICKET_RETURN_USE_RENEW: 使用且发新 ticket
}
```

**用途**: 应用层可以在此做额外验证（如检查 ticket 中的自定义数据、强制过期等）。

## 六、安全性分析

### 6.1 STEK 泄露影响

| STEK 组件泄露 | 影响 |
|---|---|
| key_name | 无影响（本身是明文传输的） |
| tick_hmac_key | 可伪造 ticket HMAC（但无法解密内容） |
| tick_aes_key | 可解密所有该 key 期间的 ticket → **获得所有 PSK** |
| hmac + aes 都泄露 | 可伪造任意 ticket → **冒充任何客户端** |

### 6.2 前向安全性

```
STEK 泄露 → 解密 ticket → 获得 PSK → 解密 early_secret
                                     → 如果 PSK+DHE: 仍需 DHE 私钥
                                     → 如果 PSK-only: 可解密全部流量 ⚠️
```

**PSK+DHE 模式下**:
- STEK 泄露 → 仅暴露 PSK
- 每次连接的 ECDHE 密钥独立 → 历史流量仍安全（除了 0-RTT 部分）

**PSK-only 模式下**:
- STEK 泄露 → 可解密该 ticket 对应的所有连接

### 6.3 Encrypt-then-MAC 安全

- AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)
- 先加密再 HMAC → 防 padding oracle
- HMAC 覆盖 key_name + IV + 密文 → 防篡改

### 6.4 为什么不用 AEAD (如 AES-GCM)?

OpenSSL 默认用 CBC+HMAC 而非 GCM，原因:
1. 历史兼容性 (RFC 5077 时代的设计)
2. CBC+HMAC 的 Encrypt-then-MAC 安全性等价于 AEAD
3. 通过 ticket_key_evp_cb 回调，应用可自选 AEAD 算法

## 七、多服务器集群同步方案

### 7.1 问题

默认每个进程/服务器独立生成 STEK → 服务器 A 发的 ticket 在服务器 B 上无法解密。

### 7.2 方案对比

| 方案 | 实现 | 优缺点 |
|------|------|--------|
| 共享密钥文件 | 周期性生成 STEK → 分发到所有节点 | 简单；需安全传输通道 |
| Ticket Key 回调 + Redis | 回调中查 Redis 获取 key | 动态；依赖外部存储 |
| 固定负载均衡 (sticky session) | 同一客户端始终到同一服务器 | 最简单；牺牲负载均衡能力 |
| 不用 stateless ticket | `SSL_OP_NO_TICKET` + 共享 session cache | 内存开销大；需分布式缓存 |

### 7.3 共享 STEK 示例

```c
// 从外部密钥管理系统加载:
unsigned char shared_keys[80];
load_from_key_vault(shared_keys);  // key_name(16) + hmac(32) + aes(32)
SSL_CTX_set_tlsext_ticket_keys(ctx, shared_keys, 80);
OPENSSL_cleanse(shared_keys, 80);
```

## 八、create_ticket_prequel — Ticket 头部

**位置**: `statem_srvr.c` (在 construct_stateless/stateful_ticket 之前调用)

NewSessionTicket 消息格式 (TLS 1.3):
```
struct {
    uint32 ticket_lifetime;      // 最大 604800 (7天)
    uint32 ticket_age_add;       // 随机 obfuscation 值
    opaque ticket_nonce<0..255>; // 递增 nonce (派生 PSK)
    opaque ticket<1..2^16-1>;   // ticket 内容 (加密的 session 或 session_id)
    Extension extensions<0..2^16-2>;  // 可选: early_data 等
} NewSessionTicket;
```

## 九、完整加密/解密时序

```
[Ticket 加密 — 服务端发 NewSessionTicket]

1. i2d_SSL_SESSION(session) → DER 编码 (明文 session 数据)
2. 选择 STEK:
   ├─ 回调: ticket_key_evp_cb(enc=1) 设置 key_name, iv, cipher, hmac
   └─ 默认: 随机 IV + ctx->ext.secure->{tick_aes_key, tick_hmac_key}
3. AES-256-CBC 加密: EVP_EncryptUpdate(session_der) → ciphertext
4. HMAC-SHA256: HMAC(key_name || iv || ciphertext) → mac
5. 组装: ticket = key_name(16) || iv(16) || ciphertext || mac(32)
6. 发送: NewSessionTicket { lifetime, age_add, nonce, ticket }

[Ticket 解密 — 服务端收到 ClientHello.pre_shared_key]

1. 解析 ticket: key_name(16) || iv(16) || ciphertext || mac(32)
2. 密钥选择:
   ├─ 回调: ticket_key_evp_cb(enc=0, key_name, iv)
   │   → 设置 cipher ctx + hmac ctx
   │   → 返回 2 表示需要 renew (旧 key)
   └─ 默认: memcmp(key_name, ctx->ext.tick_key_name) 匹配
            → 不匹配: SSL_TICKET_NO_DECRYPT (STEK 已轮换)
3. HMAC 验证: HMAC(key_name || iv || ciphertext) == mac?
   → 不匹配: SSL_TICKET_NO_DECRYPT
4. AES 解密: EVP_DecryptUpdate(ciphertext) → session_der
5. 反序列化: d2i_SSL_SESSION(session_der) → SSL_SESSION*
6. 后处理: decrypt_ticket_cb (可选)
```

## 文件索引

| 功能 | 文件 | 行号 |
|------|------|------|
| STEK 结构定义 | ssl_local.h | 779-785 |
| STEK 初始化 (SSL_CTX_new) | ssl_lib.c | 3287-3294 |
| Ticket 加密 (stateless) | statem_srvr.c | 3654-3838 |
| Ticket 加密 (stateful) | statem_srvr.c | 3840-3856 |
| tls_construct_new_session_ticket | statem_srvr.c | 3858-3990 |
| Ticket 解密 | t1_lib.c | 1776-2010 |
| SET/GET ticket keys API | s3_lib.c | 3808-3843 |
| ticket_key_evp_cb 定义 | ssl_local.h | 1043-1046 |
| tick_key_name (密钥标识) | ssl_local.h | 1035 |
| TICKET_NONCE_SIZE | ssl_local.h | (查找) |
| i2d_SSL_SESSION (序列化) | ssl/ssl_asn1.c | (ASN.1 编码) |
| d2i_SSL_SESSION (反序列化) | ssl/ssl_asn1.c | (ASN.1 解码) |
