# OpenSSL SSL_SESSION 序列化 (i2d/d2i) ASN.1 结构分析

## 概述

OpenSSL 使用 ASN.1 DER 编码对 `SSL_SESSION` 进行序列化/反序列化。这是 stateless session ticket 的核心 — ticket 中加密的正是 `i2d_SSL_SESSION` 的输出。

**位置**: `ssl/ssl_asn1.c`

## 一、ASN.1 Schema 定义

**位置**: `ssl_asn1.c:17-79`

```c
typedef struct {
    uint32_t version;                         // ASN1_VERSION = 0x0001
    int32_t ssl_version;                      // TLS1_3_VERSION (0x0304) 等
    ASN1_OCTET_STRING *cipher;                // 2字节 cipher suite ID
    ASN1_OCTET_STRING *comp_id;               // 压缩方法 (TLS 1.3 中无用)
    ASN1_OCTET_STRING *master_key;            // PSK 值 (最大 512 字节)
    ASN1_OCTET_STRING *session_id;            // Session ID (最大 32 字节)
    ASN1_OCTET_STRING *key_arg;               // SSLv2 遗留字段
    int64_t time;                             // Session 创建时间 (epoch)
    int64_t timeout;                          // 过期时长 (秒)
    X509 *peer;                               // 对端证书
    ASN1_OCTET_STRING *session_id_context;    // SID 上下文
    int32_t verify_result;                    // X509 验证结果
    ASN1_OCTET_STRING *tlsext_hostname;       // SNI 主机名
    uint64_t tlsext_tick_lifetime_hint;       // Ticket 生命周期提示
    uint32_t tlsext_tick_age_add;             // Obfuscated age 偏移
    ASN1_OCTET_STRING *tlsext_tick;           // 原始 ticket 数据
    ASN1_OCTET_STRING *psk_identity_hint;     // PSK identity hint
    ASN1_OCTET_STRING *psk_identity;          // PSK identity
    ASN1_OCTET_STRING *srp_username;          // SRP 用户名
    uint64_t flags;                           // Session 标志位
    uint32_t max_early_data;                  // 0-RTT 最大字节数
    ASN1_OCTET_STRING *alpn_selected;         // 协商的 ALPN 协议
    uint32_t tlsext_max_fragment_len_mode;    // 最大分片长度模式
    ASN1_OCTET_STRING *ticket_appdata;        // 应用自定义数据
    uint32_t kex_group;                       // 密钥交换组 (如 X25519)
} SSL_SESSION_ASN1;
```

## 二、ASN.1 SEQUENCE 编码结构

```c
ASN1_SEQUENCE(SSL_SESSION_ASN1) = {
    ASN1_EMBED(version, UINT32),                           // 必选: 版本号
    ASN1_EMBED(ssl_version, INT32),                        // 必选: TLS 版本
    ASN1_SIMPLE(cipher, ASN1_OCTET_STRING),                // 必选: Cipher ID
    ASN1_SIMPLE(session_id, ASN1_OCTET_STRING),            // 必选: Session ID
    ASN1_SIMPLE(master_key, ASN1_OCTET_STRING),            // 必选: PSK/Master Key
    ASN1_IMP_OPT(key_arg, ASN1_OCTET_STRING, 0),          // 可选 [0]: 旧字段
    ASN1_EXP_OPT_EMBED(time, ZINT64, 1),                  // 可选 [1]: 创建时间
    ASN1_EXP_OPT_EMBED(timeout, ZINT64, 2),               // 可选 [2]: 超时时间
    ASN1_EXP_OPT(peer, X509, 3),                           // 可选 [3]: 对端证书
    ASN1_EXP_OPT(session_id_context, ASN1_OCTET_STRING, 4),// 可选 [4]: SID 上下文
    ASN1_EXP_OPT_EMBED(verify_result, ZINT32, 5),         // 可选 [5]: 验证结果
    ASN1_EXP_OPT(tlsext_hostname, ASN1_OCTET_STRING, 6),  // 可选 [6]: SNI
    ASN1_EXP_OPT(psk_identity_hint, ASN1_OCTET_STRING, 7),// 可选 [7]: PSK hint
    ASN1_EXP_OPT(psk_identity, ASN1_OCTET_STRING, 8),     // 可选 [8]: PSK identity
    ASN1_EXP_OPT_EMBED(tlsext_tick_lifetime_hint, ZUINT64, 9), // 可选 [9]: lifetime
    ASN1_EXP_OPT(tlsext_tick, ASN1_OCTET_STRING, 10),     // 可选 [10]: ticket
    ASN1_EXP_OPT(comp_id, ASN1_OCTET_STRING, 11),         // 可选 [11]: 压缩ID
    ASN1_EXP_OPT(srp_username, ASN1_OCTET_STRING, 12),    // 可选 [12]: SRP
    ASN1_EXP_OPT_EMBED(flags, ZUINT64, 13),               // 可选 [13]: flags
    ASN1_EXP_OPT_EMBED(tlsext_tick_age_add, ZUINT32, 14), // 可选 [14]: age_add
    ASN1_EXP_OPT_EMBED(max_early_data, ZUINT32, 15),      // 可选 [15]: 0-RTT max
    ASN1_EXP_OPT(alpn_selected, ASN1_OCTET_STRING, 16),   // 可选 [16]: ALPN
    ASN1_EXP_OPT_EMBED(tlsext_max_fragment_len_mode, ZUINT32, 17), // 可选 [17]
    ASN1_EXP_OPT(ticket_appdata, ASN1_OCTET_STRING, 18),  // 可选 [18]: 自定义数据
    ASN1_EXP_OPT_EMBED(kex_group, UINT32, 19)             // 可选 [19]: KEX group
}
```

## 三、DER 编码布局

```
SEQUENCE {
  INTEGER version = 1                              // 4 bytes (UINT32)
  INTEGER ssl_version = 0x0304                     // 4 bytes (INT32)
  OCTET STRING cipher = {0x13, 0x01}              // 2 bytes (TLS_AES_128_GCM_SHA256)
  OCTET STRING session_id = ...                    // 0-32 bytes
  OCTET STRING master_key = ...                    // 32-48 bytes (PSK)
  [0] IMPLICIT OCTET STRING key_arg (可选)
  [1] EXPLICIT INTEGER time (可选)                  // epoch seconds
  [2] EXPLICIT INTEGER timeout (可选)               // 秒
  [3] EXPLICIT X509 peer (可选)                     // 完整证书 DER
  [4] EXPLICIT OCTET STRING sid_ctx (可选)
  [5] EXPLICIT INTEGER verify_result (可选)
  [6] EXPLICIT OCTET STRING hostname (可选)         // SNI
  [7] EXPLICIT OCTET STRING psk_identity_hint (可选)
  [8] EXPLICIT OCTET STRING psk_identity (可选)
  [9] EXPLICIT INTEGER tick_lifetime_hint (可选)
  [10] EXPLICIT OCTET STRING ticket (可选)          // 原始 ticket
  [11] EXPLICIT OCTET STRING comp_id (可选)
  [12] EXPLICIT OCTET STRING srp_username (可选)
  [13] EXPLICIT INTEGER flags (可选)
  [14] EXPLICIT INTEGER tick_age_add (可选)          // obfuscated age offset
  [15] EXPLICIT INTEGER max_early_data (可选)        // 0-RTT max bytes
  [16] EXPLICIT OCTET STRING alpn_selected (可选)    // 如 "h2"
  [17] EXPLICIT INTEGER max_fragment_len_mode (可选)
  [18] EXPLICIT OCTET STRING ticket_appdata (可选)
  [19] EXPLICIT INTEGER kex_group (可选)             // NID
}
```

## 四、i2d_SSL_SESSION — 序列化

**位置**: `ssl_asn1.c:106-208`

### 4.1 流程

```
SSL_SESSION (内存结构)
    │
    ▼
填充 SSL_SESSION_ASN1 临时结构
    │ - cipher → 2字节 ID
    │ - master_key → 原始字节
    │ - time/timeout → int64
    │ - peer → X509* (直接引用)
    │ - 各 ext 字段 → ASN1_OCTET_STRING 包装
    │
    ▼
i2d_SSL_SESSION_ASN1(&as, pp)  // ASN.1 DER 编码
    │
    ▼
DER 字节流 (pp==NULL 时仅返回长度)
```

### 4.2 关键字段映射

```c
// Cipher: 取 2 字节 ID
cipher_data[0] = (l >> 8) & 0xff;
cipher_data[1] = l & 0xff;

// Master Key (PSK):
ssl_session_oinit(&as.master_key, &master_key,
                  in->master_key, in->master_key_length);
// TLS 1.3: master_key = PSK 值 (32/48 bytes)
// TLS 1.2: master_key = 48 bytes pre-master secret

// KEX Group:
as.kex_group = in->kex_group;  // 如 NID_X25519
```

### 4.3 双次编码

在 `construct_stateless_ticket` 中注意到双次编码:
```c
// 第一次: 获取完整编码
i2d_SSL_SESSION(s->session, &p);

// 反序列化得到干净副本 (去除可能的脏指针引用)
sess = d2i_SSL_SESSION(NULL, &const_p, slen_full);

// 第二次: 从干净副本编码 (可能更小)
slen = i2d_SSL_SESSION(sess, NULL);
i2d_SSL_SESSION(sess, &p);
```

**原因**: 第一次编码的 session 可能包含共享指针（如证书链），d2i 后得到独立副本，再次 i2d 确保只包含自有数据。

## 五、d2i_SSL_SESSION — 反序列化

**位置**: `ssl_asn1.c:243-400`

### 5.1 流程

```
DER 字节流
    │
    ▼
d2i_SSL_SESSION_ASN1(NULL, &p, length)  // ASN.1 解码
    │
    ▼
版本检查: as->version == 0x0001
    │
    ▼
TLS 版本检查: ssl_version 合法性
    │
    ▼
Cipher 查找: ssl3_get_cipher_by_id(id)
    │
    ▼
字段复制到 SSL_SESSION:
    │ - session_id (最大 32B)
    │ - master_key (最大 512B)
    │ - time (默认 now)
    │ - timeout (默认 3s)
    │ - peer X509 (所有权转移)
    │ - hostname (OPENSSL_strndup)
    │ - tick_age_add
    │ - max_early_data
    │ - alpn_selected (所有权转移)
    │ - ticket_appdata (所有权转移)
    │
    ▼
SSL_SESSION* (可用于恢复)
```

### 5.2 安全检查

```c
// 版本检查
if (as->version != SSL_SESSION_ASN1_VERSION)  // 必须 == 0x0001
    goto err;

// TLS 版本检查
if ((as->ssl_version >> 8) != SSL3_VERSION_MAJOR    // 0x03xx
    && (as->ssl_version >> 8) != DTLS1_VERSION_MAJOR // 0xFExx
    && as->ssl_version != DTLS1_BAD_VER)
    goto err;

// Cipher 长度
if (as->cipher->length != 2)
    goto err;

// Cipher 必须存在
ret->cipher = ssl3_get_cipher_by_id(id);
if (ret->cipher == NULL)
    goto err;

// 字段长度限制
ssl_session_memcpy(ret->session_id, &len, as->session_id, SSL3_MAX_SSL_SESSION_ID_LENGTH);  // max 32
ssl_session_memcpy(ret->master_key, &len, as->master_key, TLS13_MAX_RESUMPTION_PSK_LENGTH); // max 512
ssl_session_memcpy(ret->sid_ctx, &len, as->session_id_context, SSL_MAX_SID_CTX_LENGTH);
```

### 5.3 默认值处理

```c
// time: 如果为0则用当前时间
if (as->time != 0)
    ret->time = (time_t)as->time;
else
    ret->time = time(NULL);

// timeout: 如果为0则默认3秒
if (as->timeout != 0)
    ret->timeout = (time_t)as->timeout;
else
    ret->timeout = 3;

// 然后重新计算到期时间
ssl_session_calculate_timeout(ret);
```

## 六、Ticket 中实际包含的数据量

### 6.1 TLS 1.3 典型 Session 大小

| 字段 | 典型大小 | 说明 |
|------|----------|------|
| version | 6B | ASN1 INTEGER |
| ssl_version | 6B | 0x0304 |
| cipher | 6B | 2字节 ID + tag/len |
| session_id | 36B | 32字节 + overhead |
| master_key | 38-54B | 32-48字节 PSK |
| time | 12B | int64 |
| timeout | 12B | int64 |
| peer (X509) | 0 或 1000+B | TLS 1.3 服务端通常不存 |
| hostname (SNI) | 20-60B | 域名长度 |
| tick_age_add | 8B | uint32 |
| max_early_data | 8B | uint32 |
| alpn_selected | 8-12B | "h2" / "http/1.1" |
| kex_group | 8B | uint32 |
| **典型总计** | **~200-300B** | 无证书时 |
| **含证书时** | **~1500-3000B** | 包含 peer X509 |

### 6.2 加密后 Ticket 大小

```
ticket_size = key_name(16) + iv(16) + PKCS7_pad(session_der) + hmac(32)
            ≈ 64 + roundup(session_der, 16)
            ≈ 300-400 bytes (无证书)
            ≈ 1600-3100 bytes (含证书)
```

## 七、ticket_appdata — 应用自定义数据

**位置**: ASN.1 tag [18]

```c
// 服务端设置:
SSL_SESSION_set1_ticket_appdata(session, data, len);

// 通过 generate_ticket_cb 回调:
SSL_CTX_set_session_ticket_cb(ctx, gen_cb, dec_cb, arg);
int gen_cb(SSL *s, void *arg) {
    // 可以在此为 session 添加自定义数据
    SSL_SESSION_set1_ticket_appdata(SSL_get_session(s), mydata, mylen);
    return 1;  // 继续
}
```

**用途**: 在 ticket 中嵌入应用状态（如用户 ID、权限标记等），恢复时可直接获取。

## 八、安全性考量

### 8.1 Ticket 中的敏感数据

| 字段 | 敏感度 | 泄露影响 |
|------|--------|----------|
| master_key | 🔴 极高 | PSK 泄露 → 可冒充/解密 |
| session_id | 🟡 中 | 可关联连接 |
| peer (X509) | 🟢 低 | 证书本身是公开的 |
| hostname | 🟡 中 | 泄露目标域名 |
| alpn | 🟢 低 | 协议类型 |
| ticket_appdata | 🔴 取决于应用 | 可能含认证信息 |

### 8.2 为什么先 d2i 再 i2d

```c
// construct_stateless_ticket 中的 "clean copy" 模式:
i2d_SSL_SESSION(s->session, &p);        // 编码原始 session
sess = d2i_SSL_SESSION(NULL, &p, len);  // 反序列化为独立副本
i2d_SSL_SESSION(sess, &p);              // 重新编码
```

**原因**:
1. 原始 `s->session` 可能被多线程共享引用
2. d2i 创建完全独立的 session 对象
3. 第二次 i2d 确保编码结果稳定（不依赖外部指针）
4. 防止 ticket 中包含意外的共享内存引用

### 8.3 长度限制

```c
// slen_full 最大检查:
if (slen_full == 0 || slen_full > 0xFF00) {  // 65280 字节
    goto err;
}
// Ticket 最终受 TLS record layer 16384 字节限制
// 大证书链可能导致 ticket 过大而失败
```

## 九、PEM 格式导出/导入

```c
// 可以将 session 导出为 PEM 格式:
PEM_write_SSL_SESSION(fp, session);
// 输出: -----BEGIN SSL SESSION PARAMETERS-----
//       base64(i2d_SSL_SESSION(...))
//       -----END SSL SESSION PARAMETERS-----

// 导入:
PEM_read_SSL_SESSION(fp, &session, NULL, NULL);
```

**用途**: 调试时导出 session，或通过文件在进程间传递 session。

## 十、与 TLS 1.2 的差异

| 字段 | TLS 1.2 | TLS 1.3 |
|------|---------|---------|
| master_key | 48 字节固定 (pre-master secret) | 32/48 字节 (Hash-length PSK) |
| tick_age_add | 不存在 | 随机 obfuscation 值 |
| max_early_data | 不存在 | 0-RTT 容量 |
| kex_group | 不存在 | 密钥交换组 NID |
| peer X509 | 常包含 | TLS 1.3 服务端通常不存 |
| ticket (ext.tick) | 自身的 ticket (用于 TLS 1.2 恢复) | 通常为空 (PSK 本身就是 ticket 派生) |

## 文件索引

| 功能 | 文件 | 行号 |
|------|------|------|
| SSL_SESSION_ASN1 结构定义 | ssl_asn1.c | 17-47 |
| ASN1_SEQUENCE 编码模板 | ssl_asn1.c | 49-79 |
| i2d_SSL_SESSION (序列化) | ssl_asn1.c | 106-208 |
| d2i_SSL_SESSION (反序列化) | ssl_asn1.c | 243-400 |
| ssl_session_oinit (OCTET_STRING 初始化) | ssl_asn1.c | 87-93 |
| ssl_session_memcpy (带长度检查复制) | ssl_asn1.c | 229-241 |
| SSL_SESSION_ASN1_VERSION = 0x0001 | ssl.h.in | 56 |
| TLS13_MAX_RESUMPTION_PSK_LENGTH = 512 | ssl_local.h | 526 |
| SSL_SESSION.master_key[512] | ssl_local.h | 565 |
| construct_stateless_ticket (调用 i2d) | statem_srvr.c | 3654 |
| tls_decrypt_ticket (调用 d2i) | t1_lib.c | 1933 |
