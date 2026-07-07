# OpenSSL ECDHE/X25519 密钥交换分析

## 概述

密钥交换 (Key Exchange) 是 TLS 握手中最关键的密码操作，双方通过交换临时公钥，各自计算出相同的共享密钥 (Pre-Master Secret / Handshake Secret)。OpenSSL 支持 ECDHE (椭圆曲线 Diffie-Hellman Ephemeral)、X25519/X448、以及 FFDHE。

核心源文件：
| 文件 | 职责 |
|------|------|
| `ssl/s3_lib.c` | `ssl_generate_pkey_group()`, `ssl_derive()`, `ssl_gensecret()` |
| `ssl/statem/extensions_clnt.c` | 客户端 key_share 构造与解析 |
| `ssl/statem/extensions_srvr.c` | 服务端 key_share 解析与构造 |
| `ssl/t1_lib.c` | 支持的 group 列表、group 协商 |
| `ssl/statem/statem_srvr.c` | TLS 1.2 ServerKeyExchange |
| `ssl/statem/statem_clnt.c` | TLS 1.2 ClientKeyExchange |

---

## 1. 支持的密钥交换组

### 默认优先级 (t1_lib.c:195)

```c
static const uint16_t supported_groups_default[] = {
    29,    // X25519           (128-bit security)
    23,    // secp256r1/P-256  (128-bit security)
    30,    // X448             (224-bit security)
    25,    // secp521r1/P-521  (256-bit security)
    24,    // secp384r1/P-384  (192-bit security)
    0x100, // ffdhe2048        (112-bit security)
    0x101, // ffdhe3072        (128-bit security)
    0x102, // ffdhe4096        (152-bit security)
    0x103, // ffdhe6144        (176-bit security)
    0x104, // ffdhe8192        (200-bit security)
};
```

### TLS_GROUP_INFO 结构 (ssl_local.h:815)

```c
typedef struct tls_group_info_st {
    char *tlsname;       // TLS 规范名 (如 "x25519")
    char *realname;      // Provider 名 (如 "X25519")
    char *algorithm;     // EVP 算法名 (如 "X25519", "EC", "DH")
    unsigned int secbits; // 安全位数
    uint16_t group_id;   // TLS group ID
    int mintls, maxtls;  // 支持的 TLS 版本范围
    char is_kem;         // 0=KEX (DH), 1=KEM (混合后量子)
} TLS_GROUP_INFO;
```

### Group 类型对应

| Group | Algorithm | realname | 公钥编码 | 共享密钥长度 |
|-------|-----------|----------|----------|------------|
| X25519 | "X25519" | "X25519" | 32 字节原始点 | 32 字节 |
| X448 | "X448" | "X448" | 56 字节原始点 | 56 字节 |
| P-256 | "EC" | "P-256" | 65 字节 (未压缩) | 32 字节 |
| P-384 | "EC" | "P-384" | 97 字节 (未压缩) | 48 字节 |
| P-521 | "EC" | "P-521" | 133 字节 (未压缩) | 66 字节 |
| ffdhe2048 | "DH" | "ffdhe2048" | 256 字节 | 256 字节 |

---

## 2. TLS 1.3 密钥交换流程

### 2.1 完整交互

```
Client                                Server
  │                                     │
  ├─ ClientHello                        │
  │   └─ key_share: [X25519 pubkey]     │
  │   └─ supported_groups: [X25519, P-256, ...]
  │                                     │
  │                                     ├─ 选择 group
  │                                     ├─ 生成临时密钥对
  │                                     ├─ 计算 shared_secret
  │                                     ├─ 派生 handshake_secret
  │                                     │
  │         ServerHello ────────────────┤
  │   key_share: [X25519 server_pubkey] │
  │                                     │
  ├─ 解析 server key_share              │
  ├─ 计算 shared_secret                 │
  ├─ 派生 handshake_secret              │
  │                                     │
  └─ (双方得到相同的 handshake_secret)   ┘
```

### 2.2 客户端: 生成密钥对并构造 key_share

**入口**: `tls_construct_ctos_key_share()` (extensions_clnt.c:649)

```
tls_construct_ctos_key_share(s, pkt)
│
├─ tls1_get_supported_groups() — 获取配置的 group 列表
│
├─ 选择首选 group:
│   ├─ HRR 后: 使用 s->s3.group_id (服务端指定的)
│   └─ 首次: 遍历 supported_groups, 取第一个 allowed 的
│
└─ add_key_share(s, pkt, curve_id)
    │
    ├─ ssl_generate_pkey_group(s, curve_id) — 生成临时密钥对
    │   │
    │   ├─ ginf = tls1_group_id_lookup(ctx, id)
    │   ├─ pctx = EVP_PKEY_CTX_new_from_name(libctx, ginf->algorithm)
    │   │   // "X25519" / "EC" / "DH"
    │   ├─ EVP_PKEY_keygen_init(pctx)
    │   ├─ EVP_PKEY_CTX_set_group_name(pctx, ginf->realname)
    │   │   // "X25519" / "P-256" / "ffdhe2048"
    │   └─ EVP_PKEY_keygen(pctx, &pkey) ← 底层生成随机私钥 + 计算公钥
    │
    ├─ EVP_PKEY_get1_encoded_public_key(key, &encoded) — 编码公钥
    │   // X25519: 32 字节 | P-256: 04||x||y = 65 字节
    │
    ├─ WPACKET 写入: [group_id(2)] [key_len(2)] [encoded_public_key]
    │
    └─ s->s3.tmp.pkey = key_share_key  // 保存私钥供后续 DH 计算
```

### 2.3 服务端: 解析客户端 key_share 并选择

**入口**: `tls_parse_ctos_key_share()` (extensions_srvr.c:569)

```
tls_parse_ctos_key_share(s, pkt)
│
├─ tls1_get_supported_groups() — 获取服务端偏好列表
├─ tls1_get_peer_groups() — 获取客户端 supported_groups
│
└─ 遍历客户端发送的 key_share entries:
    for each [group_id, encoded_point]:
    │
    ├─ check_in_list(group_id, clntgroups) — 验证在客户端 supported_groups 中
    ├─ check_in_list(group_id, srvrgroups) — 验证服务端支持
    │
    ├─ 找到匹配:
    │   ├─ ssl_generate_param_group(s, group_id) → s->s3.peer_tmp (空壳)
    │   ├─ EVP_PKEY_set1_encoded_public_key(peer_tmp, encoded_pt)
    │   │   // 将客户端公钥加载到 peer_tmp
    │   ├─ s->s3.group_id = group_id
    │   └─ found = 1
    │
    └─ 没有匹配 → 触发 HelloRetryRequest (HRR)
```

### 2.4 服务端: 构造 ServerHello key_share 并计算共享密钥

**入口**: `tls_construct_stoc_key_share()` (extensions_srvr.c:1577)

```
tls_construct_stoc_key_share(s, pkt)
│
├─ ckey = s->s3.peer_tmp  // 客户端公钥
│
├─ skey = ssl_generate_pkey(s, ckey)  // 基于客户端参数生成服务端密钥对
│
├─ EVP_PKEY_get1_encoded_public_key(skey, &encodedPoint) // 编码服务端公钥
│
├─ WPACKET 写入: [group_id(2)] [key_len(2)] [server_pubkey]
│
├─ s->s3.tmp.pkey = skey  // 保存服务端私钥
│
└─ ssl_derive(s, skey, ckey, gensecret=1)  ← 关键: 计算共享密钥
    │
    ├─ EVP_PKEY_derive_init(pctx)         // 初始化 DH 派生
    ├─ EVP_PKEY_derive_set_peer(pctx, pubkey) // 设置对方公钥
    ├─ EVP_PKEY_derive(pctx, NULL, &pmslen)   // 获取输出长度
    ├─ EVP_PKEY_derive(pctx, pms, &pmslen)    // 执行 DH 计算
    │   // X25519: scalar_mult(my_privkey, peer_pubkey) → 32 字节
    │   // P-256:  ECDH_compute_key(peer_pub, my_priv) → 32 字节 x 坐标
    │   // ffdhe:  peer_pub^my_priv mod p → 固定长度
    │
    └─ ssl_gensecret(s, pms, pmslen)  // 派生 TLS 1.3 密钥
        ├─ tls13_generate_secret(early_secret)  // 如果非 resumption
        └─ tls13_generate_handshake_secret(s, pms, pmslen)
            // HKDF-Extract(early_secret, shared_secret) → handshake_secret
```

### 2.5 客户端: 解析 ServerHello key_share 并计算共享密钥

**入口**: `tls_parse_stoc_key_share()` (extensions_clnt.c:1734)

```
tls_parse_stoc_key_share(s, pkt)
│
├─ 验证 group_id == s->s3.group_id (必须与我们发送的匹配)
│
├─ ckey = s->s3.tmp.pkey  // 我们的私钥
│
├─ skey = EVP_PKEY_new()
├─ EVP_PKEY_copy_parameters(skey, ckey)  // 复制曲线参数
├─ EVP_PKEY_set1_encoded_public_key(skey, server_pubkey) // 加载服务端公钥
│
├─ ssl_derive(s, ckey, skey, gensecret=1)  ← 计算共享密钥 (同上)
│
└─ s->s3.peer_tmp = skey  // 保存服务端公钥
```

---

## 3. 底层密码操作

### 3.1 密钥生成: `ssl_generate_pkey_group()` (s3_lib.c:4678)

```c
EVP_PKEY *ssl_generate_pkey_group(SSL *s, uint16_t id) {
    const TLS_GROUP_INFO *ginf = tls1_group_id_lookup(s->ctx, id);

    // 使用 EVP 高层 API, 自动选择 provider 实现
    pctx = EVP_PKEY_CTX_new_from_name(libctx, ginf->algorithm, propq);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_group_name(pctx, ginf->realname);
    EVP_PKEY_keygen(pctx, &pkey);

    return pkey;
}
```

底层实现路径:
- **X25519**: `providers/implementations/keymgmt/ecx_kmgmt.c` → `RAND_priv_bytes(32)` → clamp → scalar_base_mult
- **P-256**: `providers/implementations/keymgmt/ec_kmgmt.c` → `EC_KEY_generate_key()` → 随机标量 k, 计算 kG
- **FFDHE**: `providers/implementations/keymgmt/dh_kmgmt.c` → 随机 x, 计算 g^x mod p

### 3.2 共享密钥计算: `ssl_derive()` (s3_lib.c:4775)

```c
int ssl_derive(SSL *s, EVP_PKEY *privkey, EVP_PKEY *pubkey, int gensecret) {
    pctx = EVP_PKEY_CTX_new_from_pkey(libctx, privkey, propq);

    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_derive_set_peer(pctx, pubkey);  // 设置对方公钥

    // TLS 1.3 DH 需要固定长度输出 (前导零填充)
    if (SSL_IS_TLS13(s) && EVP_PKEY_is_a(privkey, "DH"))
        EVP_PKEY_CTX_set_dh_pad(pctx, 1);

    EVP_PKEY_derive(pctx, pms, &pmslen);     // 执行 ECDH/DH

    if (gensecret)
        ssl_gensecret(s, pms, pmslen);        // TLS 1.3: 派生密钥
    else
        s->s3.tmp.pms = pms;                  // TLS 1.2: 保存 PMS
}
```

### 3.3 各算法的 derive 实现

**X25519** (`providers/implementations/exchange/ecx_exch.c`):
```
shared_secret = X25519(my_private_key[32], peer_public_key[32])
输出: 32 字节
安全检查: shared_secret 全零 → 错误 (low-order point)
```

**ECDHE P-256** (`providers/implementations/exchange/ecdh_exch.c`):
```
point = peer_public_key * my_private_scalar  (椭圆曲线标量乘法)
shared_secret = point.x  (取 x 坐标)
输出: 32 字节 (P-256), 48 字节 (P-384), 66 字节 (P-521)
安全检查: point == infinity → 错误
```

**FFDHE** (`providers/implementations/exchange/dh_exch.c`):
```
shared_secret = peer_public^my_private mod p
输出: 固定为 group 的 p 长度 (TLS 1.3 要求 dh_pad=1)
安全检查: result == 0 || result == 1 → 错误
```

---

## 4. 密钥派生: 从共享密钥到加密密钥

### TLS 1.3 密钥调度 (Key Schedule)

```
                     0 (PSK 或全零)
                       │
                       v
PSK ──► HKDF-Extract ──► early_secret
                       │
                       v
             Derive-Secret(., "derived", "")
                       │
                       v
ECDHE ──► HKDF-Extract ──► handshake_secret  ◄── ssl_gensecret() 输出
shared_secret          │
                       v
             Derive-Secret(., "derived", "")
                       │
                       v
  0 ───► HKDF-Extract ──► master_secret
```

`ssl_gensecret()` 在 TLS 1.3 中的操作:
```c
int ssl_gensecret(SSL *s, unsigned char *pms, size_t pmslen) {
    if (SSL_IS_TLS13(s)) {
        if (!s->hit)  // 非 resumption
            tls13_generate_secret(s, md, NULL, NULL, 0, &s->early_secret);
            // HKDF-Extract(salt=0, IKM=0) → early_secret

        tls13_generate_handshake_secret(s, pms, pmslen);
        // derived = Derive-Secret(early_secret, "derived", "")
        // handshake_secret = HKDF-Extract(derived, pms)
    } else {
        ssl_generate_master_secret(s, pms, pmslen, 0);
        // TLS 1.2: PRF(pms, "master secret", client_random + server_random)
    }
}
```

### TLS 1.2 Master Secret

```
master_secret = PRF(pre_master_secret,
                    "master secret",
                    ClientHello.random + ServerHello.random)[0..47]
```

---

## 5. TLS 1.2 ECDHE 流程 (对比)

### 5.1 ServerKeyExchange (statem_srvr.c:2512)

```
服务端:
├─ curve_id = tls1_shared_group(s, -2)  // 选择双方都支持的曲线
├─ ssl_generate_pkey_group(s, curve_id)  // 生成临时 ECDHE 密钥对
├─ EVP_PKEY_get1_encoded_public_key()    // 编码公钥
├─ 构造 ServerKeyExchange 消息:
│   [ECParameters: curve_type(1) + named_curve(2)]
│   [ECPoint: point_len(1) + uncompressed_point]
└─ 用服务端长期密钥签名上述参数
```

### 5.2 ClientKeyExchange (statem_clnt.c:2960)

```
客户端:
├─ 解析 ServerKeyExchange, 验证签名
├─ ssl_generate_pkey(s, skey)  // 基于服务端参数生成客户端密钥对
├─ ssl_derive(s, ckey, skey, gensecret=0)  // 计算共享密钥 → pms
├─ 编码客户端公钥, 发送 ClientKeyExchange
└─ ssl_generate_master_secret(s, pms, pmslen)  // PMS → Master Secret
```

### 5.3 TLS 1.2 vs TLS 1.3 密钥交换对比

| 特性 | TLS 1.2 ECDHE | TLS 1.3 key_share |
|------|---------------|-------------------|
| 消息 | ServerKeyExchange + ClientKeyExchange | key_share 扩展 (in Hello) |
| 时机 | 握手中间阶段 | 在 Hello 消息中 (减少 RTT) |
| 认证 | 参数需要服务端签名 | 无需签名 (整个 Handshake 有 Finished 保护) |
| 协商 | 服务端选择, 客户端只能接受 | 客户端预发送, 不匹配则 HRR |
| 前向安全 | 临时密钥对实现 | 临时密钥对实现 |
| 密钥用途 | 计算 PMS → Master Secret | 计算 shared_secret → handshake_secret |

---

## 6. HelloRetryRequest (HRR) 机制

当客户端发送的 key_share 不被服务端接受时:

```
Client                                Server
  │                                     │
  ├─ CH: key_share=[X25519]             │
  │                                     │
  │   服务端只支持 P-256                │
  │                                     │
  │         HelloRetryRequest ─────────┤
  │   key_share: selected_group=P-256   │
  │                                     │
  ├─ 收到 HRR                           │
  ├─ EVP_PKEY_free(s->s3.tmp.pkey)      │
  ├─ s->s3.group_id = P-256             │
  │                                     │
  ├─ CH (retry): key_share=[P-256]      │
  │                                     │
  │         ServerHello ───────────────┤
  │   key_share: [P-256 server_pubkey]  │
  └─────────────────────────────────────┘
```

客户端处理 (extensions_clnt.c:1754):
```c
if (context & SSL_EXT_TLS1_3_HELLO_RETRY_REQUEST) {
    // HRR 中的 key_share 只有 group_id, 没有公钥数据
    if (group_id == s->s3.group_id)
        → error (不能要求同一个 group)
    // 验证新 group 在我们的 supported_groups 中
    s->s3.group_id = group_id;
    EVP_PKEY_free(s->s3.tmp.pkey);
    s->s3.tmp.pkey = NULL;  // 下次 CH 时重新生成
}
```

---

## 7. Group 选择策略

### 服务端选择逻辑 (tls_parse_ctos_key_share):

```
1. 获取服务端偏好列表 (srvrgroups)
2. 获取客户端 supported_groups (clntgroups)
3. 遍历客户端实际发送的 key_share entries:
   for each entry:
     a. 验证 group_id 在客户端 supported_groups 中 (防篡改)
     b. 检查 group_id 在服务端偏好列表中 (且安全级别满足)
     c. 第一个满足条件的 → 选中
4. 如果没有 key_share 匹配但 supported_groups 有交集 → HRR
5. 如果完全无交集 → handshake_failure
```

### 安全级别检查:
```c
tls_group_allowed(s, group_id, SSL_SECOP_CURVE_SUPPORTED)
// 检查:
// - group 的 secbits >= security_level 要求
// - group 的 TLS 版本范围包含当前版本
// - group 未被显式禁用
```

---

## 8. 公钥编码格式

### X25519/X448 (RFC 7748)
```
raw bytes, 固定长度
X25519: 32 字节 (little-endian)
X448:   56 字节 (little-endian)
无前缀, 无格式标记
```

### NIST 曲线 (未压缩点, SEC 1)
```
[0x04] [x 坐标, big-endian] [y 坐标, big-endian]
P-256: 1 + 32 + 32 = 65 字节
P-384: 1 + 48 + 48 = 97 字节
P-521: 1 + 66 + 66 = 133 字节
```

### FFDHE (RFC 7919)
```
公钥 = g^x mod p
编码为 big-endian 整数, 长度 = len(p)
ffdhe2048: 256 字节
ffdhe4096: 512 字节
```

---

## 9. 安全性保证

### 前向保密 (Forward Secrecy)
- 每次连接生成新的临时密钥对 (`EVP_PKEY_keygen`)
- 握手完成后私钥清除 (`EVP_PKEY_free(s->s3.tmp.pkey)`)
- 即使长期密钥泄露, 历史会话无法解密

### 共享密钥验证
- **X25519**: 检查结果非全零 (防 low-order point 攻击)
- **ECDH**: 检查结果点非无穷远
- **DH**: 检查结果 ≠ 0 且 ≠ 1, TLS 1.3 要求固定长度 (dh_pad)

### Group 安全性
- 安全级别配置阻止使用弱 group
- 默认 X25519 优先 (性能最佳 + 常量时间实现)
- FFDHE 使用 RFC 7919 标准参数 (避免 backdoor'd primes)
