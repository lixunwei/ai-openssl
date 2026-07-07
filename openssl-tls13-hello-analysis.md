# OpenSSL TLS 1.3 ClientHello/ServerHello 构造与版本协商分析

## 1. ClientHello 构造 (tls_construct_client_hello)

**文件**: `ssl/statem/statem_clnt.c:1093`

### 1.1 构造流程

```
tls_construct_client_hello(s, pkt)
  │
  ├─ ssl_set_client_hello_version(s)        // 确定 legacy_version
  │     → s->version = max_version (真实)
  │     → s->client_version = min(max_version, TLS1.2)  // TLS 1.3 时固定 0x0303
  │
  ├─ ssl_fill_hello_random()                 // 32 字节随机数
  │
  ├─ WPACKET_put_bytes_u16(legacy_version)   // 写入 0x0303 (TLS 1.2)
  ├─ WPACKET_memcpy(client_random, 32)       // 写入 Random
  │
  ├─ Session ID (Middlebox Compat):
  │     if (TLS 1.3 && MIDDLEBOX_COMPAT)
  │       → 生成 32 字节随机 session_id      // 假 session_id 欺骗中间设备
  │     else
  │       → sess_id_len = 0                  // 真正的 TLS 1.3 不需要
  │
  ├─ ssl_cipher_list_to_bytes()             // 密码套件列表
  │     → 遍历 SSL_get_ciphers(s)
  │     → 跳过 ssl_cipher_disabled() 的套件
  │     → 添加 SCSV (空重协商信令)
  │     → 可选: TLS_FALLBACK_SCSV
  │
  ├─ Compression:
  │     if (max_ver < TLS 1.3) → 包含压缩方法
  │     else → 仅 NULL (0x00)               // TLS 1.3 禁止压缩
  │
  └─ tls_construct_extensions(SSL_EXT_CLIENT_HELLO)  // 扩展
```

### 1.2 关键设计：legacy_version 字段

```c
// statem_lib.c:2128
int ssl_set_client_hello_version(SSL *s)
{
    ssl_get_min_max_version(s, &ver_min, &ver_max, NULL);
    s->version = ver_max;  // 内部使用真实最高版本
    
    // TLS 1.3 始终在 legacy_version 写 TLS 1.2
    if (!SSL_IS_DTLS(s) && ver_max > TLS1_2_VERSION)
        ver_max = TLS1_2_VERSION;
    
    s->client_version = ver_max;  // 写入报文的版本
}
```

**原因**: RFC 8446 规定 ClientHello.legacy_version 必须为 0x0303 (TLS 1.2)，
真实版本通过 `supported_versions` 扩展传递。这是为了兼容会丢弃高版本号的中间设备。

---

## 2. ClientHello 扩展构造

### 2.1 supported_versions 扩展

**文件**: `ssl/statem/extensions_clnt.c:523`

```c
EXT_RETURN tls_construct_ctos_supported_versions(SSL *s, WPACKET *pkt, ...)
{
    ssl_get_min_max_version(s, &min_version, &max_version, NULL);
    
    if (max_version < TLS1_3_VERSION)
        return EXT_RETURN_NOT_SENT;  // 不支持 TLS 1.3 就不发
    
    // 从高到低列出所有支持的版本
    for (currv = max_version; currv >= min_version; currv--) {
        WPACKET_put_bytes_u16(pkt, currv);  // 0x0304, 0x0303, 0x0302...
    }
}
```

**报文格式**:
```
Extension: supported_versions (0x002b)
  Length: N
  Supported Versions Length: N-1
    TLS 1.3 (0x0304)
    TLS 1.2 (0x0303)
    TLS 1.1 (0x0302)  ← 如果 min_version 允许
```

### 2.2 key_share 扩展

**文件**: `ssl/statem/extensions_clnt.c:649`

```c
EXT_RETURN tls_construct_ctos_key_share(SSL *s, WPACKET *pkt, ...)
{
    tls1_get_supported_groups(s, &pgroups, &num_groups);
    
    // 选择第一个允许的组 (通常是 X25519 或 P-256)
    if (s->s3.group_id != 0)
        curve_id = s->s3.group_id;     // HRR 后使用服务器指定的组
    else {
        for (i = 0; i < num_groups; i++) {
            if (tls_group_allowed(s, pgroups[i], SSL_SECOP_CURVE_SUPPORTED)) {
                curve_id = pgroups[i];
                break;
            }
        }
    }
    
    add_key_share(s, pkt, curve_id);   // 生成密钥对 + 编码公钥
}
```

**add_key_share() 内部**:
```c
static int add_key_share(SSL *s, WPACKET *pkt, unsigned int curve_id)
{
    // 1. 生成临时密钥对
    key_share_key = ssl_generate_pkey_group(s, curve_id);
    
    // 2. 编码公钥点
    encodedlen = EVP_PKEY_get1_encoded_public_key(key_share_key, &encoded_point);
    
    // 3. 写入 KeyShareEntry: group(2) + key_exchange_len(2) + key_exchange
    WPACKET_put_bytes_u16(pkt, curve_id);
    WPACKET_sub_memcpy_u16(pkt, encoded_point, encodedlen);
    
    // 4. 保存私钥供后续 ECDHE 计算
    s->s3.tmp.pkey = key_share_key;
    s->s3.group_id = curve_id;
}
```

**注意**: OpenSSL 当前只发送**一个** key_share (注释: "Make the number of key_shares sent configurable. For now, we just send one")。如果服务器不接受该组，会触发 HRR。

### 2.3 psk_kex_modes 扩展

```c
// extensions_clnt.c:566
EXT_RETURN tls_construct_ctos_psk_kex_modes(...)
{
    int nodhe = s->options & SSL_OP_ALLOW_NO_DHE_KEX;
    
    WPACKET_put_bytes_u8(pkt, TLSEXT_KEX_MODE_KE_DHE);  // psk_dhe_ke (必选)
    if (nodhe)
        WPACKET_put_bytes_u8(pkt, TLSEXT_KEX_MODE_KE);  // psk_ke (可选，无 PFS)
}
```

---

## 3. 密码套件过滤 (ssl_cipher_list_to_bytes)

**文件**: `ssl/statem/statem_clnt.c:3663`

```
ssl_cipher_list_to_bytes(s, SSL_get_ciphers(s), pkt)
  │
  ├─ ssl_set_client_disabled(s)         // 设置禁用掩码
  │
  ├─ for each cipher in cipher_list:
  │     if ssl_cipher_disabled(s, c):   // 检查安全级别、协议版本等
  │       → skip
  │     if c->max_tls < s->s3.tmp.max_ver:
  │       → skip (版本不匹配)
  │     → put_cipher_by_char(c, pkt)    // 写入 2 字节 cipher ID
  │
  ├─ 追加 TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF)
  │
  └─ if (SSL_MODE_SEND_FALLBACK_SCSV):
       → 追加 TLS_FALLBACK_SCSV (0x5600)
```

### TLS 1.3 密码套件

TLS 1.3 套件与密钥交换/认证解耦，只指定 AEAD + Hash：

| 套件名称 | ID | AEAD | Hash |
|---------|----|----|------|
| TLS_AES_128_GCM_SHA256 | 0x1301 | AES-128-GCM | SHA-256 |
| TLS_AES_256_GCM_SHA384 | 0x1302 | AES-256-GCM | SHA-384 |
| TLS_CHACHA20_POLY1305_SHA256 | 0x1303 | ChaCha20-Poly1305 | SHA-256 |
| TLS_AES_128_CCM_SHA256 | 0x1304 | AES-128-CCM | SHA-256 |
| TLS_AES_128_CCM_8_SHA256 | 0x1305 | AES-128-CCM-8 | SHA-256 |

这些套件的 `min_tls = TLS1_3_VERSION, max_tls = TLS1_3_VERSION`。

---

## 4. 服务端版本协商 (ssl_choose_server_version)

**文件**: `ssl/statem/statem_lib.c:1744`

### 算法流程:

```
ssl_choose_server_version(s, clienthello, &dgrd)
  │
  ├─ 检查 supported_versions 扩展是否存在
  │
  ├─ [有 supported_versions] (TLS 1.3 路径):
  │     验证 legacy_version > SSL 3.0
  │     for each version in client's supported_versions (从高到低):
  │       if version > best_vers AND ssl_version_supported(s, version):
  │         best_vers = version
  │         best_method = corresponding method
  │     s->version = best_vers        // 选择双方都支持的最高版本
  │     s->method = best_method
  │     check_for_downgrade(s, best_vers, dgrd)
  │
  └─ [无 supported_versions] (≤ TLS 1.2 路径):
        如果 client_version ≥ TLS 1.3 → 截断为 TLS 1.2
        遍历 version_table 找到双方都支持的最高版本
```

### 关键点:
- **supported_versions 是 TLS 1.3 协商的唯一机制**
- 如果客户端没有 supported_versions，最多只能协商 TLS 1.2
- HRR 后的第二个 ClientHello **必须**包含 supported_versions 且必须协商到 TLS 1.3

---

## 5. 服务端密码套件选择 (ssl3_choose_cipher)

**文件**: `ssl/s3_lib.c:4118`

### 选择策略:

```
ssl3_choose_cipher(s, client_ciphers, server_ciphers)
  │
  ├─ 确定优先级顺序:
  │   if (SUITE_B)           → 服务端优先
  │   if (CIPHER_SERVER_PREFERENCE) → 服务端优先
  │     + if (PRIORITIZE_CHACHA && client[0]==ChaCha)
  │       → ChaCha 套件提升到服务端列表最前
  │   else                   → 客户端优先
  │
  ├─ [TLS 1.3 特殊处理]:
  │   不需要检查 key_exchange/auth 掩码
  │   因为 TLS 1.3 套件与 kex/auth 解耦
  │   可选: prefer_sha256 (PSK 场景)
  │
  └─ for each cipher in priority_list:
       跳过版本不匹配: c->min_tls <= s->version <= c->max_tls
       [TLS ≤ 1.2]: 检查 algorithm_mkey & mask, algorithm_auth & mask
       在 allow_list 中查找: sk_SSL_CIPHER_find(allow, c)
       if found:
         ssl_security(SSL_SECOP_CIPHER_SHARED) → 安全回调检查
         → 返回第一个匹配的套件
```

### ChaCha20 优先级提升:

当 `SSL_OP_PRIORITIZE_CHACHA` 生效且客户端首选 ChaCha20：
- 服务端列表中的所有 ChaCha20 套件被移到最前
- 这是为了在客户端偏好 ChaCha20 时（暗示其 AES 性能较差），服务端配合选择 ChaCha20

---

## 6. ServerHello 构造 (tls_construct_server_hello)

**文件**: `ssl/statem/statem_srvr.c:2301`

### 构造流程:

```
tls_construct_server_hello(s, pkt)
  │
  ├─ version = TLS1_2_VERSION (TLS 1.3 始终写 0x0303)
  │
  ├─ Random (32 字节):
  │   if (HRR_PENDING) → 写入 hrrrandom[] (SHA-256("HelloRetryRequest"))
  │   else             → 写入 s->s3.server_random (真随机)
  │
  ├─ Session ID:
  │   if (TLS 1.3) → 回显客户端发来的 session_id (middlebox compat)
  │   else         → 正常 session ID 逻辑
  │
  ├─ Cipher Suite:
  │   put_cipher_by_char(s->s3.tmp.new_cipher)  // 已选定的套件
  │
  ├─ Compression Method:
  │   if (TLS 1.3) → 0x00 (null, 强制)
  │   else         → 选定的压缩方法
  │
  └─ Extensions:
      if (HRR) → SSL_EXT_TLS1_3_HELLO_RETRY_REQUEST
      elif (TLS 1.3) → SSL_EXT_TLS1_3_SERVER_HELLO
      else → SSL_EXT_TLS1_2_SERVER_HELLO
```

### TLS 1.3 ServerHello 扩展:
- `supported_versions`: 回复 0x0304 (确认 TLS 1.3)
- `key_share`: 服务端 ECDHE 公钥

### HRR 后的特殊处理:
```c
if (s->hello_retry_request == SSL_HRR_PENDING) {
    SSL_SESSION_free(s->session);  // 丢弃旧会话
    s->session = NULL;
    s->hit = 0;
    // 用合成 message_hash 替换 ClientHello1 的摘要
    create_synthetic_message_hash(s, NULL, 0, NULL, 0);
}
```

---

## 7. HRR 检测机制 (客户端)

**文件**: `ssl/statem/statem_clnt.c` (tls_process_server_hello)

客户端通过检查 ServerHello 的 random 字段来区分普通 ServerHello 和 HRR:

```c
// hrrrandom 是固定值: SHA-256("HelloRetryRequest") 的前 32 字节
extern const unsigned char hrrrandom[];

// 客户端判断逻辑:
if (memcmp(server_random, hrrrandom, SSL3_RANDOM_SIZE) == 0) {
    // 这是 HelloRetryRequest
    s->hello_retry_request = SSL_HRR_PENDING;
}
```

---

## 8. Downgrade Protection

**文件**: `ssl/statem/statem_lib.c`

TLS 1.3 提供了降级保护：如果服务器支持 TLS 1.3 但协商了低版本，会在 ServerHello.random 末尾 8 字节中放置哨兵值：

```c
// 降级到 TLS 1.2:
random[24..31] = 0x44 0x4F 0x57 0x4E 0x47 0x52 0x44 0x01  // "DOWNGRD\x01"

// 降级到 TLS 1.1 或更低:
random[24..31] = 0x44 0x4F 0x57 0x4E 0x47 0x52 0x44 0x00  // "DOWNGRD\x00"
```

客户端检测到这些值后应中止握手，防止降级攻击。

---

## 9. 完整 ClientHello 报文结构 (TLS 1.3)

```
HandshakeType: ClientHello (0x01)
Length: ...
  ProtocolVersion: TLS 1.2 (0x0303)          ← legacy_version
  Random: 32 bytes
  Session ID Length: 32                        ← middlebox compat
  Session ID: 32 random bytes
  Cipher Suites Length: ...
  Cipher Suites:
    TLS_AES_256_GCM_SHA384 (0x1302)
    TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    TLS_AES_128_GCM_SHA256 (0x1301)
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xC02C)  ← TLS 1.2 fallback
    ... (更多 TLS 1.2 套件)
    TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF)
  Compression Methods Length: 1
  Compression Methods: null (0x00)
  Extensions Length: ...
  Extensions:
    supported_versions: [0x0304, 0x0303]
    key_share: {group: x25519, key_exchange: 32 bytes}
    signature_algorithms: [ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, ...]
    supported_groups: [x25519, secp256r1, secp384r1, ...]
    psk_key_exchange_modes: [psk_dhe_ke]
    ec_point_formats: [uncompressed]
    server_name: ...
    ... (其他扩展)
    pre_shared_key: ... (如果有 PSK，必须是最后一个扩展)
```

---

## 10. 完整 ServerHello 报文结构 (TLS 1.3)

```
HandshakeType: ServerHello (0x02)
Length: ...
  ProtocolVersion: TLS 1.2 (0x0303)          ← legacy_version (固定)
  Random: 32 bytes                             ← 真随机 (或 hrrrandom 表示 HRR)
  Session ID Length: 32
  Session ID: (回显客户端的 session_id)
  Cipher Suite: TLS_AES_256_GCM_SHA384 (0x1302)
  Compression Method: null (0x00)
  Extensions Length: ...
  Extensions:
    supported_versions: TLS 1.3 (0x0304)       ← 确认协商版本
    key_share: {group: x25519, key_exchange: 32 bytes}  ← 服务端公钥
```

---

## 11. 关键数据结构

### SSL_CIPHER (ssl_local.h)
```c
struct ssl_cipher_st {
    uint32_t valid;
    const char *name;              // "TLS_AES_256_GCM_SHA384"
    const char *stdname;           // IANA 标准名
    uint32_t id;                   // 0x03001302
    uint32_t algorithm_mkey;       // 密钥交换: SSL_kANY (TLS 1.3)
    uint32_t algorithm_auth;       // 认证: SSL_aANY (TLS 1.3)
    uint32_t algorithm_enc;        // 加密: SSL_AES256GCM
    uint32_t algorithm2;           // Hash 算法标志
    int min_tls;                   // TLS1_3_VERSION
    int max_tls;                   // TLS1_3_VERSION
    int min_dtls;                  // 0 (TLS 1.3 套件不支持 DTLS)
    int max_dtls;                  // 0
    int strength_bits;             // 256
};
```

### 版本表 (tls_version_table)
```c
static const version_info tls_version_table[] = {
    {TLS1_3_VERSION, tlsv1_3_client_method, tlsv1_3_server_method},
    {TLS1_2_VERSION, tlsv1_2_client_method, tlsv1_2_server_method},
    {TLS1_1_VERSION, tlsv1_1_client_method, tlsv1_1_server_method},
    {TLS1_VERSION,   tlsv1_client_method,   tlsv1_server_method},
    {SSL3_VERSION,   sslv3_client_method,   sslv3_server_method},
    {0, NULL, NULL}
};
```

---

## 12. 源文件索引

| 文件 | 关键函数 |
|------|---------|
| `ssl/statem/statem_clnt.c:1093` | `tls_construct_client_hello()` — CH 主构造 |
| `ssl/statem/statem_clnt.c:3663` | `ssl_cipher_list_to_bytes()` — 套件列表序列化 |
| `ssl/statem/statem_lib.c:2128` | `ssl_set_client_hello_version()` — legacy_version 设置 |
| `ssl/statem/statem_lib.c:1744` | `ssl_choose_server_version()` — 服务端版本选择 |
| `ssl/s3_lib.c:4118` | `ssl3_choose_cipher()` — 密码套件选择算法 |
| `ssl/statem/statem_srvr.c:2301` | `tls_construct_server_hello()` — SH 主构造 |
| `ssl/statem/extensions_clnt.c:523` | `tls_construct_ctos_supported_versions()` |
| `ssl/statem/extensions_clnt.c:649` | `tls_construct_ctos_key_share()` |
| `ssl/statem/extensions_clnt.c:593` | `add_key_share()` — ECDHE 密钥生成+编码 |
| `ssl/statem/extensions_srvr.c:1557` | `tls_construct_stoc_supported_versions()` |
