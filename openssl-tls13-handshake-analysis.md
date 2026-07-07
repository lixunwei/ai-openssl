# OpenSSL TLS 1.3 握手状态机与核心函数分析

## 1. 双层状态机架构

OpenSSL 的握手使用**两层嵌套状态机**：

### 1.1 消息流状态机 (Message Flow State Machine)

顶层控制读写交替：

```
MSG_FLOW_UNINITED / MSG_FLOW_FINISHED
       |
       +----------+
       v          |
MSG_FLOW_WRITING <---> MSG_FLOW_READING
       |
       v
MSG_FLOW_FINISHED → [SUCCESS]
```

**核心入口**: `state_machine()` (statem.c:313)
- `ossl_statem_connect(s)` → `state_machine(s, 0)` (客户端)
- `ossl_statem_accept(s)` → `state_machine(s, 1)` (服务端)

### 1.2 握手状态机 (Handshake State Machine)

内层跟踪具体握手阶段，由 `hand_state` (类型 `OSSL_HANDSHAKE_STATE`) 表示。

#### 读子状态机 (read_state_machine, statem.c:546):
```
READ_STATE_HEADER ←---+←-------------+
       |              |              |
       v              |              |
READ_STATE_BODY ------+→ READ_STATE_POST_PROCESS
       |                             |
       +-----------------------------+
       v
[SUB_STATE_FINISHED]
```

#### 写子状态机 (write_state_machine, statem.c:764):
```
WRITE_STATE_TRANSITION -----→ [SUB_STATE_FINISHED]
       |
       v
WRITE_STATE_PRE_WORK ------→ [SUB_STATE_END_HANDSHAKE]
       |
       v
WRITE_STATE_SEND
       |
       v
WRITE_STATE_POST_WORK
       |
       +→ 回到 WRITE_STATE_TRANSITION
```

---

## 2. 状态机核心结构体

```c
// statem.h
struct ossl_statem_st {
    MSG_FLOW_STATE state;           // 顶层: UNINITED/READING/WRITING/FINISHED/ERROR
    WRITE_STATE write_state;        // 写子状态
    WORK_STATE write_state_work;    // 写阶段工作状态
    READ_STATE read_state;          // 读子状态
    WORK_STATE read_state_work;     // 读阶段工作状态
    OSSL_HANDSHAKE_STATE hand_state; // 握手进度 (TLS_ST_*)
    OSSL_HANDSHAKE_STATE request_state;
    int in_init;                    // 是否在初始化/握手中
    int in_handshake;               // 嵌套计数
    unsigned int no_cert_verify;    // 跳过 CertificateVerify?
    ENC_WRITE_STATES enc_write_state;  // 加密写状态
    ENC_READ_STATES enc_read_state;    // 加密读状态
};
```

---

## 3. TLS 1.3 完整握手 — 状态转换图

### 3.1 客户端视角

```
[写] TLS_ST_CW_CLNT_HELLO ← ClientHello 构造发送
         |
         | (等待服务器响应)
         v
[读] TLS_ST_CR_SRVR_HELLO ← 处理 ServerHello
         |
         v
[读] TLS_ST_CR_ENCRYPTED_EXTENSIONS ← 处理 EncryptedExtensions
         |
         +--→ (session resumption: hit=1) → TLS_ST_CR_FINISHED
         |
         +--→ (full handshake) ↓
         v
[读] TLS_ST_CR_CERT_REQ (可选) ← CertificateRequest
         |
         v
[读] TLS_ST_CR_CERT ← 处理服务器 Certificate
         |
         v
[读] TLS_ST_CR_CERT_VRFY ← 处理 CertificateVerify
         |
         v
[读] TLS_ST_CR_FINISHED ← 处理服务器 Finished
         |
    (此时切换到写模式)
         |
         v
[写] TLS_ST_CW_CHANGE (middlebox compat, 可选)
         |
         v
[写] TLS_ST_CW_CERT (如果服务器请求了客户端证书)
         |
         v
[写] TLS_ST_CW_CERT_VRFY (非空证书时)
         |
         v
[写] TLS_ST_CW_FINISHED ← 构造发送客户端 Finished
         |
         v
     TLS_ST_OK ← 握手完成
         |
    (post-handshake)
         |
[读] TLS_ST_CR_SESSION_TICKET ← NewSessionTicket
[读] TLS_ST_CR_KEY_UPDATE ← KeyUpdate
```

### 3.2 服务端视角

```
[读] TLS_ST_SR_CLNT_HELLO ← 处理 ClientHello
         |
         v
[写] TLS_ST_SW_SRVR_HELLO ← 构造 ServerHello
         |
         +--→ (HRR needed) → TLS_ST_SW_CHANGE → TLS_ST_EARLY_DATA → 等待新 ClientHello
         |
         v
[写] TLS_ST_SW_CHANGE (middlebox compat, 可选)
         |
         v
[写] TLS_ST_SW_ENCRYPTED_EXTENSIONS ← 构造 EncryptedExtensions
         |
         +--→ (session resumption: hit=1) → TLS_ST_SW_FINISHED
         |
         +--→ (需要客户端证书) → TLS_ST_SW_CERT_REQ → TLS_ST_SW_CERT
         |
         v
[写] TLS_ST_SW_CERT ← 构造服务器 Certificate
         |
         v
[写] TLS_ST_SW_CERT_VRFY ← 构造 CertificateVerify
         |
         v
[写] TLS_ST_SW_FINISHED ← 构造服务器 Finished
         |
         v
     TLS_ST_EARLY_DATA (等待客户端消息)
         |
[读] TLS_ST_SR_END_OF_EARLY_DATA (如果有 early data)
         |
[读] TLS_ST_SR_CERT (如果请求了客户端证书)
         |
[读] TLS_ST_SR_CERT_VRFY
         |
[读] TLS_ST_SR_FINISHED ← 处理客户端 Finished
         |
         v
[写] TLS_ST_SW_SESSION_TICKET ← 发送 NewSessionTicket
         |
         v
     TLS_ST_OK ← 握手完成
```

---

## 4. Hello Retry Request (HRR) 流程

当服务器需要客户端更换密钥共享组时：

```
Client                              Server
  |                                   |
  | ClientHello (key_share: X25519)   |
  |---------------------------------->|
  |                                   | (需要 P-256)
  | ServerHello (HRR, group: P-256)   |
  |<----------------------------------|
  |                                   |
  | ClientHello (key_share: P-256)    |
  |---------------------------------->|
  |                                   |
  | ServerHello (正常继续...)          |
  |<----------------------------------|
```

**HRR 检测**: ServerHello 的 random 字段 == `hrrrandom[]` (SHA-256 of "HelloRetryRequest")

**状态转换**:
- 服务端: `TLS_ST_SR_CLNT_HELLO` → `TLS_ST_SW_SRVR_HELLO` → `hello_retry_request = SSL_HRR_PENDING` → `TLS_ST_EARLY_DATA` (等待新 CH)
- 客户端: `TLS_ST_CR_SRVR_HELLO` (检测到 HRR) → `TLS_ST_CW_CHANGE` → `TLS_ST_CW_CLNT_HELLO` (重发)

---

## 5. 密钥派生体系 (Key Schedule)

### 5.1 三阶段密钥推导 (tls13_enc.c)

```
                   PSK (或 0)
                      |
                      v
          HKDF-Extract = Early Secret
                      |
              Derive-Secret(., "derived", "")
                      |
                      v
                   (EC)DHE
                      |
                      v
          HKDF-Extract = Handshake Secret
                      |
              Derive-Secret(., "derived", "")
                      |
                      v
                   0 (无输入)
                      |
                      v
          HKDF-Extract = Master Secret
```

### 5.2 核心函数调用链

```c
// 阶段 1: Early Secret
tls13_generate_secret(s, md, NULL/*prev*/, psk, psklen, s->early_secret)
    → HKDF-Extract(salt=NULL, IKM=psk)

// 阶段 2: Handshake Secret
tls13_generate_handshake_secret(s, ecdhe_secret, ecdhe_len)
    → tls13_generate_secret(s, md, s->early_secret, ecdhe, len, s->handshake_secret)
    → HKDF-Extract(salt=Derive-Secret(early,"derived",""), IKM=ecdhe)

// 阶段 3: Master Secret
tls13_generate_master_secret(s, out, s->handshake_secret, prevlen, &secret_size)
    → tls13_generate_secret(s, md, handshake_secret, NULL, 0, out)
    → HKDF-Extract(salt=Derive-Secret(hs,"derived",""), IKM=0)
```

### 5.3 Traffic Secret 派生

从各阶段密钥派生出 traffic secrets：

| Label | 用途 | 来源密钥 |
|-------|------|----------|
| `"c e traffic"` | 客户端 Early Data 加密 | Early Secret |
| `"c hs traffic"` | 客户端握手加密 | Handshake Secret |
| `"s hs traffic"` | 服务端握手加密 | Handshake Secret |
| `"c ap traffic"` | 客户端应用数据加密 | Master Secret |
| `"s ap traffic"` | 服务端应用数据加密 | Master Secret |
| `"exp master"` | Exporter 密钥导出 | Master Secret |
| `"res master"` | Resumption 主密钥 | Master Secret |
| `"e exp master"` | Early Exporter | Early Secret |

### 5.4 从 Secret 到实际密钥 (derive_secret_key_and_iv)

```c
// tls13_enc.c:329
derive_secret_key_and_iv(s, sending, md, cipher, insecret, hash, label, ...)
{
    // 1. 派生 traffic secret
    tls13_hkdf_expand(s, md, insecret, label, labellen, hash, hashlen, secret, ...)
    
    // 2. 从 traffic secret 派生 key 和 iv
    tls13_derive_key(s, md, secret, key, keylen)     // HKDF-Expand-Label(secret, "key", "", keylen)
    tls13_derive_iv(s, md, secret, iv, ivlen)        // HKDF-Expand-Label(secret, "iv", "", ivlen)
    
    // 3. 初始化 AEAD 密码上下文
    EVP_CipherInit_ex(ciph_ctx, ciph, NULL, NULL, NULL, sending)
    EVP_CIPHER_CTX_ctrl(ciph_ctx, EVP_CTRL_AEAD_SET_IVLEN, ivlen, NULL)
    EVP_CipherInit_ex(ciph_ctx, NULL, NULL, key, NULL, -1)
}
```

---

## 6. 密码状态切换 (tls13_change_cipher_state)

**核心函数**: `tls13_change_cipher_state()` (tls13_enc.c:399)

### 切换时机 (which 参数组合):

| 阶段 | which 标志 | 触发位置 |
|------|-----------|---------|
| Client Early Write | `SSL3_CC_WRITE | SSL3_CC_CLIENT | SSL3_CC_EARLY` | 发送 ClientHello 后 |
| Server Handshake Read | `SSL3_CC_READ | SSL3_CC_CLIENT | SSL3_CC_HANDSHAKE` | 处理 ServerHello 后 |
| Server Handshake Write | `SSL3_CC_WRITE | SSL3_CC_SERVER | SSL3_CC_HANDSHAKE` | 发送 ServerHello 后 |
| Client Handshake Write | `SSL3_CC_WRITE | SSL3_CC_CLIENT | SSL3_CC_HANDSHAKE` | 处理 server Finished 后 |
| Client Application Read | `SSL3_CC_READ | SSL3_CC_SERVER | SSL3_CC_APPLICATION` | 处理 server Finished 后 |
| Server Application Read | `SSL3_CC_READ | SSL3_CC_CLIENT | SSL3_CC_APPLICATION` | 处理 client Finished 后 |
| Client Application Write | `SSL3_CC_WRITE | SSL3_CC_CLIENT | SSL3_CC_APPLICATION` | 发送 client Finished 后 |
| Server Application Write | `SSL3_CC_WRITE | SSL3_CC_SERVER | SSL3_CC_APPLICATION` | 发送 server Finished 后 |

### 切换时保存的哈希值:
- `s->handshake_traffic_hash`: 在切换 server handshake write 时保存（用于后续 client handshake）
- `s->server_finished_hash`: 在切换 server application write 时保存（用于 client application traffic）
- `s->resumption_master_secret`: 在切换 client application 时计算

---

## 7. 核心函数详解

### 7.1 HKDF-Expand-Label (tls13_hkdf_expand)

```c
// tls13_enc.c:34
int tls13_hkdf_expand(SSL *s, const EVP_MD *md,
                      const unsigned char *secret,   // PRK
                      const unsigned char *label,    // 如 "key", "iv", "c hs traffic"
                      size_t labellen,
                      const unsigned char *data,     // 通常是 handshake hash
                      size_t datalen,
                      unsigned char *out, size_t outlen, int fatal)
```
- 使用 EVP_KDF (TLS1_3_KDF provider)
- 前缀固定为 `"tls13 "`
- Mode: `EVP_PKEY_HKDEF_MODE_EXPAND_ONLY`

### 7.2 tls13_generate_secret

```c
// tls13_enc.c:159
int tls13_generate_secret(SSL *s, const EVP_MD *md,
                          const unsigned char *prevsecret,  // salt (上一阶段 derived)
                          const unsigned char *insecret,    // IKM (PSK / ECDHE / 0)
                          size_t insecretlen,
                          unsigned char *outsecret)
```
- Mode: `EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY`
- 如果 `prevsecret != NULL`，先做 Derive-Secret(prev, "derived", "") 得到 salt
- 核心公式: `outsecret = HKDF-Extract(salt, insecret)`

### 7.3 tls13_setup_key_block

```c
// tls13_enc.c:308
int tls13_setup_key_block(SSL *s)
```
- 确定协商的密码套件对应的 EVP_CIPHER 和 EVP_MD
- 存入 `s->s3.tmp.new_sym_enc` 和 `s->s3.tmp.new_hash`

### 7.4 tls13_final_finish_mac

```c
// tls13_enc.c:257
size_t tls13_final_finish_mac(SSL *s, const char *str, size_t slen,
                              unsigned char *out)
```
- 计算 Finished 消息的 MAC
- `finished_key = HKDF-Expand-Label(base_key, "finished", "", hash_len)`
- `verify_data = HMAC(finished_key, Transcript-Hash(messages))`

---

## 8. 状态机函数分发表

### 读消息分发 (statem_clnt.c / statem_srvr.c):

| 函数 | 作用 |
|------|------|
| `ossl_statem_client13_read_transition()` | 验证收到的消息类型是否合法，推进 hand_state |
| `ossl_statem_client_process_message()` | 实际处理消息内容 |
| `ossl_statem_client_max_message_size()` | 返回当前状态下允许的最大消息长度 |
| `ossl_statem_client_post_process_message()` | 消息后处理 (如 CCS 后的操作) |

### 写消息分发:

| 函数 | 作用 |
|------|------|
| `ossl_statem_client13_write_transition()` | 决定下一条要发的消息 |
| `ossl_statem_client_pre_work()` | 发送前准备 (如切换密码状态) |
| `ossl_statem_client_construct_message()` | 返回消息构造函数指针 |
| `ossl_statem_client_post_work()` | 发送后工作 (如刷新 BIO) |

### 关键消息处理函数 (服务端):

| 状态 | 处理函数 (statem_srvr.c) |
|------|--------------------------|
| `TLS_ST_SR_CLNT_HELLO` | `tls_process_client_hello()` (L1375) |
| `TLS_ST_SW_SRVR_HELLO` | `tls_construct_server_hello()` (L2301) |
| `TLS_ST_SW_ENCRYPTED_EXTENSIONS` | `tls_construct_encrypted_extensions()` |
| `TLS_ST_SW_CERT` | `tls_construct_server_certificate()` |
| `TLS_ST_SW_CERT_VRFY` | `tls_construct_cert_verify()` |
| `TLS_ST_SW_FINISHED` | `tls_construct_finished()` |

### 关键消息处理函数 (客户端):

| 状态 | 处理函数 (statem_clnt.c) |
|------|--------------------------|
| `TLS_ST_CW_CLNT_HELLO` | `tls_construct_client_hello()` |
| `TLS_ST_CR_SRVR_HELLO` | `tls_process_server_hello()` |
| `TLS_ST_CR_ENCRYPTED_EXTENSIONS` | `tls_process_encrypted_extensions()` |
| `TLS_ST_CR_CERT` | `tls_process_server_certificate()` |
| `TLS_ST_CR_CERT_VRFY` | `tls_process_cert_verify()` |
| `TLS_ST_CR_FINISHED` | `tls_process_finished()` |

---

## 9. 扩展处理 (extensions.c)

TLS 1.3 扩展在 `ssl/statem/extensions.c` 中注册为表驱动：

```c
// 每个扩展的定义结构
{
    TLSEXT_TYPE_key_share,           // 扩展类型码
    SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_SERVER_HELLO | ...,  // 允许出现的上下文
    init_key_share,                  // 初始化
    tls_parse_ctos_key_share,        // 服务端解析 ClientHello 中的扩展
    tls_parse_stoc_key_share,        // 客户端解析 ServerHello 中的扩展
    tls_construct_stoc_key_share,    // 服务端构造到 ServerHello
    tls_construct_ctos_key_share,    // 客户端构造到 ClientHello
    final_key_share                  // 最终检查
}
```

### TLS 1.3 关键扩展:
- `supported_versions`: 版本协商 (取代 ClientHello.legacy_version)
- `key_share`: ECDHE 公钥交换
- `pre_shared_key`: PSK 标识和 binder
- `signature_algorithms`: 签名算法列表
- `early_data`: 0-RTT 指示

---

## 10. 完整握手时序 (Full Handshake, 无 Early Data)

```
Client                                          Server
  |                                               |
  | [WRITE_STATE_SEND] ClientHello                |
  |  + supported_versions: TLS 1.3               |
  |  + key_share: X25519 public key              |
  |  + signature_algorithms                       |
  |  + psk_key_exchange_modes                     |
  |---------------------------------------------->|
  |                                               | [READ] tls_process_client_hello()
  |                                               |  → 选择密码套件
  |                                               |  → 选择密钥交换组
  |                                               |  → tls13_generate_secret(early)
  |                                               |
  |                         ServerHello [WRITE]   |
  |  + supported_versions: TLS 1.3               |
  |  + key_share: X25519 server public key       |
  |<----------------------------------------------|
  |                                               | → tls13_change_cipher_state(SERVER|WRITE|HS)
  | [切换读密码状态]                               |
  | tls13_change_cipher_state(SERVER|READ|HS)     |
  |                                               |
  |            {EncryptedExtensions} [WRITE]       |
  |<----------------------------------------------|
  |                                               |
  |            {CertificateRequest*} [WRITE]      |
  |<----------------------------------------------|
  |                                               |
  |            {Certificate} [WRITE]              |
  |<----------------------------------------------|
  |                                               |
  |            {CertificateVerify} [WRITE]        |
  |<----------------------------------------------|
  |                                               |
  |            {Finished} [WRITE]                  |
  |<----------------------------------------------|
  |                                               | → tls13_change_cipher_state(SERVER|WRITE|APP)
  |                                               |
  | [处理 server Finished]                         |
  | → tls13_generate_master_secret()              |
  | → tls13_change_cipher_state(CLIENT|WRITE|HS)  |
  |                                               |
  |  {Certificate*}  [WRITE]                      |
  |---------------------------------------------->|
  |                                               |
  |  {CertificateVerify*}  [WRITE]                |
  |---------------------------------------------->|
  |                                               |
  |  {Finished}  [WRITE]                          |
  |---------------------------------------------->|
  | → tls13_change_cipher_state(CLIENT|WRITE|APP) | → tls13_change_cipher_state(CLIENT|READ|APP)
  |                                               |
  |  ========= Application Data =========         |
  |<=====================================>        |
  |                                               |
  |            [NewSessionTicket]                  |
  |<----------------------------------------------|
```

`{}` = 加密的握手消息, `*` = 可选

---

## 11. 关键源文件索引

| 文件 | 行数 | 职责 |
|------|------|------|
| `ssl/statem/statem.c` | 979 | 顶层状态机: state_machine(), read/write_state_machine() |
| `ssl/statem/statem.h` | 157 | 状态机结构体和枚举定义 |
| `ssl/statem/statem_local.h` | 425 | 内部函数声明、消息长度限制 |
| `ssl/statem/statem_clnt.c` | 3775 | 客户端状态转换 + 消息构造/处理 |
| `ssl/statem/statem_srvr.c` | 4097 | 服务端状态转换 + 消息构造/处理 |
| `ssl/statem/statem_lib.c` | 2408 | 公共库: tls_setup_handshake(), tls_finish_handshake() |
| `ssl/statem/extensions.c` | 1703 | 扩展注册表 + 分发逻辑 |
| `ssl/statem/extensions_clnt.c` | 1978 | 客户端扩展构造/解析 |
| `ssl/statem/extensions_srvr.c` | 1906 | 服务端扩展构造/解析 |
| `ssl/tls13_enc.c` | ~750 | TLS 1.3 密钥派生: HKDF, change_cipher_state |
| `include/openssl/ssl.h.in` | - | OSSL_HANDSHAKE_STATE 枚举 (L988-1041) |

---

## 12. Middlebox Compatibility Mode

TLS 1.3 为兼容中间设备引入了"假 CCS"：

- 条件: `(s->options & SSL_OP_ENABLE_MIDDLEBOX_COMPAT) != 0`
- **客户端**: 在 ClientHello 后 (或 HRR 后) 发送 CCS
- **服务端**: 在 ServerHello 后发送 CCS
- CCS 消息内容与 TLS 1.2 相同 (单字节 0x01)
- **不影响密钥状态** — 纯粹为通过中间设备检测
- 状态: `TLS_ST_CW_CHANGE` / `TLS_ST_SW_CHANGE`

---

## 13. Post-Handshake 消息

TLS 1.3 支持握手完成后的消息交换（状态 TLS_ST_OK）：

| 消息 | 方向 | 状态 |
|------|------|------|
| NewSessionTicket | S→C | `TLS_ST_SW_SESSION_TICKET` / `TLS_ST_CR_SESSION_TICKET` |
| KeyUpdate | 双向 | `TLS_ST_SW_KEY_UPDATE` / `TLS_ST_CW_KEY_UPDATE` |
| Post-Handshake Auth | S→C→S | `TLS_ST_SW_CERT_REQ` → `TLS_ST_SR_CERT` → `TLS_ST_SR_FINISHED` |

Post-Handshake Auth 条件:
- 客户端在 ClientHello 中发送了 `post_handshake_auth` 扩展
- 服务端发送 CertificateRequest，`s->post_handshake_auth = SSL_PHA_REQUESTED`
- 客户端需要 `tls13_restore_handshake_digest_for_pha()` 恢复摘要上下文
