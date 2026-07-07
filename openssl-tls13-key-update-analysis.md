# OpenSSL TLS 1.3 Key Update 密钥轮换机制分析

## 概述

TLS 1.3 引入 **KeyUpdate** 握手消息，允许通信双方在应用数据阶段更新加密密钥。这是 TLS 1.3 独有的功能（TLS 1.2 通过 renegotiation 实现类似目的）。

**核心公式**:
```
application_traffic_secret_N+1 = HKDF-Expand-Label(
    application_traffic_secret_N, "traffic upd", "", Hash.length)
```

## 一、KeyUpdate 消息格式

```
struct {
    KeyUpdateRequest request_update;  // 1 字节
} KeyUpdate;

enum {
    update_not_requested(0),  // 仅通知我方已更新
    update_requested(1),      // 请求对方也更新
} KeyUpdateRequest;
```

## 二、API 接口

### 2.1 发起 Key Update

**位置**: `ssl_lib.c:2249-2274`

```c
int SSL_key_update(SSL *s, int updatetype) {
    // 前置检查:
    if (!SSL_IS_TLS13(s))       return 0;  // 仅 TLS 1.3
    if (!SSL_is_init_finished(s)) return 0; // 握手必须完成
    if (RECORD_LAYER_write_pending(&s->rlayer)) return 0; // 无待发送数据

    ossl_statem_set_in_init(s, 1);  // 重新进入状态机
    s->key_update = updatetype;      // 设置更新类型
    return 1;
}

// updatetype 可选值:
// SSL_KEY_UPDATE_NOT_REQUESTED — 仅更新自己的发送密钥
// SSL_KEY_UPDATE_REQUESTED     — 更新自己 + 请求对方也更新
```

### 2.2 查询状态

```c
int SSL_get_key_update_type(const SSL *s) {
    return s->key_update;  // SSL_KEY_UPDATE_NONE / NOT_REQUESTED / REQUESTED
}
```

## 三、密钥更新核心: tls13_update_key

**位置**: `tls13_enc.c:742-790`

```c
int tls13_update_key(SSL *s, int sending) {
    static const unsigned char application_traffic[] = "traffic upd";
    const EVP_MD *md = ssl_handshake_md(s);
    size_t hashlen = EVP_MD_get_size(md);
    unsigned char key[EVP_MAX_KEY_LENGTH];
    unsigned char *insecret, *iv;
    unsigned char secret[EVP_MAX_MD_SIZE];
    EVP_CIPHER_CTX *ciph_ctx;

    // 1. 确定要更新哪个方向的密钥
    if (s->server == sending)
        insecret = s->server_app_traffic_secret;  // 服务端发送密钥
    else
        insecret = s->client_app_traffic_secret;  // 客户端发送密钥

    // 2. 选择对应的 IV 和加密上下文
    if (sending) {
        s->statem.enc_write_state = ENC_WRITE_STATE_INVALID;
        iv = s->write_iv;
        ciph_ctx = s->enc_write_ctx;
        RECORD_LAYER_reset_write_sequence(&s->rlayer);  // ← 序列号归零
    } else {
        iv = s->read_iv;
        ciph_ctx = s->enc_read_ctx;
        RECORD_LAYER_reset_read_sequence(&s->rlayer);   // ← 序列号归零
    }

    // 3. 派生新密钥
    derive_secret_key_and_iv(s, sending, md, s->s3.tmp.new_sym_enc,
                             insecret, NULL, "traffic upd", 11,
                             secret, key, iv, ciph_ctx);

    // 4. 更新存储的 traffic_secret
    memcpy(insecret, secret, hashlen);  // secret_N → secret_N+1

    s->statem.enc_write_state = ENC_WRITE_STATE_VALID;
    return 1;
}
```

### 3.1 derive_secret_key_and_iv 详解

**位置**: `tls13_enc.c:329-397`

```
输入: insecret (当前 traffic_secret_N)
输出: secret (新 traffic_secret_N+1), key, iv

步骤:
1. secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", hashlen)
2. key = HKDF-Expand-Label(secret_N+1, "key", "", keylen)
3. iv  = HKDF-Expand-Label(secret_N+1, "iv", "", ivlen)
4. EVP_CipherInit_ex(ciph_ctx, cipher, key) — 重新初始化加密引擎
```

### 3.2 序列号重置

```c
// rec_layer_s3.c:101-108
void RECORD_LAYER_reset_read_sequence(RECORD_LAYER *rl) {
    memset(rl->read_sequence, 0, sizeof(rl->read_sequence));  // 8 字节归零
}
void RECORD_LAYER_reset_write_sequence(RECORD_LAYER *rl) {
    memset(rl->write_sequence, 0, sizeof(rl->write_sequence)); // 8 字节归零
}
```

**关键**: Key Update 后序列号从 0 重新开始，这是 TLS 1.3 AEAD nonce 构造所必需的。

## 四、状态机流程

### 4.1 发起方 (主动 Key Update)

```
TLS_ST_OK
    │ s->key_update != NONE
    ▼
TLS_ST_CW_KEY_UPDATE (或 TLS_ST_SW_KEY_UPDATE)
    │ tls_construct_key_update(): 发送 KeyUpdate 消息
    │ statem_flush(): 确保发出
    │ tls13_update_key(s, 1): 更新发送密钥 ← 消息发出后才更新!
    ▼
TLS_ST_OK (返回正常)
```

### 4.2 接收方 (被动 Key Update)

```
TLS_ST_OK
    │ 收到 SSL3_MT_KEY_UPDATE 消息
    ▼
TLS_ST_CR_KEY_UPDATE (或 TLS_ST_SR_KEY_UPDATE)
    │ tls_process_key_update():
    │   1. 检查消息在 record 边界
    │   2. 解析 updatetype
    │   3. 如果 REQUESTED: 设置 s->key_update = NOT_REQUESTED (触发回复)
    │   4. tls13_update_key(s, 0): 更新接收密钥
    ▼
TLS_ST_OK
    │ 如果需要回复 (s->key_update != NONE):
    ▼
TLS_ST_CW_KEY_UPDATE → 发送回复 → tls13_update_key(s, 1)
    ▼
TLS_ST_OK
```

### 4.3 Record 边界要求

```c
// statem_lib.c:659
if (RECORD_LAYER_processed_read_pending(&s->rlayer)) {
    SSLfatal(s, SSL_AD_UNEXPECTED_MESSAGE, SSL_R_NOT_ON_RECORD_BOUNDARY);
    return MSG_PROCESS_ERROR;
}
```

**含义**: KeyUpdate 消息必须是所在 record 的最后一条消息，不能与其他握手消息合并在同一个 record 中。这确保密钥切换的边界清晰。

### 4.4 防无限循环

```c
// statem_lib.c:685-686
if (updatetype == SSL_KEY_UPDATE_REQUESTED)
    s->key_update = SSL_KEY_UPDATE_NOT_REQUESTED;  // 回复时不再请求!
```

**设计**: 收到 `update_requested` 后，回复 `update_not_requested`，避免双方无限互相请求。

## 五、密钥演进图示

```
初始握手完成:
  client_app_traffic_secret_0 = Derive-Secret(master_secret, "c ap traffic", Hash)
  server_app_traffic_secret_0 = Derive-Secret(master_secret, "s ap traffic", Hash)

Client 发起 Key Update:
  ┌─ Client ──────────────────────────────────────────────────────────┐
  │ 发送: KeyUpdate(update_requested)    [用 secret_0 加密]           │
  │ 更新: client_app_traffic_secret_1 = Expand(secret_0, "traffic upd")│
  │ 后续发送用 secret_1 加密                                          │
  └───────────────────────────────────────────────────────────────────┘

  ┌─ Server ──────────────────────────────────────────────────────────┐
  │ 收到 KeyUpdate: 更新 client 接收密钥 → secret_1                    │
  │ 因为 requested: 发送 KeyUpdate(update_not_requested)              │
  │ 更新: server_app_traffic_secret_1 = Expand(secret_0, "traffic upd")│
  └───────────────────────────────────────────────────────────────────┘

  ┌─ Client ──────────────────────────────────────────────────────────┐
  │ 收到 Server 的 KeyUpdate: 更新 server 接收密钥 → secret_1         │
  │ update_not_requested → 不需要再回复                                │
  └───────────────────────────────────────────────────────────────────┘

最终状态:
  client_app_traffic_secret_1 (双方同步)
  server_app_traffic_secret_1 (双方同步)
  两个方向的序列号均从 0 重新开始
```

## 六、发送/接收密钥异步更新

**关键理解**: 发送密钥和接收密钥是 **独立更新** 的。

```
时间线:
  Client                                      Server
  ══════════════════════════════════════════════════════
  发送用 client_secret_0                      接收用 client_secret_0
  接收用 server_secret_0                      发送用 server_secret_0
        │                                          │
        │── KeyUpdate(requested) ──────────────>│
        │   [密文: client_secret_0]                │
        │                                          │
  更新发送: client_secret_1              更新接收: client_secret_1
        │                                          │
        │   ← 仍用 server_secret_0 接收            │── KeyUpdate(not_req) ──>
        │                                          │   更新发送: server_secret_1
        │                                          │
  更新接收: server_secret_1                         │
        │                                          │
  ══════════════════════════════════════════════════════
  全部完成: 双方都是 _1
```

**窗口期**: 在对方还没更新之前，存在一个短暂的 "混合密钥" 状态。OpenSSL 的处理：
- 发送方: 消息 flush 后立即更新发送密钥
- 接收方: 收到 KeyUpdate 消息后立即更新接收密钥

## 七、AEAD Nonce 与序列号

TLS 1.3 的 AEAD nonce 构造:
```
nonce = write_iv XOR sequence_number (左对齐, sequence_number 前补零到 iv 长度)
```

Key Update 后:
- 新 IV 由新 secret 派生
- 序列号归零
- 因此 nonce 空间完全刷新，不会与旧密钥的 nonce 冲突

**安全性**: 即使应用发送大量数据导致序列号增长，Key Update 可以重置，避免 nonce 重用。

## 八、触发时机与安全建议

### 8.1 何时应该 Key Update

| 场景 | 原因 |
|------|------|
| 发送 2^24 条记录后 | 防止 AES-GCM nonce 空间耗尽风险 |
| 长连接定期轮换 | 限制单个密钥保护的数据量 |
| 怀疑密钥泄露 | 切换到新密钥 (前向安全) |
| 应用层策略要求 | 合规性需求 |

### 8.2 序列号限制

```
TLS 1.3 序列号: 8 字节 (uint64)
理论最大: 2^64 条记录 (实际不可能用完)
但 AES-GCM 安全性: 建议 < 2^32 次使用同一密钥
```

### 8.3 应用示例

```c
// 应用层主动发起:
SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED);  // 请求双方都更新
// 然后继续正常 SSL_write/SSL_read
// OpenSSL 会在下次写入时自动发送 KeyUpdate 消息

// 或者只更新自己:
SSL_key_update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED);
```

## 九、与 TLS 1.2 Renegotiation 的对比

| 特性 | TLS 1.2 Renegotiation | TLS 1.3 Key Update |
|------|----------------------|-------------------|
| 机制 | 完整新握手 (含证书交换) | 单条消息 + 密钥派生 |
| 开销 | 高 (多次网络往返 + 密码运算) | 极低 (1 个 HKDF + 消息) |
| 证书重验证 | 可以 | 不可以 (用 PHA) |
| 前向安全 | 取决于新握手 | ✅ 旧密钥无法推出新密钥 |
| 安全漏洞 | 前缀攻击 (CVE-2009-3555) | 无已知漏洞 |
| 协议中断 | 可能导致应用层混乱 | 对应用完全透明 |

## 十、前向安全性分析

```
secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", hashlen)
```

**单向性**: 知道 `secret_N+1` 无法反推 `secret_N`（HKDF 的 PRF 属性）。

**影响**:
- 攻击者获取 `secret_N` → 可解密第 N 代之前的所有流量
- 执行 Key Update 后 → 第 N+1 代起的流量安全（即使 secret_N 泄露）
- 但: 如果攻击者持续监控并获得任意 secret_N，则 secret_N+1 也可被计算

**结论**: Key Update 提供的是 "断点式" 前向安全 — 密钥泄露后立即 Key Update 可以保护后续通信。

## 文件索引

| 功能 | 文件 | 行号 |
|------|------|------|
| SSL_key_update API | ssl_lib.c | 2249-2274 |
| SSL_get_key_update_type | ssl_lib.c | 2277 |
| tls13_update_key (核心) | tls13_enc.c | 742-790 |
| derive_secret_key_and_iv | tls13_enc.c | 329-397 |
| tls_construct_key_update | statem_lib.c | 640-648 |
| tls_process_key_update | statem_lib.c | 651-694 |
| 服务端 post-construct (update sending) | statem_srvr.c | 976-983 |
| 客户端 post-construct (update sending) | statem_clnt.c | 861-868 |
| 客户端状态转换 | statem_clnt.c | 474-489 |
| 客户端消息类型检测 | statem_clnt.c | 165-167 |
| RECORD_LAYER_reset_*_sequence | rec_layer_s3.c | 101-108 |
| s->key_update 字段定义 | ssl_local.h | 1721-1722 |
