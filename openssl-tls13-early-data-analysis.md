# OpenSSL TLS 1.3 Early Data (0-RTT) 完整流程分析

## 概述

TLS 1.3 Early Data (0-RTT) 允许客户端在完成握手前发送应用数据，利用之前会话的 PSK 派生早期密钥。OpenSSL 通过一个独立的 `early_data_state` 状态机控制 0-RTT 的生命周期，与主握手状态机协同工作。

## 1. Early Data 状态机

### 1.1 状态定义 (ssl_local.h:668)

```c
typedef enum {
    SSL_EARLY_DATA_NONE = 0,          // 初始状态
    SSL_EARLY_DATA_CONNECT_RETRY,     // 客户端连接重试(NBIO)
    SSL_EARLY_DATA_CONNECTING,        // 正在发送 ClientHello
    SSL_EARLY_DATA_WRITE_RETRY,       // 写入早期数据重试(NBIO)
    SSL_EARLY_DATA_WRITING,           // 正在写入早期数据
    SSL_EARLY_DATA_WRITE_FLUSH,       // 刷新缓冲区
    SSL_EARLY_DATA_UNAUTH_WRITING,    // 服务端写回未认证客户端
    SSL_EARLY_DATA_FINISHED_WRITING,  // 客户端写入完成
    SSL_EARLY_DATA_ACCEPT_RETRY,      // 服务端接受重试(NBIO)
    SSL_EARLY_DATA_ACCEPTING,         // 正在接受(处理 ClientHello)
    SSL_EARLY_DATA_READ_RETRY,        // 服务端读取重试(NBIO)
    SSL_EARLY_DATA_READING,           // 正在读取早期数据
    SSL_EARLY_DATA_FINISHED_READING   // 服务端读取完成(收到 EndOfEarlyData)
} SSL_EARLY_DATA_STATE;
```

### 1.2 判定结果 (ssl.h.in:1897)

```c
#define SSL_EARLY_DATA_NOT_SENT    0   // 未发送早期数据
#define SSL_EARLY_DATA_REJECTED    1   // 服务端拒绝
#define SSL_EARLY_DATA_ACCEPTED    2   // 服务端接受
```

## 2. 客户端流程

### 2.1 SSL_write_early_data() (ssl_lib.c:2146)

这是客户端发送 0-RTT 数据的唯一入口，实现为状态机驱动：

```
SSL_EARLY_DATA_NONE → 验证前置条件(非服务端, 连接前, 有PSK/session)
  ↓
SSL_EARLY_DATA_CONNECTING → SSL_connect() 发送 ClientHello
  ↓ (NBIO失败 → SSL_EARLY_DATA_CONNECT_RETRY → 重入)
  ↓ (成功)
SSL_EARLY_DATA_WRITING → SSL_write_ex() 实际写入数据
  ↓ (NBIO失败 → SSL_EARLY_DATA_WRITE_RETRY → 重入)
  ↓ (成功)
SSL_EARLY_DATA_WRITE_FLUSH → statem_flush() 刷新缓冲
  ↓ (成功后回到 SSL_EARLY_DATA_WRITE_RETRY 等待下次调用)
```

关键细节：
- **禁用 partial write**：早期数据期间强制禁用 `SSL_MODE_ENABLE_PARTIAL_WRITE`，因为无法跟踪 flush 重试时已写入的字节数
- **服务端写回**：当 `early_data_state` 为 `FINISHED_READING` 或 `READ_RETRY` 时，服务端可通过此函数写回数据（`UNAUTH_WRITING` 状态）

### 2.2 客户端握手状态转换

#### Write Transition (statem_clnt.c:528)

```
TLS_ST_CW_CLNT_HELLO:
  if early_data_state == CONNECTING:
    if middlebox_compat: → TLS_ST_CW_CHANGE (先发 CCS)
    else:                → TLS_ST_EARLY_DATA (直接进入早期数据)

TLS_ST_EARLY_DATA:
  → WRITE_TRAN_FINISHED (暂停写状态机，返回给应用)
```

#### Post-work after ClientHello (statem_clnt.c:739)

```
case TLS_ST_CW_CLNT_HELLO:
  if early_data_state == CONNECTING && max_early_data > 0:
    if !middlebox_compat:
      tls13_change_cipher_state(SSL3_CC_EARLY | CLIENT_WRITE)  // 启用加密
    // middlebox compat 模式下延迟到 CCS 之后

case TLS_ST_CW_CHANGE:  // (middlebox compat 路径)
  if early_data_state == CONNECTING && max_early_data > 0:
    tls13_change_cipher_state(SSL3_CC_EARLY | CLIENT_WRITE)  // CCS 之后启用加密
```

#### 收到 ServerHello 后的流程 (statem_clnt.c:239, 439)

```
TLS_ST_EARLY_DATA:  (read transition)
  接受 ServerHello → TLS_ST_CR_SRVR_HELLO

TLS_ST_CR_FINISHED:  (write transition, 收到服务端 Finished)
  if early_data_state == WRITE_RETRY || FINISHED_WRITING:
    → TLS_ST_PENDING_EARLY_DATA_END  // 等待应用结束早期数据

TLS_ST_PENDING_EARLY_DATA_END:
  if ext.early_data == ACCEPTED:
    → TLS_ST_CW_END_OF_EARLY_DATA  // 发送 EndOfEarlyData 消息
  else:
    → TLS_ST_CW_FINISHED / TLS_ST_CW_CERT  // 跳过，继续正常握手
```

#### Pre-work for PENDING_EARLY_DATA_END (statem_clnt.c:702)

```
case TLS_ST_PENDING_EARLY_DATA_END:
  if early_data_state == FINISHED_WRITING || NONE:
    → WORK_FINISHED_CONTINUE  // 应用已完成写入，继续握手
  else:
    → tls_finish_handshake()  // 暂停，返回控制权给应用
```

这是 0-RTT 的核心协调点：状态机在此"暂停"，让应用继续通过 `SSL_write_early_data()` 写入数据，直到应用调用 `SSL_do_handshake()` 完成。

### 2.3 EndOfEarlyData 构造 (statem_clnt.c:3765)

```c
int tls_construct_end_of_early_data(SSL *s, WPACKET *pkt) {
    // 消息体为空(RFC 8446 规定)
    s->early_data_state = SSL_EARLY_DATA_FINISHED_WRITING;
    return 1;
}
```

Post-work (statem_clnt.c:765): 发送 EndOfEarlyData 后，清除 `enc_write_ctx`（早期数据写密钥失效）。

### 2.4 HRR 处理

收到 HelloRetryRequest 时（statem_clnt.c:1712）：
- 立即释放 `enc_write_ctx`（早期数据密钥作废）
- 早期数据被隐式拒绝（服务端不会在 HRR 后发 early_data 扩展）

## 3. 服务端流程

### 3.1 SSL_read_early_data() (ssl_lib.c:1892)

服务端读取 0-RTT 数据的唯一入口：

```
SSL_EARLY_DATA_NONE → 验证前置条件(必须是服务端, 连接前)
  ↓
SSL_EARLY_DATA_ACCEPTING → SSL_accept() 处理 ClientHello
  ↓ (NBIO失败 → SSL_EARLY_DATA_ACCEPT_RETRY → 重入)
  ↓ (成功)
检查 ext.early_data:
  if ACCEPTED:
    SSL_EARLY_DATA_READING → SSL_read_ex() 读取数据
      ↓ 读到数据 → SSL_READ_EARLY_DATA_SUCCESS
      ↓ 错误且状态没变 → SSL_READ_EARLY_DATA_ERROR (NBIO重试)
      ↓ 状态变为 FINISHED_READING → SSL_READ_EARLY_DATA_FINISH
  if REJECTED:
    → SSL_EARLY_DATA_FINISHED_READING → SSL_READ_EARLY_DATA_FINISH (*readbytes=0)
```

### 3.2 服务端接受/拒绝决策

#### 最终决策点 (extensions.c:1636)

`final_early_data()` 在所有扩展处理完成后调用：

```c
// 拒绝条件（任一为真即拒绝）：
if (s->max_early_data == 0              // 服务端未配置 max_early_data
    || !s->hit                          // 不是会话恢复
    || s->early_data_state != SSL_EARLY_DATA_ACCEPTING  // 应用没调用 read_early_data
    || !s->ext.early_data_ok            // 一致性检查未通过
    || s->hello_retry_request != SSL_HRR_NONE           // 需要 HRR
    || (s->allow_early_data_cb != NULL                  // 自定义回调拒绝
        && !s->allow_early_data_cb(s, s->allow_early_data_cb_data)))
{
    s->ext.early_data = SSL_EARLY_DATA_REJECTED;
} else {
    s->ext.early_data = SSL_EARLY_DATA_ACCEPTED;
    tls13_change_cipher_state(SSL3_CC_EARLY | SERVER_READ);  // 启用解密
}
```

#### 一致性检查 (ext.early_data_ok)

`early_data_ok` 初始为 0，在以下条件下设为 1：

1. **外部 PSK** (extensions_srvr.c:1087): PSK identity index == 0
2. **Session Ticket** (extensions_srvr.c:1152): ticket age 在容忍范围内

被重置为 0 的情况：
- **Cipher suite 不一致** (extensions_srvr.c:1163): 恢复会话的 hash 算法与当前协商不匹配
- **ALPN 不一致** (statem_srvr.c:2138): 当前 ALPN 选择与会话中记录的不同
- **客户端检查** (extensions_clnt.c:1600): 客户端也检查 ALPN 一致性

### 3.3 服务端握手状态转换

#### Write Transition (statem_srvr.c:447)

```
TLS_ST_SW_SRVR_HELLO:
  if HRR_PENDING → TLS_ST_EARLY_DATA  (等待新 ClientHello)
  else → TLS_ST_SW_ENCRYPTED_EXTENSIONS

TLS_ST_SW_FINISHED:
  → TLS_ST_EARLY_DATA  (等待客户端消息)

TLS_ST_EARLY_DATA:
  → WRITE_TRAN_FINISHED  (暂停，等待读取)
```

#### Read Transition (statem_srvr.c:70)

```
TLS_ST_EARLY_DATA:
  if HRR_PENDING:
    接受 ClientHello → TLS_ST_SR_CLNT_HELLO
  elif early_data == ACCEPTED:
    接受 EndOfEarlyData → TLS_ST_SR_END_OF_EARLY_DATA
  else:  (rejected, fall through)
    接受 Certificate/Finished → 正常握手继续
```

#### Post-work for ServerHello (statem_srvr.c:894)

```c
if (SSL_IS_TLS13(s)) {
    // 切换到 handshake 写密钥
    change_cipher_state(SSL3_CC_HANDSHAKE | SERVER_WRITE);

    if (early_data != ACCEPTED) {
        // 未接受早期数据 → 立即切换读密钥
        change_cipher_state(SSL3_CC_HANDSHAKE | SERVER_READ);
    }
    // 接受早期数据时：读密钥已在 final_early_data() 中切换为 early 密钥
    // 暂时允许明文 alerts
    enc_read_state = ENC_READ_STATE_ALLOW_PLAIN_ALERTS;
}
```

### 3.4 处理 EndOfEarlyData (statem_srvr.c:4067)

```c
MSG_PROCESS_RETURN tls_process_end_of_early_data(SSL *s, PACKET *pkt) {
    // 消息体必须为空
    // 必须在记录边界上（因为要切换密钥）
    if (RECORD_LAYER_processed_read_pending(&s->rlayer))
        → SSL_AD_UNEXPECTED_MESSAGE

    s->early_data_state = SSL_EARLY_DATA_FINISHED_READING;
    // 切换读密钥: early → handshake
    change_cipher_state(SSL3_CC_HANDSHAKE | SERVER_READ);
}
```

## 4. 密钥调度

### 4.1 Early Traffic Secret 派生 (tls13_enc.c:473)

```
early_secret (from PSK via HKDF-Extract)
  ↓
  HKDF-Expand-Label(early_secret, "c e traffic", Hash(ClientHello), hash_len)
  ↓
client_early_traffic_secret → key + iv (用于加密早期数据)
```

同时派生：
```
HKDF-Expand-Label(early_secret, "e exp master", Hash(ClientHello), hash_len)
  ↓
early_exporter_master_secret
```

### 4.2 密钥材料来源

- **Input secret**: `s->early_secret`（从 PSK 通过 HKDF-Extract 派生）
- **Hash input**: `Hash(ClientHello)`（仅包含 ClientHello 消息）
- **Cipher**: 从恢复会话的 cipher suite 获取（非当前协商的，因为此时还未协商）

### 4.3 外部 PSK 特殊处理 (tls13_enc.c:491)

```c
if (early_data_state == CONNECTING && max_early_data > 0
        && s->session->ext.max_early_data == 0) {
    // 使用 psksession 而非 session
    sslcipher = SSL_SESSION_get0_cipher(s->psksession);
}
```

### 4.4 加密状态特殊标记

```c
if (!s->server && label == client_early_traffic)
    s->statem.enc_write_state = ENC_WRITE_STATE_WRITE_PLAIN_ALERTS;
else
    s->statem.enc_write_state = ENC_WRITE_STATE_VALID;
```

早期数据期间，客户端的 alerts 以**明文**发送（`WRITE_PLAIN_ALERTS`），因为：
- 服务端可能还未切换到早期数据读密钥（如果拒绝）
- 确保 fatal alerts 在任何情况下都能被服务端理解

## 5. 防重放机制

### 5.1 单次使用 Session Ticket (extensions_srvr.c:1120)

```c
if (s->max_early_data > 0
        && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0
        && !SSL_CTX_remove_session(s->session_ctx, sess)) {
    // remove_session 返回 0 = 该 session 已被使用过
    // 跳过此 PSK identity，尝试下一个
    SSL_SESSION_free(sess);
    sess = NULL;
    continue;
}
```

原理：
- 当启用 anti-replay 时，强制使用 **stateful tickets**（即使没设 `SSL_OP_NO_TICKET`）
- 收到 early data 请求时，尝试从服务端 session cache 中 **remove** 该 session
- 如果 remove 失败（已被另一个连接移除），说明是重放，拒绝 early data

### 5.2 Ticket Age 验证 (extensions_srvr.c:1143)

```c
ticket_age = obfuscated_age - tick_age_add;  // 还原真实 age
now = time(NULL);
agesec = now - sess->time;  // 服务端计算的 age

// 验证条件：
// 1. session 未过期
// 2. 无整数溢出
// 3. ticket_age <= server_age + 1000ms (允许网络延迟)
// 4. ticket_age + ALLOWANCE >= server_age + 1000ms (不能太旧)
if (sess->timeout >= agesec
    && agems / 1000 == agesec
    && ticket_age <= agems + 1000
    && ticket_age + TICKET_AGE_ALLOWANCE >= agems + 1000)
    s->ext.early_data_ok = 1;
```

### 5.3 自定义回调

```c
SSL_CTX_set_allow_early_data_cb(ctx, cb, arg);
// 回调签名: int (*cb)(SSL *s, void *arg)
// 返回 1 = 允许, 0 = 拒绝
```

应用可通过此回调实现更复杂的防重放策略（如基于 IP、时间窗口等）。

### 5.4 Session Cache 与 Anti-Replay 的关系 (ssl_lib.c:3712)

```c
// TLS 1.3 服务端只在以下情况将 session 加入内部 cache：
if (s->max_early_data > 0 && !(s->options & SSL_OP_NO_ANTI_REPLAY))
    // 需要 cache 来实现 anti-replay
```

## 6. 拒绝后的恢复

### 6.1 客户端检测拒绝

客户端通过 EncryptedExtensions 中是否包含 `early_data` 扩展来判断：
- 包含 → `ext.early_data = SSL_EARLY_DATA_ACCEPTED` (extensions_clnt.c:1918)
- 不包含 → 保持 `SSL_EARLY_DATA_REJECTED` (初始设置于 extensions_clnt.c:881)

### 6.2 拒绝时的数据处理

早期数据被拒绝时：
1. 服务端**跳过**早期数据记录（不解密，直接丢弃）
2. 客户端知道拒绝后，**不**发送 EndOfEarlyData
3. 客户端重新发送所有"早期"数据作为正常 1-RTT 数据

### 6.3 状态机跳过 EndOfEarlyData

```c
// statem_clnt.c:451
case TLS_ST_PENDING_EARLY_DATA_END:
    if (s->ext.early_data == SSL_EARLY_DATA_ACCEPTED)
        st->hand_state = TLS_ST_CW_END_OF_EARLY_DATA;  // 接受: 发送
    else
        st->hand_state = TLS_ST_CW_FINISHED;  // 拒绝: 跳过，直接 Finished
```

## 7. NewSessionTicket 中的 max_early_data

### 7.1 服务端发送 (extensions_srvr.c:1863)

```c
// 在 NewSessionTicket 中携带 max_early_data
if (context == SSL_EXT_TLS1_3_NEW_SESSION_TICKET) {
    if (s->max_early_data == 0) return NOT_SENT;
    WPACKET_put_bytes_u32(pkt, s->max_early_data);  // 4 字节大端
}
```

### 7.2 客户端解析 (extensions_clnt.c:1888)

```c
if (context == SSL_EXT_TLS1_3_NEW_SESSION_TICKET) {
    PACKET_get_net_4(pkt, &max_early_data);
    s->session->ext.max_early_data = max_early_data;
}
```

## 8. 完整时序图

### 接受场景

```
Client                                    Server
  |                                         |
  |--- ClientHello + early_data ext ------->|
  |    (+ PSK ext, key_share)               |
  |                                         |
  |~~~ Early Data (encrypted) ~~~>          |  [client_early_traffic_secret]
  |~~~ Early Data (encrypted) ~~~>          |
  |                                         |
  |                    ServerHello ---------|
  |          EncryptedExtensions -----------|  (contains early_data ext = accepted)
  |                    Finished ------------|
  |                                         |
  |--- EndOfEarlyData -------------------->|  [key change: early → handshake]
  |--- Finished --------------------------->|
  |                                         |
  |=== Application Data ==================>|  [client_app_traffic_secret]
  |<== Application Data ===================|  [server_app_traffic_secret]
```

### 拒绝场景

```
Client                                    Server
  |                                         |
  |--- ClientHello + early_data ext ------->|
  |                                         |
  |~~~ Early Data (encrypted) ~~~>          |  [server ignores/skips these records]
  |                                         |
  |                    ServerHello ---------|
  |          EncryptedExtensions -----------|  (NO early_data ext = rejected)
  |                    Finished ------------|
  |                                         |
  |--- Finished --------------------------->|  [NO EndOfEarlyData sent]
  |                                         |
  |=== Application Data ==================>|  [must re-send early data as 1-RTT]
```

## 9. 关键设计要点

| 要点 | 说明 |
|------|------|
| 单写入密钥 | 早期数据只有 client→server 方向，无 server early write |
| Alert 明文 | 客户端在早期数据阶段的 alert 以明文发送 |
| Record 边界 | EndOfEarlyData 必须在记录边界，因为后续切换密钥 |
| Cipher 来源 | 使用**恢复会话**的 cipher（非当前协商，此时未协商完成）|
| 防重放 | 默认 stateful + single-use，可通过回调自定义 |
| Middlebox 兼容 | 有 middlebox compat 时先发 CCS 再启用加密 |
| HRR 互斥 | HelloRetryRequest 发生时，early data 不可能被接受 |
| 仅限 PSK identity #0 | 只有第一个 PSK identity 被选中才允许 early data |

## 10. 源码索引

| 组件 | 文件 | 行号 | 说明 |
|------|------|------|------|
| SSL_write_early_data | ssl_lib.c | 2146 | 客户端 0-RTT 写入 API |
| SSL_read_early_data | ssl_lib.c | 1892 | 服务端 0-RTT 读取 API |
| early_data_state enum | ssl_local.h | 668 | 状态枚举定义 |
| 客户端写转换 | statem_clnt.c | 528 | ClientHello 后进入早期数据 |
| 客户端读转换 | statem_clnt.c | 239 | TLS_ST_EARLY_DATA 等待 ServerHello |
| 客户端 pending end | statem_clnt.c | 451 | 决定是否发 EndOfEarlyData |
| 服务端接受决策 | extensions.c | 1636 | final_early_data() 5 条件判断 |
| 服务端读转换 | statem_srvr.c | 70 | TLS_ST_EARLY_DATA 分三路 |
| 处理 EndOfEarlyData | statem_srvr.c | 4067 | 切换读密钥 early→handshake |
| 早期密钥派生 | tls13_enc.c | 473 | SSL3_CC_EARLY 分支 |
| 明文 alert 标记 | tls13_enc.c | 685 | ENC_WRITE_STATE_WRITE_PLAIN_ALERTS |
| Anti-replay | extensions_srvr.c | 1120 | SSL_CTX_remove_session 单次使用 |
| Ticket age 验证 | extensions_srvr.c | 1143 | 时间窗口检查 |
| ALPN 一致性 | statem_srvr.c | 2134 | 不一致则 early_data_ok=0 |
| early_data 扩展(服务端) | extensions_srvr.c | 1859 | EncryptedExtensions/NST 中发送 |
| early_data 扩展(客户端) | extensions_clnt.c | 735 | ClientHello 中发送 |
| 客户端解析接受 | extensions_clnt.c | 1885 | 解析 EncryptedExtensions 中的 early_data |
| allow_early_data_cb | ssl_lib.c | 5865 | 自定义回调注册 |
