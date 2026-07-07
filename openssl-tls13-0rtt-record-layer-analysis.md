# TLS 1.3 0-RTT (Early Data) 与 Record Layer 交互分析

## 概述

0-RTT (Early Data) 允许客户端在握手完成前就发送加密的应用数据，使用上一次会话
的 PSK 派生出的 `client_early_traffic_secret` 加密。这在 Record Layer 中引入了
一个特殊的"伪协商"阶段：加密已经开始，但版本/密码套件尚未最终确认。

## 密钥派生

### Early Traffic Secret（`tls13_enc.c:473-556`）

```
tls13_change_cipher_state(s, SSL3_CC_EARLY | SSL3_CC_WRITE | SSL3_CC_CLIENT)
  │
  ├─ insecret = s->early_secret  (from PSK)
  ├─ label = "c e traffic" (client_early_traffic)
  ├─ hash = Hash(ClientHello)  — 仅包含 ClientHello
  │
  ├─ cipher 从 session/psksession 获取
  │   └─ 外部 PSK: s->psksession->ext.max_early_data
  │   └─ 恢复 PSK: s->session->ext.max_early_data
  │
  ├─ derive_secret_key_and_iv(s, ..., "c e traffic", ..., key, iv, ciph_ctx)
  │
  ├─ early_exporter_master_secret 也在此时派生
  │
  └─ enc_write_state = ENC_WRITE_STATE_WRITE_PLAIN_ALERTS ← 关键!
```

### ENC_WRITE_STATE_WRITE_PLAIN_ALERTS 状态

这是 0-RTT 独有的加密状态（`tls13_enc.c:685-686`）：
```c
if (!s->server && label == client_early_traffic)
    s->statem.enc_write_state = ENC_WRITE_STATE_WRITE_PLAIN_ALERTS;
else
    s->statem.enc_write_state = ENC_WRITE_STATE_VALID;
```

含义：
- 应用数据用 early traffic key 加密发送
- **Alert 消息以明文发送**（因为此时服务端可能还不认识 early key）
- 这保证了即使 0-RTT 被拒绝，alert 仍可被对端理解

## Early Data 状态机

```c
typedef enum {
    SSL_EARLY_DATA_NONE = 0,
    SSL_EARLY_DATA_CONNECT_RETRY,     // 客户端初始化重试
    SSL_EARLY_DATA_CONNECTING,        // 客户端正在连接
    SSL_EARLY_DATA_WRITE_RETRY,       // 写入重试(非阻塞)
    SSL_EARLY_DATA_WRITING,           // 正在写 early data
    SSL_EARLY_DATA_WRITE_FLUSH,       // 刷空 early data
    SSL_EARLY_DATA_UNAUTH_WRITING,    // 服务端代发未验证数据
    SSL_EARLY_DATA_FINISHED_WRITING,  // 写入完成
    SSL_EARLY_DATA_ACCEPT_RETRY,      // 服务端接受重试
    SSL_EARLY_DATA_ACCEPTING,         // 服务端正在接受
    SSL_EARLY_DATA_READ_RETRY,        // 读取重试
    SSL_EARLY_DATA_READING,           // 正在读 early data
    SSL_EARLY_DATA_FINISHED_READING   // 读取完成
} SSL_EARLY_DATA_STATE;
```

## Record Layer 写路径适配

### 1. 记录类型伪装（`rec_layer_s3.c:864-868`）

```c
// 0-RTT 阶段: 除明文 Alert 外，所有记录类型都伪装为 APPLICATION_DATA
if (SSL_TREAT_AS_TLS13(s)
        && s->enc_write_ctx != NULL
        && (s->statem.enc_write_state != ENC_WRITE_STATE_WRITE_PLAIN_ALERTS
            || type != SSL3_RT_ALERT))
    rectype = SSL3_RT_APPLICATION_DATA;  // wire 上始终是 0x17
else
    rectype = type;  // 明文 Alert 直接使用 type=21
```

`SSL_TREAT_AS_TLS13` 宏（`ssl_local.h:349`）在 early data 阶段也返回 true：
```c
#define SSL_TREAT_AS_TLS13(s) \
    (SSL_IS_TLS13(s) || (s)->early_data_state == SSL_EARLY_DATA_CONNECTING \
     || (s)->early_data_state == SSL_EARLY_DATA_CONNECT_RETRY \
     || (s)->early_data_state == SSL_EARLY_DATA_WRITING \
     || (s)->early_data_state == SSL_EARLY_DATA_WRITE_RETRY ...)
```

### 2. 加密分发（`rec_layer_s3.c:1027-1045`）

```c
if (s->statem.enc_write_state == ENC_WRITE_STATE_WRITE_PLAIN_ALERTS) {
    // 0-RTT 阶段: 直接调用 tls13_enc (不通过 ssl3_enc vtable)
    // 因为此时 s->method->ssl3_enc 可能还没有绑定到 TLS 1.3
    tls13_enc(s, wr, numpipes, 1, NULL, mac_size);
} else {
    if (!BIO_get_ktls_send(s->wbio)) {
        s->method->ssl3_enc->enc(s, wr, numpipes, 1, NULL, mac_size);
    }
}
```

**关键设计**：在 0-RTT 阶段，版本协商尚未完成，所以不能依赖 `ssl3_enc` 虚表
（它可能指向 TLS 1.2 的函数），直接硬编码调用 `tls13_enc()`。

### 3. 数据量限制（`ssl3_record.c:105-148`）

```c
int early_data_count_ok(SSL *s, size_t length, size_t overhead, int send)
{
    // 客户端: max = session->ext.max_early_data
    // 服务端: max = min(recv_max_early_data, session->ext.max_early_data)
    
    if (s->early_data_count + length > max_early_data) {
        SSLfatal(s, ..., SSL_R_TOO_MUCH_EARLY_DATA);
        return 0;
    }
    s->early_data_count += length;
    return 1;
}
```

- 发送路径（`rec_layer_s3.c:379-380`）：写入前检查
- 接收路径（多处）：解密后计入统计

### 4. Content Type 隐藏（`rec_layer_s3.c:935-946`）

0-RTT 数据也使用 TLS 1.3 的 content type 隐藏：
```c
if (SSL_TREAT_AS_TLS13(s) && !BIO_get_ktls_send(s->wbio) ...) {
    WPACKET_put_bytes_u8(thispkt, type);  // 追加真实 type 到 payload 尾部
    SSL3_RECORD_add_length(thiswr, 1);
    // ... 可选 padding ...
}
```

## Record Layer 读路径适配

### 1. Cipher 选择（`ssl3_record_tls13.c:66-77`）

`tls13_enc()` 解密时确定使用哪个 session 的 cipher：
```c
if (s->early_data_state == SSL_EARLY_DATA_WRITING
        || s->early_data_state == SSL_EARLY_DATA_WRITE_RETRY) {
    // 0-RTT 阶段使用 session/psksession 的 cipher
    if (s->session != NULL && s->session->ext.max_early_data > 0)
        alg_enc = s->session->cipher->algorithm_enc;
    else
        alg_enc = s->psksession->cipher->algorithm_enc;
} else {
    alg_enc = s->s3.tmp.new_cipher->algorithm_enc;
}
```

### 2. 服务端丢弃 Early Data（`ssl3_record.c:588-608`）

当服务端拒绝 0-RTT（如 HelloRetryRequest 或反重放检测失败）时：

```c
if (enc_err == 0) {  // 解密失败
    if (num_recs == 1 && ossl_statem_skip_early_data(s)) {
        // 合法的 early_data 我们无法解密 → 当作空记录跳过
        early_data_count_ok(s, thisrr->length, EARLY_DATA_CIPHERTEXT_OVERHEAD, 0);
        thisrr->length = 0;
        thisrr->read = 1;  // 标记为已读
        RECORD_LAYER_reset_read_sequence(&s->rlayer);
        ret = 1;  // 不报错，继续处理
        goto end;
    }
    // 非 early data → 真正的 MAC 错误
    SSLfatal(s, SSL_AD_BAD_RECORD_MAC, ...);
}
```

### 3. HelloRetryRequest 后的 Early Data 跳过（`rec_layer_s3.c:1763-1779`）

```c
} else if (ossl_statem_skip_early_data(s)) {
    // 服务端发了 HRR，客户端可能还在发 early data records
    // 这些记录看起来是 APPLICATION_DATA（因为 content type 被隐藏）
    // 用 null 解密"成功"后被当作 app data
    // 我们跳过它们并计入 early_data_count
    early_data_count_ok(s, rr->length, EARLY_DATA_CIPHERTEXT_OVERHEAD, 0);
    SSL3_RECORD_set_read(rr);
    goto start;  // 继续读下一条记录
}
```

### 4. EARLY_DATA_CIPHERTEXT_OVERHEAD（`ssl_local.h:693`）

```c
#define EARLY_DATA_CIPHERTEXT_OVERHEAD ((6 * (EVP_GCM_TLS_TAG_LEN + 1)) + 2)
// = (6 * 17) + 2 = 104 字节
```

这是服务端跳过 early data 时的最大允许开销：
- 6 条可能的小记录 × (16字节tag + 1字节content_type)
- +2 额外余量
- 用于防止 early_data_count 统计偏差过大

## kTLS 与 0-RTT 的关系

kTLS 不参与 0-RTT（`tls13_enc.c:691-692`）：
```c
if (!(which & SSL3_CC_WRITE)
        || !(which & SSL3_CC_APPLICATION)  // early data 不是 APPLICATION 阶段
        || (s->options & SSL_OP_ENABLE_KTLS) == 0)
    goto skip_ktls;
```

`SSL3_CC_EARLY` 和 `SSL3_CC_APPLICATION` 是互斥的标志，所以 early traffic key
永远不会触发 kTLS 配置。

## 0-RTT 与 Anti-Replay

Record Layer 本身不参与反重放检测。反重放在更高层实现：
- 服务端通过 `SSL_CTX_set_recv_max_early_data(0)` 完全拒绝 0-RTT
- 或通过单次使用 session ticket（atomic delete from cache）
- 或通过 ClientHello hash 记录（bloom filter / db）

Record Layer 只负责：
1. 用正确的密钥加密/解密
2. 统计数据量不超过 `max_early_data`
3. 当 early data 被拒绝时静默丢弃

## 完整 0-RTT 时间线

```
客户端                           服务端
  │                                │
  │ ①  ClientHello + early_extensions
  │────────────────────────────────→│
  │                                │
  │ [derive client_early_traffic_secret]
  │ [enc_write_state = WRITE_PLAIN_ALERTS]
  │                                │
  │ ② Early Data (encrypted)       │
  │ record_type=0x17(伪装)         │
  │ 内容=[app_data][type=0x17][pad]│
  │ AEAD: key=early_key, IV=staticiv⊕seq
  │────────────────────────────────→│
  │                                │ [尝试解密 or skip]
  │ ③ EndOfEarlyData (encrypted)   │
  │────────────────────────────────→│
  │                                │
  │ [切换到 handshake_traffic_key] │
  │ [enc_write_state = VALID]      │
  │                                │
  │ ④ Finished (handshake key)     │
  │────────────────────────────────→│
  │                                │
  │ [切换到 application_traffic_key]│
  │ [kTLS 可能在此激活]            │
  │                                │
  │ ⑤ Application Data             │
  │←──────────────────────────────→│
```

## 关键源文件

| 文件 | 行 | 内容 |
|------|-----|------|
| `ssl/tls13_enc.c` | 473-556 | Early traffic key 派生 |
| `ssl/tls13_enc.c` | 685-686 | WRITE_PLAIN_ALERTS 状态设置 |
| `ssl/record/rec_layer_s3.c` | 379-380 | 发送前 early_data_count 检查 |
| `ssl/record/rec_layer_s3.c` | 864-868 | record type 伪装 |
| `ssl/record/rec_layer_s3.c` | 1027-1037 | 直接调用 tls13_enc (绕过 vtable) |
| `ssl/record/rec_layer_s3.c` | 1763-1779 | 服务端跳过无法解密的 early data |
| `ssl/record/ssl3_record.c` | 105-148 | early_data_count_ok() 数据量限制 |
| `ssl/record/ssl3_record.c` | 588-608 | 解密失败时静默丢弃 early data |
| `ssl/record/ssl3_record_tls13.c` | 66-77 | tls13_enc 中 cipher 选择 |
| `ssl/ssl_local.h` | 349-352 | SSL_TREAT_AS_TLS13 包含 early data 状态 |
| `ssl/ssl_local.h` | 668-681 | SSL_EARLY_DATA_STATE 枚举 |
| `ssl/ssl_local.h` | 693 | EARLY_DATA_CIPHERTEXT_OVERHEAD 常量 |
