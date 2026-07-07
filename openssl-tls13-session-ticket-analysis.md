# OpenSSL TLS 1.3 Session Ticket 生成与恢复完整机制分析

## 概述

TLS 1.3 的 Session Resumption 通过 PSK (Pre-Shared Key) 机制实现，Session Ticket 是 PSK 的载体。与 TLS 1.2 不同，TLS 1.3 的 NewSessionTicket 在握手**完成后**作为独立消息发送，且每个 ticket 关联唯一的 PSK（通过 nonce 派生）。

## 1. Session Ticket 生命周期

```
Server: 握手完成
  → 派生 resumption_master_secret
  → 生成 NewSessionTicket (nonce=0, nonce=1, ...)
  → 发送给客户端

Client: 收到 NewSessionTicket
  → 派生 PSK = HKDF-Expand(resumption_master_secret, "resumption", nonce)
  → 存入 session cache

Client: 下次连接
  → ClientHello 中携带 pre_shared_key 扩展 (ticket + obfuscated_age + binder)

Server: 验证 PSK
  → 解密/查找 ticket → 验证 binder → 恢复会话
```

## 2. resumption_master_secret 派生

### 2.1 派生时机 (tls13_enc.c:627)

在 `tls13_change_cipher_state(SSL3_CC_APPLICATION | CLIENT_READ/WRITE)` 切换到 client application traffic 密钥时同步派生：

```c
if (label == client_application_traffic) {
    tls13_hkdf_expand(s, md, insecret,
                      "res master", sizeof("res master") - 1,
                      hashval, hashlen,         // Hash(全部握手消息含Client Finished)
                      s->resumption_master_secret, hashlen, 1);
}
```

### 2.2 密钥调度位置

```
PSK (or 0) ─→ HKDF-Extract ─→ early_secret
                                    ↓ Derive-Secret("derived", "")
(EC)DHE ────→ HKDF-Extract ─→ handshake_secret
                                    ↓ Derive-Secret("derived", "")
0 ──────────→ HKDF-Extract ─→ master_secret
                                    ↓
              Derive-Secret("res master", Hash(CH..CF))
                                    ↓
              resumption_master_secret  ← 存储在 s->resumption_master_secret
```

**输入 hash**: 包含整个握手过程（ClientHello 到 Client Finished）的 transcript hash。

## 3. 服务端 Ticket 生成

### 3.1 发送时机和数量

- 默认发送 **2 个** ticket：`ctx->num_tickets = 2` (ssl_lib.c:3363)
- 通过 `SSL_set_num_tickets()` 可配置
- 在 `TLS_ST_SR_FINISHED` 后发送 (statem_srvr.c:514)
- 恢复会话时最多发 1 个

### 3.2 tls_construct_new_session_ticket() (statem_srvr.c:3858)

#### 3.2.1 PSK 派生

每个 ticket 使用递增的 nonce（8字节）派生唯一 PSK：

```c
nonce = s->next_ticket_nonce;  // 0, 1, 2, ...
// 转换为大端字节序
for (i = TICKET_NONCE_SIZE; i > 0; i--)
    tick_nonce[i-1] = (unsigned char)(nonce & 0xff), nonce >>= 8;

// 派生 PSK 存入 session->master_key
tls13_hkdf_expand(s, md, s->resumption_master_secret,
                  "resumption", sizeof("resumption") - 1,
                  tick_nonce, TICKET_NONCE_SIZE,     // 8 字节 nonce
                  s->session->master_key, hashlen, 1);
```

公式：`PSK = HKDF-Expand-Label(resumption_master_secret, "resumption", nonce, hash_len)`

#### 3.2.2 Age Add 混淆值

```c
RAND_bytes_ex(s->ctx->libctx, age_add_u.age_add_c, sizeof(uint32_t), 0);
s->session->ext.tick_age_add = age_add_u.age_add;
```

随机 32-bit 值，客户端发送时用于混淆 ticket 真实 age：`obfuscated_age = real_age_ms + tick_age_add`

#### 3.2.3 Session 元数据

```c
s->session->time = time(NULL);
ssl_session_calculate_timeout(s->session);  // calc_timeout = time + timeout
s->session->ext.alpn_selected = ...;        // 记录 ALPN 选择
s->session->ext.max_early_data = s->max_early_data;  // 允许的最大早期数据
```

#### 3.2.4 Session 复制

如果已经发送过 ticket 或是恢复连接，需要 dup session 避免污染缓存：
```c
if (s->sent_tickets != 0 || s->hit) {
    SSL_SESSION *new_sess = ssl_session_dup(s->session, 0);
    SSL_SESSION_free(s->session);
    s->session = new_sess;
}
```

### 3.3 Stateless vs Stateful Ticket

#### 选择逻辑 (statem_srvr.c:3955)

```c
if (SSL_IS_TLS13(s)
        && ((s->options & SSL_OP_NO_TICKET) != 0
            || (s->max_early_data > 0
                && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0))) {
    construct_stateful_ticket(s, pkt, age_add, tick_nonce);
} else {
    construct_stateless_ticket(s, pkt, age_add, tick_nonce);
}
```

**Stateful 条件**：设置了 `NO_TICKET` 或 启用了 early_data 且未禁用 anti-replay。

#### 3.3.1 Stateless Ticket (construct_stateless_ticket, L3654)

Ticket 内容 = 加密后的完整 session 数据：

```
[key_name(16)] [iv] [encrypted_session_data] [hmac]
```

加密过程：
1. `i2d_SSL_SESSION()` → 序列化 session 为 DER
2. 再 `d2i_SSL_SESSION()` + `i2d_SSL_SESSION()` → 清理敏感数据后重新序列化
3. 默认使用 **AES-256-CBC** 加密 + **SHA-256 HMAC** 签名
4. 密钥：`tctx->ext.secure->tick_aes_key` 和 `tick_hmac_key`
5. 或通过 `ticket_key_evp_cb` 回调自定义加密

#### 3.3.2 Stateful Ticket (construct_stateful_ticket, L3840)

Ticket 内容 = session_id（仅作为 lookup key）：

```c
WPACKET_memcpy(pkt, s->session->session_id, s->session->session_id_length);
```

实际 session 数据保存在服务端 session cache 中。

### 3.4 NewSessionTicket 消息格式 (RFC 8446)

```
struct {
    uint32 ticket_lifetime;     // 秒，最大 604800 (7天)
    uint32 ticket_age_add;      // 随机混淆值
    opaque ticket_nonce<0..255>;  // 8 字节 nonce
    opaque ticket<1..2^16-1>;   // 加密 session 或 session_id
    Extension extensions<0..2^16-2>;  // 可含 early_data (max_early_data)
} NewSessionTicket;
```

## 4. 客户端 Ticket 处理

### 4.1 tls_process_new_session_ticket() (statem_clnt.c:2446)

#### 4.1.1 解析消息

```c
PACKET_get_net_4(pkt, &ticket_lifetime_hint);  // lifetime
PACKET_get_net_4(pkt, &age_add);               // age_add
PACKET_get_length_prefixed_1(pkt, &nonce);     // nonce
PACKET_get_net_2(pkt, &ticklen);               // ticket 长度
```

#### 4.1.2 Session 复制

```c
// TLS 1.3 的 ticket 在握手后到达，session 可能已在 cache 中
if (SSL_IS_TLS13(s) || s->session->session_id_length > 0) {
    new_sess = ssl_session_dup(s->session, 0);
    SSL_SESSION_free(s->session);
    s->session = new_sess;
}
```

#### 4.1.3 存储 Ticket 数据

```c
s->session->ext.tick = OPENSSL_malloc(ticklen);  // ticket 原始数据
s->session->ext.tick_lifetime_hint = ticket_lifetime_hint;
s->session->ext.tick_age_add = age_add;
s->session->ext.ticklen = ticklen;
```

#### 4.1.4 派生 PSK

客户端使用与服务端相同的公式派生 PSK：

```c
tls13_hkdf_expand(s, md, s->resumption_master_secret,
                  "resumption", sizeof("resumption") - 1,
                  PACKET_data(&nonce), PACKET_remaining(&nonce),
                  s->session->master_key, hashlen, 1);
```

#### 4.1.5 生成 Session ID

```c
// 用 ticket 的 SHA-256 hash 作为 session_id（用于内部 cache lookup）
EVP_Digest(s->session->ext.tick, ticklen,
           s->session->session_id, &sess_len, sha256, NULL);
s->session->session_id_length = sess_len;
s->session->not_resumable = 0;  // 标记为可恢复
```

#### 4.1.6 解析扩展和缓存

```c
tls_collect_extensions(s, &extpkt, SSL_EXT_TLS1_3_NEW_SESSION_TICKET, ...);
tls_parse_all_extensions(s, SSL_EXT_TLS1_3_NEW_SESSION_TICKET, ...);
// → 解析 early_data 扩展 → s->session->ext.max_early_data
ssl_update_cache(s, SSL_SESS_CACHE_CLIENT);
```

## 5. 客户端恢复（PSK 扩展构造）

### 5.1 tls_construct_ctos_psk() (extensions_clnt.c:973)

#### 5.1.1 前置检查

```c
// 必须是 TLS 1.3 session 且有 ticket
if (s->session->ssl_version != TLS1_3_VERSION
        || (s->session->ext.ticklen == 0 && s->psksession == NULL))
    return EXT_RETURN_NOT_SENT;

// 检查 cipher hash 一致性（HRR 后）
if (s->hello_retry_request == SSL_HRR_PENDING && mdres != handmd)
    goto dopsksess;  // cipher 不匹配，跳过

// 检查 ticket 是否过期
if (s->session->ext.tick_lifetime_hint < agesec)
    goto dopsksess;  // 过期
```

#### 5.1.2 计算 Obfuscated Age

```c
now = (uint32_t)time(NULL);
agesec = now - (uint32_t)s->session->time;
if (agesec > 0) agesec--;  // 向下取整，避免超过服务端计算值

agems = agesec * 1000;
agems += s->session->ext.tick_age_add;  // 混淆（mod 2^32）
```

#### 5.1.3 构造 PSK Identities

```
pre_shared_key extension:
  identities:
    [ticket_data(变长)] [obfuscated_age(4字节)]
    [external_psk_id(变长)] [0(4字节)]  // 外部 PSK age 为 0
  binders:
    [binder_for_ticket(hash_len)]
    [binder_for_external_psk(hash_len)]
```

#### 5.1.4 Binder 计算

```c
tls_psk_do_binder(s, mdres, msgstart, binderoffset, NULL,
                  resbinder, s->session, 1/*sign*/, 0/*not external*/);
```

### 5.2 PSK Binder 计算详解 (extensions.c:1435)

#### 5.2.1 密钥派生链

```
PSK (session->master_key)
  ↓ HKDF-Extract(0, PSK)
early_secret
  ↓ Derive-Secret("res binder" 或 "ext binder", "")
binder_key
  ↓ HKDF-Expand-Label(binder_key, "finished", "", hash_len)
finished_key
```

#### 5.2.2 Binder 计算

```
binder = HMAC(finished_key, Hash(Truncated_ClientHello))
```

其中 `Truncated_ClientHello` = ClientHello 从头到 binder list 开始位置（不含 binders 本身）。

#### 5.2.3 标签选择

```c
if (external)
    label = "ext binder";   // 外部 PSK
else
    label = "res binder";   // 恢复用 PSK (session ticket)
```

## 6. 服务端验证恢复

### 6.1 PSK Identity 匹配 (extensions_srvr.c:1080-1167)

对 PSK identities 列表逐个尝试：

1. **外部 PSK**: 通过 `psk_find_session_cb` 回调查找
2. **Ticket PSK**: 
   - Anti-replay 模式 → `tls_get_stateful_ticket()` (从 cache 查找)
   - 否则 → `tls_decrypt_ticket()` (解密 stateless ticket)

### 6.2 Ticket Age 验证 (extensions_srvr.c:1129-1153)

```c
ticket_age = obfuscated_age - tick_age_add;  // 还原真实 age
now = time(NULL);
agesec = now - sess->time;         // 服务端计算的真实 age
agems = agesec * 1000;

// 容忍条件 (TICKET_AGE_ALLOWANCE 通常 = 秒级)
if (sess->timeout >= agesec              // 未过期
    && agems / 1000 == agesec            // 无溢出
    && ticket_age <= agems + 1000        // 客户端 age ≤ 服务端 age + 1s
    && ticket_age + ALLOWANCE >= agems + 1000)  // 差值在允许范围
```

### 6.3 Binder 验证 (extensions_srvr.c:1192)

```c
tls_psk_do_binder(s, md, s->init_buf->data,
                  binderoffset, PACKET_data(&binder),
                  NULL, sess, 0/*verify*/, external);
```

`sign=0` 时计算 binder 并与收到的进行 `CRYPTO_memcmp`。

### 6.4 验证成功 → s->hit = 1

```c
s->hit = 1;  // 标记为恢复会话
s->ext.tick_identity = id;  // 记录选中了哪个 identity
```

## 7. 状态机中的 Ticket 发送流

```
TLS_ST_SR_FINISHED
  ↓ (post_handshake_auth 检查)
  ↓ (num_tickets > sent_tickets?)
TLS_ST_SW_SESSION_TICKET  ←──────────┐
  ↓ tls_construct_new_session_ticket  |
  ↓ sent_tickets++, next_ticket_nonce++ 
  ↓ (num_tickets > sent_tickets? ─────┘ 循环)
TLS_ST_OK
```

## 8. Ticket 加密密钥管理

### 8.1 默认密钥 (自动生成)

```c
// ssl_local.h
struct {
    unsigned char tick_hmac_key[...];   // HMAC 密钥
    unsigned char tick_aes_key[...];    // AES-256-CBC 密钥
} *secure;                             // OPENSSL_secure_malloc 分配

unsigned char tick_key_name[TLSEXT_KEYNAME_LENGTH];  // 16 字节 key name
```

首次使用时通过 `RAND_bytes` 生成。

### 8.2 自定义密钥回调

```c
SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, callback);
// 回调签名:
int callback(SSL *s, unsigned char key_name[16], unsigned char iv[],
             EVP_CIPHER_CTX *ctx, EVP_MAC_CTX *hctx, int enc);
// enc=1: 加密(发ticket), enc=0: 解密(收ticket)
// 返回值: 1=成功, 0=空ticket, 2=成功但需要续期(renew), <0=错误
```

## 9. 完整恢复时序

```
Client                                    Server
  |                                         |
  | [从 cache 取出 session, 计算 age]       |
  | [派生 binder: HMAC(finished_key, Hash(truncated_CH))]
  |                                         |
  |--- ClientHello ----------------------->|
  |    pre_shared_key ext:                  |
  |      identity: [ticket][obf_age]        |
  |      binder: [HMAC value]               |
  |    psk_key_exchange_modes: psk_dhe_ke    |
  |    key_share: [ECDHE pub key]           |
  |                                         |  [解密ticket/查cache]
  |                                         |  [验证age + binder]
  |                                         |  [s->hit = 1]
  |                                         |
  |<--- ServerHello -----------------------|
  |    pre_shared_key ext: selected=0       |
  |    key_share: [ECDHE pub key]           |
  |                                         |
  |<--- EncryptedExtensions ---------------|
  |<--- Finished --------------------------|  [跳过 Cert/CertVerify: s->hit]
  |                                         |
  |--- Finished --------------------------->|
  |                                         |
  |<--- NewSessionTicket (nonce=0) ---------|  [新 ticket, 可能多个]
  |<--- NewSessionTicket (nonce=1) ---------|
  |                                         |
  |=== Application Data ==================>|
```

## 10. 关键设计要点

| 要点 | 说明 |
|------|------|
| 每 ticket 独立 PSK | 通过递增 nonce 派生，同一连接的多个 ticket 有不同 PSK |
| 默认 2 个 ticket | `num_tickets=2`，客户端可有备用 |
| Age 混淆 | `obfuscated_age = real_age + random_32bit`，防止旁信道 |
| Binder 验证 | HMAC(finished_key, Hash(CH_without_binders))，防篡改 |
| Session ID = Hash(ticket) | 客户端用 SHA-256(ticket) 作为内部 cache key |
| Stateful 用于 anti-replay | early_data 场景强制 stateful（从 cache remove = 单次使用）|
| Stateless 自包含 | AES-256-CBC + HMAC-SHA256 加密的序列化 session |
| 可重入 | 每次发 ticket 前 dup session，不影响 cache 中已有项 |
| PSK-DHE 模式 | TLS 1.3 默认使用 PSK+ECDHE（前向安全），非纯 PSK |

## 11. 源码索引

| 组件 | 文件 | 行号 | 说明 |
|------|------|------|------|
| tls_construct_new_session_ticket | statem_srvr.c | 3858 | 服务端构造 NewSessionTicket |
| tls_process_new_session_ticket | statem_clnt.c | 2446 | 客户端处理 NewSessionTicket |
| construct_stateless_ticket | statem_srvr.c | 3654 | 加密整个 session 为 ticket |
| construct_stateful_ticket | statem_srvr.c | 3840 | 仅发送 session_id 作为 ticket |
| create_ticket_prequel | statem_srvr.c | 3622 | 写入 lifetime/age_add/nonce |
| tls_construct_ctos_psk | extensions_clnt.c | 973 | 客户端构造 pre_shared_key 扩展 |
| tls_psk_do_binder | extensions.c | 1435 | 计算/验证 PSK binder |
| resumption_master_secret 派生 | tls13_enc.c | 627 | Derive-Secret("res master", ...) |
| PSK 派生 (服务端) | statem_srvr.c | 3917 | HKDF-Expand("resumption", nonce) |
| PSK 派生 (客户端) | statem_clnt.c | 2597 | 同上 |
| ticket age 验证 | extensions_srvr.c | 1129 | 时间窗口校验 |
| tls_get_stateful_ticket | extensions_srvr.c | 949 | 从 cache 查找 stateful ticket |
| num_tickets 默认值 | ssl_lib.c | 3363 | ctx->num_tickets = 2 |
| TICKET_NONCE_SIZE | statem_srvr.c | 30 | 8 字节 |
| ssl_session_calculate_timeout | ssl_sess.c | 60 | calc_timeout = time + timeout |
| write transition (发送循环) | statem_srvr.c | 525 | SW_SESSION_TICKET 循环 |
| session cache 添加 | ssl_lib.c | 3712 | TLS 1.3 条件性缓存 |
