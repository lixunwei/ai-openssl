# OpenSSL TLS 1.3 Post-Handshake Authentication (PHA) 流程分析

## 概述

TLS 1.3 Post-Handshake Authentication (RFC 8446 §4.6.2) 允许服务端在握手完成后，随时请求客户端提供证书。这与 TLS 1.2 不同（1.2 中证书请求必须在握手期间完成）。OpenSSL 通过 `SSL_PHA_STATE` 状态机和握手摘要保存/恢复机制实现此功能。

## 1. PHA 状态机

### 1.1 状态定义 (ssl_local.h:452)

```c
typedef enum {
    SSL_PHA_NONE = 0,          // PHA 未启用或未协商
    SSL_PHA_EXT_SENT,          // 仅客户端: post_handshake_auth 扩展已发送
    SSL_PHA_EXT_RECEIVED,      // 仅服务端: 收到了 post_handshake_auth 扩展
    SSL_PHA_REQUEST_PENDING,   // 仅服务端: CertificateRequest 待发送
    SSL_PHA_REQUESTED          // 服务端: 请求已发送; 客户端: 收到请求
} SSL_PHA_STATE;
```

### 1.2 状态转换图

```
=== 客户端 ===
SSL_PHA_NONE
  ↓ (ClientHello 中发送 post_handshake_auth 扩展)
SSL_PHA_EXT_SENT
  ↓ (收到服务端 CertificateRequest)
SSL_PHA_REQUESTED
  ↓ (发送 Certificate + CertificateVerify + Finished)
SSL_PHA_EXT_SENT  (恢复，允许再次 PHA)

=== 服务端 ===
SSL_PHA_NONE
  ↓ (解析到 ClientHello 中的 post_handshake_auth 扩展)
SSL_PHA_EXT_RECEIVED
  ↓ (应用调用 SSL_verify_client_post_handshake())
SSL_PHA_REQUEST_PENDING
  ↓ (CertificateRequest 消息发送完成)
SSL_PHA_REQUESTED
  ↓ (收到客户端 Finished)
SSL_PHA_EXT_RECEIVED  (恢复，允许再次 PHA)
```

## 2. 协商阶段

### 2.1 客户端启用 PHA

```c
// 应用层 API
SSL_set_post_handshake_auth(ssl, 1);      // ssl_lib.c:5802
SSL_CTX_set_post_handshake_auth(ctx, 1);  // ssl_lib.c:5797
```

设置 `ssl->pha_enabled = 1`。

### 2.2 客户端发送扩展 (extensions_clnt.c:1171)

```c
EXT_RETURN tls_construct_ctos_post_handshake_auth(SSL *s, WPACKET *pkt) {
    if (!s->pha_enabled)
        return EXT_RETURN_NOT_SENT;

    // 扩展内容为空（0 字节）
    WPACKET_put_bytes_u16(pkt, TLSEXT_TYPE_post_handshake_auth);
    WPACKET_start_sub_packet_u16(pkt);
    WPACKET_close(pkt);

    s->post_handshake_auth = SSL_PHA_EXT_SENT;
    return EXT_RETURN_SENT;
}
```

### 2.3 服务端解析扩展 (extensions_srvr.c:1209)

```c
int tls_parse_ctos_post_handshake_auth(SSL *s, PACKET *pkt, ...) {
    // 验证扩展内容为空
    if (PACKET_remaining(pkt) != 0) → decode_error
    s->post_handshake_auth = SSL_PHA_EXT_RECEIVED;
    return 1;
}
```

## 3. 握手摘要保存机制

PHA 的核心挑战：CertificateVerify 的签名需要基于截至 CertificateRequest 之前的握手摘要。但握手完成后，摘要上下文可能已包含后续消息。

### 3.1 保存时机

**客户端** — 发送 Finished 后 (statem_clnt.c:847):
```c
case TLS_ST_CW_FINISHED: (post_work)
    if (SSL_IS_TLS13(s)) {
        tls13_save_handshake_digest_for_pha(s);
        ...
    }
```

**服务端** — 收到客户端 Finished 时 (statem_lib.c:796):
```c
// 处理 Finished 消息时
if (SSL_IS_TLS13(s) && !tls13_save_handshake_digest_for_pha(s))
    return MSG_PROCESS_ERROR;
```

### 3.2 保存实现 (statem_lib.c:2369)

```c
int tls13_save_handshake_digest_for_pha(SSL *s) {
    if (s->pha_dgst == NULL) {
        ssl3_digest_cached_records(s, 1);
        s->pha_dgst = EVP_MD_CTX_new();
        EVP_MD_CTX_copy_ex(s->pha_dgst, s->s3.handshake_dgst);
    }
    return 1;
}
```

`s->pha_dgst` 保存的是 **握手完成时** 的摘要状态（包含到客户端 Finished 为止的所有消息）。

### 3.3 恢复时机

**客户端** — 收到 CertificateRequest 时 (statem_clnt.c:182):
```c
case TLS_ST_OK: (read_transition)
    if (mt == SSL3_MT_CERTIFICATE_REQUEST) {
        if (s->post_handshake_auth == SSL_PHA_EXT_SENT) {
            s->post_handshake_auth = SSL_PHA_REQUESTED;
            tls13_restore_handshake_digest_for_pha(s);
        }
    }
```

**服务端** — 构造 CertificateRequest 时 (statem_srvr.c:2748):
```c
int tls_construct_certificate_request(SSL *s, WPACKET *pkt) {
    if (s->post_handshake_auth == SSL_PHA_REQUEST_PENDING) {
        // 恢复握手摘要到客户端 Finished 之后的状态
        tls13_restore_handshake_digest_for_pha(s);
    }
}
```

### 3.4 恢复实现 (statem_lib.c:2396)

```c
int tls13_restore_handshake_digest_for_pha(SSL *s) {
    // 将保存的摘要复制回当前握手摘要
    EVP_MD_CTX_copy_ex(s->s3.handshake_dgst, s->pha_dgst);
    return 1;
}
```

恢复后，后续的 CertificateRequest、Certificate、CertificateVerify、Finished 消息会被追加到这个恢复后的摘要中。

## 4. 服务端触发 PHA

### 4.1 API 入口 (ssl_lib.c:5807)

```c
int SSL_verify_client_post_handshake(SSL *ssl) {
    // 前置条件检查
    if (!SSL_IS_TLS13(ssl)) → WRONG_SSL_VERSION
    if (!ssl->server) → NOT_SERVER
    if (!SSL_is_init_finished(ssl)) → STILL_IN_INIT

    // 状态检查
    switch (ssl->post_handshake_auth) {
    case SSL_PHA_NONE:            → EXTENSION_NOT_RECEIVED (客户端未支持)
    case SSL_PHA_EXT_RECEIVED:    → OK (可以请求)
    case SSL_PHA_REQUEST_PENDING: → REQUEST_PENDING (已在等待中)
    case SSL_PHA_REQUESTED:       → REQUEST_SENT (上一次请求尚未完成)
    }

    ssl->post_handshake_auth = SSL_PHA_REQUEST_PENDING;

    // 验证 verify_mode 和 algorithm_auth 是否允许发送 CertReq
    if (!send_certificate_request(ssl)) {
        ssl->post_handshake_auth = SSL_PHA_EXT_RECEIVED;  // 恢复
        → INVALID_CONFIG
    }

    ossl_statem_set_in_init(ssl, 1);  // 重新进入握手状态
    return 1;
}
```

### 4.2 send_certificate_request() 条件 (statem_srvr.c:370)

```c
static int send_certificate_request(SSL *s) {
    return (s->verify_mode & SSL_VERIFY_PEER)
           // TLS 1.3 PHA 需要设置 SSL_VERIFY_POST_HANDSHAKE 或者正在处理 PHA
           && (!SSL_IS_TLS13(s) || !(s->verify_mode & SSL_VERIFY_POST_HANDSHAKE)
               || s->post_handshake_auth == SSL_PHA_REQUEST_PENDING)
           // CLIENT_ONCE: 第二次不再请求
           && (s->certreqs_sent < 1 || !(s->verify_mode & SSL_VERIFY_CLIENT_ONCE))
           ...;
}
```

## 5. 服务端状态机流程

### 5.1 Write Transition (statem_srvr.c:432)

```
TLS_ST_OK:
  if post_handshake_auth == REQUEST_PENDING:
    → TLS_ST_SW_CERT_REQ  // 发送 CertificateRequest

TLS_ST_SW_CERT_REQ:
  if post_handshake_auth == REQUEST_PENDING:
    post_handshake_auth = REQUESTED
    → TLS_ST_OK  // 回到 OK 等待客户端响应
```

### 5.2 CertificateRequest 构造 (statem_srvr.c:2728)

PHA 的 CertificateRequest 包含一个 **随机 32 字节 context**：

```c
if (s->post_handshake_auth == SSL_PHA_REQUEST_PENDING) {
    s->pha_context_len = 32;
    s->pha_context = OPENSSL_malloc(32);
    RAND_bytes_ex(s->ctx->libctx, s->pha_context, 32, 0);
    WPACKET_sub_memcpy_u8(pkt, s->pha_context, 32);

    // 恢复握手摘要
    tls13_restore_handshake_digest_for_pha(s);
}
```

context 的作用：绑定 Certificate 消息到特定的 CertificateRequest（RFC 8446 要求）。

### 5.3 Post-work for CertificateRequest (statem_srvr.c:969)

```c
case TLS_ST_SW_CERT_REQ:
    if (post_handshake_auth == REQUEST_PENDING) {
        statem_flush(s);  // 确保消息已发送
    }
```

### 5.4 Read Transition — 接收客户端响应 (statem_srvr.c:130)

```
TLS_ST_OK:
  if mt == SSL3_MT_CERTIFICATE && post_handshake_auth == REQUESTED:
    → TLS_ST_SR_CERT  // 接收客户端证书

  // 之后正常流程: SR_CERT → SR_CERT_VRFY → SR_FINISHED
```

### 5.5 收到 Finished 后 (statem_srvr.c:504)

```c
case TLS_ST_SR_FINISHED:
    if (post_handshake_auth == REQUESTED) {
        post_handshake_auth = EXT_RECEIVED;  // 恢复，允许再次 PHA
    }
```

### 5.6 处理证书时的 Session 复制 (statem_srvr.c:3543)

```c
if (s->post_handshake_auth == SSL_PHA_REQUESTED) {
    // Session 可能已在缓存中，需要复制避免并发问题
    new_sess = ssl_session_dup(s->session, 0);
    SSL_SESSION_free(s->session);
    s->session = new_sess;
}
```

## 6. 客户端状态机流程

### 6.1 Read Transition — 收到 CertificateRequest (statem_clnt.c:169)

```
TLS_ST_OK:
  if mt == SSL3_MT_CERTIFICATE_REQUEST:
    if post_handshake_auth == EXT_SENT:
      post_handshake_auth = REQUESTED
      tls13_restore_handshake_digest_for_pha(s)
      → TLS_ST_CR_CERT_REQ
```

### 6.2 处理 CertificateRequest (statem_clnt.c:2440)

```c
MSG_PROCESS_RETURN tls_process_certificate_request(SSL *s, ...) {
    ...
    // 在 PHA 模式下，立即处理（不等 CertificateVerify）
    if (SSL_IS_TLS13(s) && s->post_handshake_auth != SSL_PHA_REQUESTED)
        return MSG_PROCESS_CONTINUE_READING;  // 初始握手：等待更多消息

    return MSG_PROCESS_CONTINUE_PROCESSING;   // PHA：立即准备证书
}
```

### 6.3 Write Transition — 发送响应 (statem_clnt.c:422)

```
TLS_ST_CR_CERT_REQ:
  if post_handshake_auth == REQUESTED:
    → TLS_ST_CW_CERT  // 发送 Certificate
    → TLS_ST_CW_CERT_VRFY  // 发送 CertificateVerify  
    → TLS_ST_CW_FINISHED  // 发送 Finished
```

### 6.4 Certificate 构造 (statem_clnt.c:3492)

```c
int tls_construct_client_certificate(SSL *s, WPACKET *pkt) {
    if (SSL_IS_TLS13(s)) {
        if (s->pha_context == NULL) {
            WPACKET_put_bytes_u8(pkt, 0);  // 初始握手: 空 context
        } else {
            // PHA: 使用 CertificateRequest 中的 context
            WPACKET_sub_memcpy_u8(pkt, s->pha_context, s->pha_context_len);
        }
    }
    ...
}
```

### 6.5 Finished 后恢复状态 (statem_lib.c:1073)

```c
// tls_finish_handshake() 中
if (SSL_IS_TLS13(s) && !s->server
        && s->post_handshake_auth == SSL_PHA_REQUESTED)
    s->post_handshake_auth = SSL_PHA_EXT_SENT;  // 恢复，允许下次 PHA
```

### 6.6 关键设计：不设置 cleanuphand

```c
// tls_construct_finished() (statem_lib.c:570)
if (!s->server && s->post_handshake_auth != SSL_PHA_REQUESTED)
    s->statem.cleanuphand = 1;  // 正常握手才清理
```

PHA 期间**不设置** `cleanuphand`，因为这不是一次完整的新握手——只是在现有连接上追加认证。

## 7. 密钥关系

### 7.1 PHA 不改变流量密钥

PHA 过程中的消息（CertificateRequest、Certificate、CertificateVerify、Finished）使用**当前应用数据流量密钥**加密，不会触发 Key Update。

### 7.2 Finished 验证

PHA 的 Finished 消息使用与初始握手相同的 `finished_key`，但基于**恢复并更新后的握手摘要**计算 verify_data。

### 7.3 服务端收到 PHA Finished 不切换读密钥

```c
// statem_lib.c:854
if (s->server) {
    if (s->post_handshake_auth != SSL_PHA_REQUESTED &&
            !change_cipher_state(SSL3_CC_APPLICATION | SERVER_READ)) {
        ...
    }
    // PHA 时跳过 change_cipher_state！
}
```

## 8. 完整时序图

```
Client                                       Server
  |                                            |
  |=== Application Data (encrypted) =========>|
  |<== Application Data (encrypted) ==========|
  |                                            |
  |                                            |  [应用调用 SSL_verify_client_post_handshake()]
  |<--- CertificateRequest (context=random) --|  [PHA_REQUEST_PENDING → PHA_REQUESTED]
  |     [PHA_EXT_SENT → PHA_REQUESTED]         |
  |     [restore handshake digest]             |  [restore handshake digest]
  |                                            |
  |--- Certificate (context=random) --------->|
  |--- CertificateVerify ------------------->|
  |--- Finished ----------------------------->|  [PHA_REQUESTED → PHA_EXT_RECEIVED]
  |     [PHA_REQUESTED → PHA_EXT_SENT]        |  (session 替换为 dup)
  |                                            |
  |=== Application Data (same keys) =========>|  [可以再次 PHA]
```

## 9. Pre-work for Certificate (客户端)

```c
// statem_clnt.c:3434 (pre_work_pre_client_hello → pre_work for CW_CERT)
if (s->post_handshake_auth == SSL_PHA_REQUESTED) {
    return WORK_FINISHED_STOP;  // 需要应用提供证书
}
```

`WORK_FINISHED_STOP` 表示暂停状态机，返回给应用，让应用通过回调提供证书。随后应用调用 `SSL_write()`/`SSL_do_handshake()` 恢复。

## 10. 关键设计要点

| 要点 | 说明 |
|------|------|
| 可重复 PHA | 每次完成后状态恢复到 `EXT_RECEIVED`/`EXT_SENT`，支持多次 PHA |
| 摘要保存/恢复 | `pha_dgst` 保存握手完成时的摘要，PHA 时恢复再追加 |
| 随机 context | 服务端生成 32 字节随机 context，绑定请求与响应 |
| 无密钥变更 | PHA 消息使用现有应用流量密钥，不触发 Key Update |
| Session 复制 | 服务端收到新证书时 dup session（避免缓存中旧 session 被修改）|
| 不清理握手 | `cleanuphand=0`，不重置连接状态 |
| SSL_VERIFY_POST_HANDSHAKE | 需配合 SSL_VERIFY_PEER 使用，仅在 PHA 时请求证书 |

## 11. 源码索引

| 组件 | 文件 | 行号 | 说明 |
|------|------|------|------|
| SSL_PHA_STATE enum | ssl_local.h | 452 | 状态定义 |
| post_handshake_auth 字段 | ssl_local.h | 1724 | SSL 结构体中的状态 |
| SSL_verify_client_post_handshake | ssl_lib.c | 5807 | 服务端触发 PHA 的 API |
| SSL_set_post_handshake_auth | ssl_lib.c | 5802 | 客户端启用 PHA |
| 客户端发送扩展 | extensions_clnt.c | 1171 | 构造 post_handshake_auth ext |
| 服务端解析扩展 | extensions_srvr.c | 1209 | 解析并设置 EXT_RECEIVED |
| 保存摘要 | statem_lib.c | 2369 | tls13_save_handshake_digest_for_pha |
| 恢复摘要 | statem_lib.c | 2396 | tls13_restore_handshake_digest_for_pha |
| 客户端收到 CertReq | statem_clnt.c | 169 | read_transition 中的 PHA 处理 |
| 客户端 write transition | statem_clnt.c | 422 | CR_CERT_REQ → CW_CERT |
| 服务端构造 CertReq | statem_srvr.c | 2728 | 生成随机 context + 恢复摘要 |
| 服务端 write transition | statem_srvr.c | 432 | OK → SW_CERT_REQ → OK |
| 服务端 read transition | statem_srvr.c | 130 | OK 状态接收 Certificate |
| 服务端收到 Finished | statem_srvr.c | 504 | REQUESTED → EXT_RECEIVED |
| Session 复制 | statem_srvr.c | 3543 | ssl_session_dup 避免缓存污染 |
| 客户端 Certificate context | statem_clnt.c | 3492 | 写入 PHA context |
| cleanuphand 跳过 | statem_lib.c | 570 | PHA 时不清理握手状态 |
| 不切换读密钥 | statem_lib.c | 854 | PHA Finished 不触发 cipher change |
| 客户端完成后恢复 | statem_lib.c | 1073 | PHA_REQUESTED → PHA_EXT_SENT |
| send_certificate_request | statem_srvr.c | 370 | 检查 verify_mode 等条件 |
