# OpenSSL TLS 1.3 PSK 会话复用深度分析

## 概述

TLS 1.3 废弃了 TLS 1.2 的 Session ID / Session Ticket 恢复机制，统一使用 **Pre-Shared Key (PSK)** 完成会话复用。PSK 来源有两种：
1. **Resumption PSK** — 从上次连接的 NewSessionTicket 派生
2. **External PSK** — 应用层预配置的共享密钥

## 核心数据结构

```
SSL_SESSION {
    master_key[]           // PSK 值（resumption: HKDF-Expand-Label 派生; external: 预置）
    master_key_length      // PSK 长度 (32/48 字节取决于 Hash)
    cipher                 // 关联的密码套件 (决定 Hash 算法)
    time                   // Session 创建时间
    timeout                // Session 有效期
    ext.tick_age_add       // 随机 obfuscated age 偏移量
    ext.max_early_data     // 0-RTT 最大数据量 (0 = 禁止)
    ssl_version            // TLS1_3_VERSION
    early_secret[]         // 客户端为 external PSK 缓存的 early_secret
}

SSL {
    session                // 主 session (resumption ticket)
    psksession             // external PSK session
    ext.tick_identity      // 被选中的 PSK 索引
    ext.psk_kex_mode       // 协商的 PSK 密钥交换模式
    ext.early_data_ok      // 是否允许 0-RTT
    hit                    // 标记 PSK 恢复成功
    early_secret[]         // 当前连接的 early_secret
}
```

## 一、PSK 值的派生 (NewSessionTicket → PSK)

**位置**: `statem_srvr.c:3869-3927`

服务端在握手完成后发送 NewSessionTicket，其中包含：
- `ticket`: 加密的 session 数据（或 stateful 模式下的 session ID）
- `ticket_age_add`: 随机 32-bit 值，用于混淆 ticket 年龄
- `ticket_nonce`: 递增的 nonce (每个 ticket 不同)

**PSK 派生公式**:
```
PSK = HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length)
```

代码实现:
```c
// statem_srvr.c:3917
tls13_hkdf_expand(s, md, s->resumption_master_secret,
                  "resumption", sizeof("resumption") - 1,
                  tick_nonce, TICKET_NONCE_SIZE,
                  s->session->master_key, hashlen, 1);
```

- `resumption_master_secret` 在上次连接 Finished 后计算: `Derive-Secret(master_secret, "res master", Hash(全部握手消息))`
- PSK 存储在 `session->master_key` 供下次连接使用

## 二、客户端 PSK 扩展构造

### 2.1 psk_key_exchange_modes 扩展

**位置**: `extensions_clnt.c:566` — `tls_construct_ctos_psk_kex_modes()`

```
psk_kex_modes = {
    psk_dhe_ke (0x01)     // 始终发送: PSK + (EC)DHE 前向安全
    psk_ke     (0x00)     // 仅当 SSL_OP_ALLOW_NO_DHE_KEX 时发送: 纯 PSK
}
```

### 2.2 pre_shared_key 扩展

**位置**: `extensions_clnt.c:973` — `tls_construct_ctos_psk()`

**Identity 列表构造**:
```
identities = {
    [0] resumption_ticket: { identity = ticket_data, obfuscated_age }   // 优先
    [1] external_psk:      { identity = psk_id, obfuscated_age = 0 }    // 可选
}
```

**Obfuscated Ticket Age 计算**:
```c
// extensions_clnt.c: 计算混淆后的 ticket 年龄
agems = (now - session->time - 1) * 1000 + session->ext.tick_age_add;
```
- `(now - session->time - 1) * 1000` = 实际毫秒年龄（减1秒抵消舍入）
- `+ tick_age_add` = 加上服务端给的随机偏移，防止被动观察者关联 ticket

**Binder 计算**:
```c
// extensions_clnt.c:1151-1163
tls_psk_do_binder(s, mdres, msgstart, binderoffset, NULL, resbinder, s->session, 1, 0);
tls_psk_do_binder(s, mdpsk, msgstart, binderoffset, NULL, pskbinder, s->psksession, 1, 1);
```

## 三、Binder 计算详解

**位置**: `extensions.c:1435` — `tls_psk_do_binder()`

Binder 是对 ClientHello 截断消息的 HMAC，证明客户端确实持有 PSK。

**计算步骤**:
```
1. early_secret     = HKDF-Extract(0, PSK)
2. binder_key       = Derive-Secret(early_secret, label, Hash(""))
                      label = "res binder" (resumption) / "ext binder" (external)
3. finished_key     = HKDF-Expand-Label(binder_key, "finished", "", Hash.length)
4. transcript_hash  = Hash(ClientHello[0..binder_offset])  // 截断到 binder 列表之前
5. binder           = HMAC(finished_key, transcript_hash)
```

代码路径:
```c
// 1. 派生 early_secret
tls13_generate_secret(s, md, NULL, sess->master_key, sess->master_key_length, early_secret);

// 2. 空消息 hash → binder_key
EVP_DigestInit_ex(mctx, md, NULL);
EVP_DigestFinal_ex(mctx, hash, NULL);  // hash = Hash("")
tls13_hkdf_expand(s, md, early_secret, label, labelsize, hash, hashsize, binderkey, hashsize, 1);

// 3. finished_key
tls13_derive_finishedkey(s, md, binderkey, finishedkey, hashsize);

// 4. 截断的 ClientHello hash
EVP_DigestUpdate(mctx, msgstart, binderoffset);
EVP_DigestFinal_ex(mctx, hash, NULL);

// 5. HMAC
EVP_DigestSignInit_ex(mctx, NULL, md_name, ..., mackey, NULL);
EVP_DigestSignUpdate(mctx, hash, hashsize);
EVP_DigestSignFinal(mctx, binderout, &bindersize);
```

**HelloRetryRequest 场景**:
- 如果是重试后的第二次 ClientHello，transcript_hash 包含第一次 ClientHello + HRR 的合成 hash
- 服务端验证时需要剥离第二次 ClientHello 消息

## 四、服务端 PSK 验证

### 4.1 PSK KEX 模式解析

**位置**: `extensions_srvr.c:540` — `tls_parse_ctos_psk_kex_modes()`

```c
while (PACKET_get_1(&psk_kex_modes, &mode)) {
    if (mode == TLSEXT_KEX_MODE_KE_DHE)
        s->ext.psk_kex_mode |= TLSEXT_KEX_MODE_FLAG_KE_DHE;  // PSK + DHE
    else if (mode == TLSEXT_KEX_MODE_KE
            && (s->options & SSL_OP_ALLOW_NO_DHE_KEX) != 0)
        s->ext.psk_kex_mode |= TLSEXT_KEX_MODE_FLAG_KE;      // 纯 PSK（需要服务端显式允许）
}
```

### 4.2 PSK Identity 查找与验证

**位置**: `extensions_srvr.c:977` — `tls_parse_ctos_psk()`

服务端遍历客户端发来的 identity 列表，按优先级尝试：

**查找路径 (3种)**:

| 优先级 | 方法 | 说明 |
|--------|------|------|
| 1 | `psk_find_session_cb` | 新式回调，直接返回 SSL_SESSION |
| 2 | `psk_server_callback` | 旧式回调 (TLS 1.2 兼容)，返回 PSK 字节，默认 AES-128-GCM-SHA256 |
| 3 | Ticket 解密 | `tls_decrypt_ticket()` 或 `tls_get_stateful_ticket()` |

**Ticket 解密 vs Stateful 查找**:
```c
if ((s->options & SSL_OP_NO_TICKET) != 0
        || (s->max_early_data > 0 && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0))
    ret = tls_get_stateful_ticket(s, &identity, &sess);   // 用 session ID 查缓存
else
    ret = tls_decrypt_ticket(s, ...);                      // 解密自包含 ticket
```

- 启用 anti-replay 保护时强制 stateful（因为需要从缓存中原子删除来防重放）
- `SSL_OP_NO_TICKET` 时也用 stateful

**Anti-Replay 检查**:
```c
// extensions_srvr.c:1121-1127
if (s->max_early_data > 0
        && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0
        && !SSL_CTX_remove_session(s->session_ctx, sess)) {
    // remove_session 失败说明已被使用过 → 拒绝
    SSL_SESSION_free(sess);
    sess = NULL;
    continue;
}
```

**Ticket Age 验证** (仅对 0-RTT 有效):
```c
// extensions_srvr.c:1130-1153
agesec = now - (uint32_t)sess->time;
agems = agesec * 1000;
ticket_age -= sess->ext.tick_age_add;  // 去掉 obfuscation

if (id == 0
        && sess->timeout >= (long)agesec          // 未过期
        && agems / 1000 == agesec                 // 无溢出
        && ticket_age <= agems + 1000             // 客户端年龄 ≤ 服务端年龄+1s
        && ticket_age + TICKET_AGE_ALLOWANCE >= agems + 1000) {  // 差值在容许范围内
    s->ext.early_data_ok = 1;  // 允许 0-RTT
}
```

- `TICKET_AGE_ALLOWANCE` 容许一定的时钟偏差
- 只有 identity index=0 (第一个) 才能用于 0-RTT

**Cipher 兼容性检查**:
```c
// extensions_srvr.c:1156-1167
md = ssl_md(s->ctx, sess->cipher->algorithm2);
if (!EVP_MD_is_a(md, EVP_MD_get0_name(ssl_md(s->ctx, s->s3.tmp.new_cipher->algorithm2)))) {
    // Hash 不匹配 → 跳过此 PSK
    SSL_SESSION_free(sess);
    sess = NULL;
    continue;
}
```

**Binder 验证**:
```c
// extensions_srvr.c:1192-1194
tls_psk_do_binder(s, md, s->init_buf->data, binderoffset,
                  PACKET_data(&binder), NULL, sess, 0/*verify*/, ext);
```
- `sign=0` 表示验证模式：计算 binder → `CRYPTO_memcmp` 比较

### 4.3 服务端 PSK 响应

**位置**: `extensions_srvr.c:1891` — `tls_construct_stoc_psk()`

```c
// 仅当 s->hit (PSK 匹配成功) 时发送
WPACKET_put_bytes_u16(pkt, s->ext.tick_identity);  // 选中的 PSK 索引
```

## 五、客户端处理服务端 PSK 响应

**位置**: `extensions_clnt.c:1923` — `tls_parse_stoc_psk()`

```c
if (identity == 0 && (s->psksession == NULL || s->ext.tick_identity == 2)) {
    // 选中了 resumption ticket
    s->hit = 1;
    SSL_SESSION_free(s->psksession);
    s->psksession = NULL;
} else {
    // 选中了 external PSK
    // 复制 early_secret (如果未被 early_data 使用已计算过)
    memcpy(s->early_secret, s->psksession->early_secret, EVP_MAX_MD_SIZE);
    s->session = s->psksession;
    s->psksession = NULL;
    s->hit = 1;
}
```

## 六、密钥调度: PSK → Key Schedule

### 6.1 TLS 1.3 密钥调度全貌

```
                    PSK (from ticket or external)
                     │
                     ▼
early_secret = HKDF-Extract(0, PSK)          ← 在 binder 计算时已完成
                     │
        ┌────────────┼────────────────────┐
        ▼            ▼                    ▼
   binder_key   client_early_traffic   early_exporter_master
                (0-RTT 数据加密)
                     │
                     ▼
            Derive-Secret(early_secret, "derived", Hash(""))
                     │
                     ▼ (作为 salt)
handshake_secret = HKDF-Extract(derived, DHE_shared_secret | zeros)
                     │                              ▲
                     │                   PSK+DHE: 用 ECDHE 共享密钥
                     │                   PSK-only: 用全零 (长度=Hash.length)
                     ▼
        ┌────────────┼────────────────┐
        ▼            ▼                ▼
  client_hs_traffic  server_hs_traffic
  (加密握手消息)     (加密握手消息)
                     │
                     ▼
            Derive-Secret(handshake_secret, "derived", Hash(""))
                     │
                     ▼
master_secret = HKDF-Extract(derived, 0)
                     │
        ┌────────────┼───────────────────────┐
        ▼            ▼                       ▼
  client_app_traffic  server_app_traffic  resumption_master_secret
  (应用数据加密)     (应用数据加密)        → 派生下一轮 PSK
```

### 6.2 PSK-only vs PSK+DHE 的区别

**位置**: `extensions_srvr.c:1603-1617`

```c
// 服务端 key_share 构造
if (ckey == NULL) {
    // 客户端没发 key_share → PSK-only 恢复
    if (!s->hit || !tls13_generate_handshake_secret(s, NULL, 0))
        return EXT_RETURN_FAIL;
    return EXT_RETURN_NOT_SENT;  // 不发送 key_share
}
if (s->hit && (s->ext.psk_kex_mode & TLSEXT_KEX_MODE_FLAG_KE_DHE) == 0) {
    // PSK 命中 + 客户端不支持 DHE → PSK-only
    return EXT_RETURN_NOT_SENT;
}
// 否则: PSK+DHE，正常做 ECDHE 并调用 ssl_derive()
```

**客户端** (`extensions.c:1420`):
```c
// final_key_share — 客户端侧
if (!sent && !tls13_generate_handshake_secret(s, NULL, 0)) {
    // 服务端没发 key_share → PSK-only，handshake_secret 用 zeros 作为 IKM
    return 0;
}
```

**核心差异**:
| | PSK + DHE | PSK-only |
|---|---|---|
| 前向安全 | ✅ 每次连接新 ECDHE | ❌ PSK 泄露则可解密 |
| ServerHello key_share | 包含 | 不包含 |
| handshake_secret IKM | DHE 共享密钥 | 全零 |
| 适用场景 | 默认模式 | 低延迟 (如 0-RTT 后续) |

### 6.3 `tls13_generate_secret` 的参数映射

```c
int tls13_generate_secret(s, md, prevsecret, insecret, insecretlen, outsecret)
// early_secret:      prevsecret=NULL,         insecret=PSK,   out=early_secret
// handshake_secret:  prevsecret=early_secret,  insecret=DHE|NULL, out=handshake_secret
// master_secret:     prevsecret=handshake_secret, insecret=NULL, out=master_secret
```

内部使用 `HKDF-Extract`:
- `salt` = Derive-Secret(prevsecret, "derived", Hash(""))  (若 prevsecret!=NULL)
- `IKM` = insecret (若为 NULL，HKDF 内部用全零)

## 七、0-RTT 与 PSK 的关系

### 7.1 0-RTT 依赖条件

0-RTT 只有在 PSK 恢复成功时才可能:
```
0-RTT 允许条件:
1. PSK identity index == 0 (第一个 identity)
2. Ticket age 在容许范围内
3. session->ext.max_early_data > 0
4. anti-replay 检查通过 (如启用)
5. ALPN 协议一致
```

### 7.2 early_secret 的复用

- 0-RTT 加密密钥从 `client_early_traffic_secret` 派生
- `client_early_traffic_secret = Derive-Secret(early_secret, "c e traffic", Hash(ClientHello))`
- 这个 early_secret 在 binder 计算时已经产生，0-RTT 直接复用

### 7.3 External PSK 与 0-RTT

```c
// extensions.c:1465-1469 (binder 计算中)
if (external && s->early_data_state == SSL_EARLY_DATA_CONNECTING
        && s->session->ext.max_early_data == 0
        && sess->ext.max_early_data > 0)
    usepskfored = 1;  // external PSK 用于 early_data
```

## 八、完整 PSK 恢复时序

```
Client                                             Server
  │                                                   │
  │── ClientHello ──────────────────────────────────>│
  │   + psk_key_exchange_modes: [psk_dhe_ke, psk_ke]  │
  │   + key_share: [X25519 公钥]                      │
  │   + pre_shared_key:                               │
  │     identities: [{ticket, obfuscated_age}]        │
  │     binders: [HMAC(finished_key, Hash(CH[..]))]   │
  │                                                   │
  │   [如果 early_data_ok:]                            │
  │── (0-RTT 应用数据) ─────────────────────────────>│
  │                                                   │
  │                                                   │ 1. 解析 psk_kex_modes
  │                                                   │ 2. 查找 PSK (ticket解密/回调)
  │                                                   │ 3. 验证 binder
  │                                                   │ 4. 检查 cipher hash 兼容
  │                                                   │ 5. 计算 early_secret (若 0-RTT)
  │                                                   │ 6. 执行 ECDHE (若 DHE 模式)
  │                                                   │ 7. 计算 handshake_secret
  │                                                   │
  │<────────────────────────── ServerHello ──────────│
  │                           + key_share (DHE 模式)  │
  │                           + pre_shared_key: {0}   │
  │                                                   │
  │<───────── {EncryptedExtensions} ────────────────│
  │           [+ early_data 如果接受 0-RTT]           │
  │<───────── {Finished} ───────────────────────────│
  │                                                   │
  │── [EndOfEarlyData] (如果有 0-RTT) ─────────────>│
  │── {Finished} ───────────────────────────────────>│
  │                                                   │
  │<════════ Application Data ════════════════════>│
  │                                                   │
  │<───────── [NewSessionTicket] ───────────────────│  (为下次连接准备新 PSK)
```

## 九、Stateful vs Stateless Ticket

| | Stateless (默认) | Stateful |
|---|---|---|
| Ticket 内容 | 加密的完整 session 数据 | 32字节 session ID |
| 服务端存储 | 无 (self-contained) | session 缓存 |
| Anti-replay | 无法单独保证 | 原子 remove 保证 |
| 启用条件 | 默认 | `SSL_OP_NO_TICKET` 或开启 anti-replay |
| 查找函数 | `tls_decrypt_ticket()` | `tls_get_stateful_ticket()` → `lookup_sess_in_cache()` |

## 十、与 TLS 1.2 恢复的对比

| 特性 | TLS 1.2 Session Resumption | TLS 1.3 PSK |
|------|---------------------------|-------------|
| 恢复方式 | Session ID 或 Session Ticket | 统一 PSK 扩展 |
| 前向安全 | ❌ (直接复用 master_secret) | ✅ PSK+DHE 模式 |
| 0-RTT | ❌ 不支持 | ✅ 首个 identity |
| 密钥派生 | 无变化，直接用 master_secret | 完整 key schedule 重算 |
| 服务端认证 | 无 (信任旧 session) | Finished 验证 |
| Ticket 刷新 | 需显式请求 | 每次自动发新 NewSessionTicket |
| External PSK | 不支持 | ✅ 支持 |
| Binder | 无 | ✅ 证明 PSK 持有 |

## 十一、关键安全属性

1. **Binder 防篡改**: 截断 ClientHello 的 HMAC 防止中间人替换 PSK identity
2. **Obfuscated Age**: tick_age_add 随机化防止被动观察者跟踪用户
3. **Anti-Replay (0-RTT)**: stateful 原子删除 + ticket age 窗口检查
4. **前向安全**: PSK+DHE 确保即使 PSK 泄露，历史流量安全
5. **Cipher Hash 绑定**: PSK 必须与协商 cipher 的 Hash 匹配，防止降级

## 文件索引

| 功能 | 文件 | 行号 |
|------|------|------|
| PSK KEX modes 客户端构造 | extensions_clnt.c | 566 |
| PSK identity+binder 客户端构造 | extensions_clnt.c | 973-1169 |
| 客户端解析服务端 PSK | extensions_clnt.c | 1923 |
| PSK KEX modes 服务端解析 | extensions_srvr.c | 540 |
| PSK identity 服务端验证 | extensions_srvr.c | 977-1207 |
| 服务端 PSK 响应 | extensions_srvr.c | 1891 |
| Binder 计算/验证 | extensions.c | 1435-1613 |
| final_psk 后处理 | extensions.c | 1693 |
| final_key_share (PSK-only路径) | extensions.c | 1414-1424 |
| Stateful ticket 查找 | extensions_srvr.c | 949-975 |
| tls13_generate_secret (HKDF-Extract) | tls13_enc.c | 159-221 |
| tls13_generate_handshake_secret | tls13_enc.c | 228-235 |
| PSK 从 resumption_master_secret 派生 | statem_srvr.c | 3917-3927 |
| key_share 服务端 (PSK-only 判定) | extensions_srvr.c | 1603-1617 |
