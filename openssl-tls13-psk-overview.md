# OpenSSL TLS 1.3 PSK 会话复用全景总结

## 文档索引

本系列分析覆盖了 TLS 1.3 基于 PSK 密钥的通信复用的完整生命周期:

| 序号 | 文档 | 主题 |
|------|------|------|
| 1 | [openssl-tls13-psk-resumption-analysis.md](openssl-tls13-psk-resumption-analysis.md) | PSK 核心机制: 身份构造、Binder 计算/验证、密钥调度 |
| 2 | [openssl-tls13-anti-replay-analysis.md](openssl-tls13-anti-replay-analysis.md) | 0-RTT Anti-Replay: 原子删除、时间窗口、Stateful 强制 |
| 3 | [openssl-session-ticket-encryption-analysis.md](openssl-session-ticket-encryption-analysis.md) | Ticket 加密/解密: AES-256-CBC + HMAC-SHA256, STEK 轮换 |
| 4 | [openssl-session-asn1-serialization-analysis.md](openssl-session-asn1-serialization-analysis.md) | Session 序列化: 20字段 ASN.1 结构, i2d/d2i |
| 5 | [openssl-tls13-key-update-analysis.md](openssl-tls13-key-update-analysis.md) | Key Update: 应用数据阶段密钥轮换 |

---

## 全生命周期概览

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    TLS 1.3 PSK 会话复用全生命周期                         │
└─────────────────────────────────────────────────────────────────────────┘

═══ 第一次连接 (Full Handshake) ═══════════════════════════════════════════

  Client                                             Server
    │ ClientHello + key_share                           │
    │──────────────────────────────────────────────────>│
    │                          ServerHello + key_share  │
    │<──────────────────────────────────────────────────│
    │                      {EncryptedExts, Cert, Fin}   │
    │<──────────────────────────────────────────────────│
    │ {Finished}                                        │
    │──────────────────────────────────────────────────>│
    │                                                   │
    │ ←── 计算 resumption_master_secret ───→           │
    │                                                   │
    │                  [NewSessionTicket #1]            │
    │<──────────────────────────────────────────────────│
    │   ticket_lifetime, ticket_age_add, ticket_nonce   │
    │   ticket = AES-256-CBC(i2d(session)) + HMAC      │
    │                                                   │
    │                  [NewSessionTicket #2]            │
    │<──────────────────────────────────────────────────│
    │                                                   │
    │ 客户端存储:                                       │
    │   PSK = HKDF-Expand-Label(res_master, "resumption", nonce, hashlen)
    │   ticket_age_add (obfuscation)                    │
    │   max_early_data (0-RTT 容量)                     │

═══ PSK 复用连接 (Resumption) ═════════════════════════════════════════════

  Client                                             Server
    │                                                   │
    │ ClientHello:                                      │
    │   + psk_key_exchange_modes: [psk_dhe_ke, psk_ke]  │
    │   + key_share: [X25519 公钥]                      │
    │   + early_data (如果允许)                          │
    │   + pre_shared_key:                               │
    │       identity: ticket_data                       │
    │       obfuscated_age: (now-created)*1000 + age_add│
    │       binder: HMAC(finished_key, Hash(CH[..]))    │
    │──────────────────────────────────────────────────>│
    │                                                   │
    │   [0-RTT Application Data]                        │
    │──────────────────────────────────────────────────>│
    │                                                   │ ┌─────────────────┐
    │                                                   │ │ 1. Ticket 解密  │
    │                                                   │ │    或缓存查找   │
    │                                                   │ │ 2. Anti-Replay  │
    │                                                   │ │    原子删除     │
    │                                                   │ │ 3. Age 验证     │
    │                                                   │ │ 4. Cipher 匹配  │
    │                                                   │ │ 5. Binder 验证  │
    │                                                   │ │ 6. ECDHE 协商   │
    │                                                   │ └─────────────────┘
    │                                                   │
    │           ServerHello + key_share + psk(idx=0)    │
    │<──────────────────────────────────────────────────│
    │             {EncryptedExtensions [+early_data]}   │
    │<──────────────────────────────────────────────────│
    │             {Finished}                            │
    │<──────────────────────────────────────────────────│
    │                                                   │
    │ [EndOfEarlyData] (如果有 0-RTT)                   │
    │──────────────────────────────────────────────────>│
    │ {Finished}                                        │
    │──────────────────────────────────────────────────>│
    │                                                   │
    │ ═══ Application Data (用新密钥) ═══              │
    │<════════════════════════════════════════════════=>│
    │                                                   │
    │                  [NewSessionTicket] (新 PSK)      │
    │<──────────────────────────────────────────────────│

═══ 应用数据阶段 Key Update ═══════════════════════════════════════════════

    │                                                   │
    │ KeyUpdate(update_requested)                       │
    │──────────────────────────────────────────────────>│
    │   更新: client_secret_0 → client_secret_1        │
    │                                                   │
    │              KeyUpdate(update_not_requested)      │
    │<──────────────────────────────────────────────────│
    │                      更新: server_secret_0 → _1   │
    │   更新接收密钥: server_secret_1                    │
    │                                                   │
```

---

## 密钥调度全景 (Key Schedule)

```
PSK (来自上次连接的 NewSessionTicket 或 External)
 │
 ▼
early_secret = HKDF-Extract(0, PSK)
 │
 ├─→ binder_key = Derive-Secret(early_secret, "res binder"/"ext binder", "")
 │      └─→ Binder = HMAC(finished_key, Hash(truncated_CH))
 │
 ├─→ client_early_traffic_secret (0-RTT 加密)
 │
 ├─→ early_exporter_master_secret
 │
 ▼
Derive-Secret(early_secret, "derived", "")  ← salt
 │
 ▼
handshake_secret = HKDF-Extract(salt, DHE_shared_secret)
 │                                    ↑
 │                          PSK+DHE: ECDHE/X25519 共享密钥
 │                          PSK-only: 全零 (无前向安全!)
 │
 ├─→ client_handshake_traffic_secret
 ├─→ server_handshake_traffic_secret
 │
 ▼
Derive-Secret(handshake_secret, "derived", "")  ← salt
 │
 ▼
master_secret = HKDF-Extract(salt, 0)
 │
 ├─→ client_app_traffic_secret_0
 │      └─→ Key Update: secret_1 = Expand(secret_0, "traffic upd")
 │                       secret_2 = Expand(secret_1, "traffic upd") ...
 │
 ├─→ server_app_traffic_secret_0
 │      └─→ Key Update: (同上)
 │
 ├─→ exporter_master_secret
 │
 └─→ resumption_master_secret
        └─→ PSK = HKDF-Expand-Label(res_master, "resumption", nonce, hashlen)
              └─→ 存入 NewSessionTicket → 下次连接使用
```

---

## 安全属性总结

| 属性 | PSK+DHE (默认) | PSK-only | 说明 |
|------|----------------|----------|------|
| 前向安全 | ✅ | ❌ | DHE 提供每连接新密钥 |
| 重放防护 (0-RTT) | ✅ (anti-replay) | N/A | 原子删除 + age 验证 |
| PSK 持有证明 | ✅ (Binder) | ✅ | HMAC 校验 |
| 身份隐私 | ⚠️ (obfuscated age) | ⚠️ | ticket 本身可被追踪 |
| STEK 泄露影响 | 泄露 PSK, 但 DHE 保护历史流量 | 可解密全部 | 定期轮换 STEK |
| 跨服务器重放 | ❌ 需应用层方案 | N/A | OpenSSL 仅保证单机 |

---

## 配置关键选项

```c
// === 服务端配置 ===

// 允许 0-RTT (最大字节数)
SSL_CTX_set_max_early_data(ctx, 16384);

// 允许 PSK-only 模式 (无前向安全, 慎用!)
SSL_CTX_set_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);

// 禁用 anti-replay (多服务器/自定义方案时)
SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);

// 禁用 stateless ticket (强制 stateful)
SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

// 设置 STEK (集群共享)
unsigned char keys[80]; // key_name(16) + hmac(32) + aes(32)
SSL_CTX_set_tlsext_ticket_keys(ctx, keys, 80);

// 自定义 STEK 轮换回调
SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, my_ticket_key_cb);

// Session Ticket 数量 (默认2)
SSL_CTX_set_num_tickets(ctx, 2);

// === 客户端配置 ===

// 设置 external PSK
SSL_set_psk_find_session_callback(ssl, psk_cb);

// === 运行时操作 ===

// 主动密钥轮换
SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED);
```

---

## 典型部署架构

```
┌─ 生产环境 PSK 复用架构 ────────────────────────────────────────────┐
│                                                                      │
│  ┌─────────┐     ┌─────────┐     ┌─────────┐                       │
│  │ Server1 │     │ Server2 │     │ Server3 │                       │
│  │ (STEK=A)│     │ (STEK=A)│     │ (STEK=A)│  ← 共享 STEK         │
│  └────┬────┘     └────┬────┘     └────┬────┘                       │
│       │               │               │                             │
│       └───────────────┼───────────────┘                             │
│                       │                                              │
│              ┌────────┴────────┐                                    │
│              │   Load Balancer │                                    │
│              └────────┬────────┘                                    │
│                       │                                              │
│              ┌────────┴────────┐                                    │
│              │     Client      │                                    │
│              │ (持有 ticket)   │                                    │
│              └─────────────────┘                                    │
│                                                                      │
│  Anti-Replay 方案:                                                   │
│  A) 单机: OpenSSL 内置 (原子删除)                                    │
│  B) 集群: Redis SETNX + TTL                                         │
│  C) 简化: 禁止 0-RTT (max_early_data=0)                             │
│                                                                      │
│  STEK 轮换:                                                          │
│  - 定期生成新 STEK → 分发到所有节点                                   │
│  - 保留旧 STEK 用于解密 (ticket_key_evp_cb 返回 2 触发 renew)        │
│  - 建议轮换周期: 12-24 小时                                          │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 与 TLS 1.2 的对比总结

| 维度 | TLS 1.2 | TLS 1.3 PSK |
|------|---------|-------------|
| 恢复机制 | Session ID / Session Ticket | 统一 pre_shared_key 扩展 |
| 密钥复用 | 直接复用 master_secret | 完整 key schedule 重算 |
| 前向安全 | ❌ | ✅ (PSK+DHE) |
| 0-RTT | ❌ | ✅ |
| 服务端认证 | 无 | Finished 验证 |
| 密钥刷新 | Renegotiation (重握手) | Key Update (单条消息) |
| Binder | 无 | HMAC 证明 PSK 持有 |
| 防重放 | 无 (无 0-RTT) | Anti-Replay (Stateful + Age) |
| External PSK | 不支持 | ✅ |
| Ticket 加密 | AES-CBC + HMAC | 相同 |
| 会话有效期 | 由服务端策略决定 | RFC 最大 7 天 |

---

## 关键源文件速查

| 功能模块 | 主文件 | 辅助文件 |
|----------|--------|----------|
| PSK 扩展构造/解析 | extensions_clnt.c, extensions_srvr.c | extensions.c |
| Binder 计算/验证 | extensions.c:1435 | — |
| Key Schedule | tls13_enc.c | — |
| Key Update | tls13_enc.c:742, statem_lib.c:640 | — |
| Ticket 加密 | statem_srvr.c:3654 | — |
| Ticket 解密 | t1_lib.c:1776 | — |
| Session 序列化 | ssl_asn1.c | — |
| Session 缓存 | ssl_sess.c | ssl_lib.c:3700 |
| Anti-Replay | extensions_srvr.c:1120, ssl_sess.c:780 | — |
| 状态机 | statem_clnt.c, statem_srvr.c | statem.c |
