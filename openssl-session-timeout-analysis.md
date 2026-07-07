# OpenSSL Session Timeout 与 TLS 1.3 ticket_lifetime 关系分析

## 1. Timeout 层次结构

```
┌────────────────────────────────────────────────────────────────┐
│  RFC 8446 协议层                                                │
│  NewSessionTicket.ticket_lifetime (uint32, 秒)                  │
│  服务端→客户端: "这张 ticket 最多可以用这么久"                    │
└───────────────────────────┬────────────────────────────────────┘
                            │ 映射关系
┌───────────────────────────▼────────────────────────────────────┐
│  OpenSSL 实现层                                                 │
│                                                                 │
│  SSL_CTX.session_timeout ──→ SSL_SESSION.timeout               │
│  (全局默认, long)            (每个 session 的超时, time_t)       │
│                              ↓                                  │
│                  calc_timeout = time + timeout                   │
│                  (用于缓存过期判断)                               │
│                              ↓                                  │
│  NewSessionTicket 中写入 (uint32_t)session->timeout             │
│  客户端收到后存为 tick_lifetime_hint                             │
└─────────────────────────────────────────────────────────────────┘
```

## 2. 默认超时值

| 级别 | 字段 | 默认值 | 来源 |
|------|------|--------|------|
| SSL_SESSION 构造 | `ss->timeout` | 304秒 (5min+4s) | `SSL_SESSION_new()` |
| CTX 初始化覆盖 | `ctx->session_timeout` | 7200秒 (2小时) | `tls1_default_timeout()` |
| 实际使用 | `session->timeout` | 7200秒 | `ssl_get_new_session()` 中被覆盖 |
| RFC 8446 上限 | ticket_lifetime | 604800秒 (7天) | 协议规范 (非代码强制) |

### 超时初始化链路：

```c
// 1. SSL_CTX 创建时
SSL_CTX_new() {
    ret->session_timeout = meth->get_timeout();  // → tls1_default_timeout() = 7200
}

// 2. tls1_default_timeout (ssl/t1_lib.c:101)
long tls1_default_timeout(void) {
    return 60 * 60 * 2;  // 7200秒 = 2小时
}

// 3. 新 Session 创建时 (ssl/ssl_sess.c:436-440)
ssl_get_new_session() {
    if (ctx->session_timeout == 0)
        ss->timeout = SSL_get_default_timeout(s);  // 7200
    else
        ss->timeout = ctx->session_timeout;         // 用户自定义值
}
```

## 3. 服务端：ticket_lifetime 的写入

```c
// ssl/statem/statem_srvr.c:3630-3632
static int create_ticket_prequel(SSL *s, WPACKET *pkt, ...) {
    WPACKET_put_bytes_u32(pkt,
        (s->hit && !SSL_IS_TLS13(s))
            ? 0                             // TLS 1.2 resumed session → hint=0
            : (uint32_t)s->session->timeout // 新session 或 TLS 1.3 → 写入 timeout
    );
}
```

**关键逻辑**：
- **TLS 1.3**: 总是写入 `session->timeout` 作为 ticket_lifetime
- **TLS 1.2 新session**: 写入 `session->timeout`
- **TLS 1.2 resumed**: 写入 0 (advisory only)

### TLS 1.3 发送 NewSessionTicket 前重置 time：

```c
// ssl/statem/statem_srvr.c:3929
s->session->time = time(NULL);  // 重置创建时间为当前
```

## 4. 客户端：ticket_lifetime 的接收和使用

### 4.1 接收 (statem_clnt.c:2449-2528)

```c
tls_process_new_session_ticket() {
    PACKET_get_net_4(pkt, &ticket_lifetime_hint);  // 读 4 字节

    s->session->time = time(NULL);                  // 记录接收时间
    ssl_session_calculate_timeout(s->session);      // 计算过期时刻

    s->session->ext.tick_lifetime_hint = ticket_lifetime_hint;  // 存储 hint
    s->session->ext.tick_age_add = age_add;                     // 存储混淆因子
}
```

### 4.2 使用 — 构建 PSK 扩展时检查 (extensions_clnt.c:1034-1069)

```c
tls_construct_ctos_psk() {
    now = time(NULL);
    agesec = now - (uint32_t)s->session->time;      // 已过去的秒数

    if (agesec > 0) agesec--;                       // 保守估计

    // 关键检查: lifetime_hint 是否已过
    if (s->session->ext.tick_lifetime_hint < agesec) {
        // Ticket 已超过服务端声明的寿命 → 跳过此 ticket
        goto dopsksess;
    }

    // 计算 obfuscated_ticket_age
    agems = agesec * 1000;                          // 秒→毫秒
    agems += s->session->ext.tick_age_add;          // 加混淆值 (mod 2^32)
}
```

## 5. 服务端：验证 ticket age (extensions_srvr.c:1120-1150)

```c
tls_parse_ctos_psk() {
    // 从 ClientHello PSK 扩展中读取 obfuscated_ticket_age
    ticket_age = obfuscated_age;
    ticket_age -= sess->ext.tick_age_add;           // 去混淆

    // 与实际年龄比较
    now = time(NULL);
    agesec = now - sess->time;

    // TICKET_AGE_ALLOWANCE = 10000ms (10秒容差)
    if (agesec * 1000 != ticket_age  // 允许±10秒误差
        && ticket_age - agesec*1000 > TICKET_AGE_ALLOWANCE) {
        // 年龄不匹配 → 不允许 0-RTT (但仍可复用 PSK)
        s->ext.early_data_ok = 0;
    }
}
```

## 6. 超时生命周期时序图

```
服务端                                              客户端
  │                                                   │
  │  ssl_get_new_session()                            │
  │  session.timeout = ctx.session_timeout (7200s)    │
  │  session.time = now (T0)                          │
  │                                                   │
  │── NewSessionTicket ──────────────────────────────→│
  │   ticket_lifetime = session.timeout (7200)        │
  │   ticket_age_add = random_32bit                   │
  │                                                   │
  │   [服务端 session.time 重置为 T0]                  │ session.time = T1 (接收时刻)
  │                                                   │ tick_lifetime_hint = 7200
  │                                                   │ tick_age_add = random
  │                                                   │ calc_timeout = T1 + 7200
  │                                                   │
  │                    ... 经过 Δt 秒 ...              │
  │                                                   │
  │                                                   │ 发起新连接:
  │                                                   │   agesec = now - T1
  │                                                   │   if (tick_lifetime_hint < agesec)
  │                                                   │     → 不发送此 ticket (过期)
  │                                                   │   else
  │←── ClientHello + PSK ────────────────────────────│
  │    obfuscated_age = agesec*1000 + tick_age_add    │     → 发送 PSK identity
  │                                                   │
  │  验证:                                            │
  │  real_age = obfuscated_age - tick_age_add         │
  │  expected_age = (now - T0) * 1000                 │
  │  if |real_age - expected_age| > 10000ms           │
  │    → 拒绝 0-RTT (时钟偏差过大)                     │
  │                                                   │
```

## 7. 三个"超时"的区别

| 概念 | 字段 | 作用 | 判断方 |
|------|------|------|--------|
| **缓存过期** | `session.timeout` + `session.time` → `calc_timeout` | 从内部缓存中淘汰 | 服务端缓存管理 |
| **ticket_lifetime** | `tick_lifetime_hint` (= 发送时的 `session.timeout`) | 客户端判断是否还可以发送 | 客户端 |
| **ticket_age 验证** | `obfuscated_age` vs 服务端实际 age | 检测时钟偏差/重放 | 服务端验证 |

**重要关系**：
- `ticket_lifetime` 本质上就是服务端 `session.timeout` 的副本
- 服务端和客户端各自独立计时：服务端从发送 ticket 时开始计时(T0)，客户端从收到 ticket 时开始计时(T1)
- 网络延迟导致 T1 > T0，所以客户端 `agesec--` 做了 1 秒的保守补偿

## 8. 配置超时的方式

### 8.1 全局设置 (影响所有新 session)

```c
// 设置 CTX 级别超时 — 新创建的 session 继承此值
SSL_CTX_set_timeout(ctx, 3600);  // 1小时

// 这同时决定了发送给客户端的 ticket_lifetime
```

### 8.2 单个 Session 调整

```c
// 修改已存在的 session 超时
SSL_SESSION_set_timeout(session, 1800);  // 30分钟

// 注意：如果 session 已在缓存中，会重新调整链表位置
//       但已发送的 ticket_lifetime_hint 无法追溯修改
```

### 8.3 不同场景的推荐值

| 场景 | 推荐超时 | 理由 |
|------|----------|------|
| 高频 Web 服务 | 300-3600s | 减少缓存压力 |
| 长连接 API | 7200-86400s | 减少握手频率 |
| 安全敏感 | 300-600s | 缩小重放窗口 |
| RFC 8446 最大 | 604800s (7天) | 协议上限 |

## 9. UPDATE_TIME 模式的影响

```c
// include/openssl/ssl.h.in:673
#define SSL_SESS_CACHE_UPDATE_TIME  0x0400

// ssl/ssl_sess.c:746-749 (在 SSL_CTX_add_session 中)
if (ctx->session_cache_mode & SSL_SESS_CACHE_UPDATE_TIME) {
    c->time = time(NULL);            // 每次复用时更新 time
    ssl_session_calculate_timeout(c); // 重新计算 calc_timeout
}
```

**启用 UPDATE_TIME 的效果**：
- `calc_timeout` = `新time + 原timeout` → 超时时刻被推迟
- 活跃的 session 永远不会超时（不断续期）
- 只有不活跃的 session 才会过期被淘汰
- ⚠️ 但 `tick_lifetime_hint` 已经发送给客户端，**客户端仍按原始时间判断**
  - 可能出现：客户端认为 ticket 过期但服务端缓存仍保留 session

## 10. TLS 1.3 vs TLS 1.2 的超时差异

| 特性 | TLS 1.2 | TLS 1.3 |
|------|---------|---------|
| ticket_lifetime 含义 | Advisory hint (可选忽略) | 强制 (MUST NOT 超过使用) |
| RFC 最大值 | 无明确限制 | 604800秒 (7天) |
| Session.time 重置 | 握手时设置一次 | 每次发 ticket 重置 |
| 多 ticket | 不支持 | 支持 (num_tickets, 默认2) |
| 缓存入口 | 总是入缓存 | 按条件 (anti-replay等) |
| 客户端过期检查 | 可选 | 强制检查 tick_lifetime_hint |

## 11. 完整数据流

```
[服务端]
  SSL_CTX_set_timeout(ctx, T)        ← 应用设置 (默认 7200)
       │
       ▼
  ssl_get_new_session()
    session.timeout = T               ← 新 session 继承 CTX 超时
    session.time = now
    calc_timeout = now + T
       │
       ▼
  tls_construct_new_session_ticket()
    session.time = now                ← TLS 1.3: 重置时间
    ticket_lifetime = session.timeout ← 写入协议字段
    ticket_age_add = RAND(32bit)
       │
       ▼
  SSL_CTX_add_session()               ← 入缓存
    list_add (按 calc_timeout 排序)
       │
       ▼
  缓存管理:
    sess_timedout(now, session)?       ← now > calc_timeout → 过期
    └── flush / LRU 淘汰

[客户端]
  tls_process_new_session_ticket()
    session.time = now                 ← 记录接收时间
    session.timeout = (仍是之前的值，或由 d2i 恢复)
    tick_lifetime_hint = lifetime      ← 存储服务端声明的寿命
       │
       ▼
  tls_construct_ctos_psk()
    agesec = now - session.time
    if (tick_lifetime_hint < agesec)   ← 过期判断
      → 不发送此 ticket
    else
      → 发送 PSK identity (obfuscated_age)
```

## 12. 边界情况

1. **CTX timeout = 0**: 使用默认值 7200秒 (`SSL_get_default_timeout`)
2. **timeout 溢出**: `timeout_ovf = 1` → session 永不超时
3. **ticket_lifetime > session.timeout**: 不会发生 — 它们是同一个值
4. **客户端时钟超前**: `agesec` 更大 → ticket 更早"过期" → 更保守
5. **客户端时钟滞后**: `agesec` 更小 → ticket 更晚"过期" → 但服务端 age 验证会发现差异，拒绝 0-RTT
