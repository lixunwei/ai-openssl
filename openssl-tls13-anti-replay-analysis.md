# OpenSSL TLS 1.3 Anti-Replay 机制深度分析

## 概述

TLS 1.3 的 0-RTT (Early Data) 天生存在 **重放攻击** 风险：攻击者可以捕获并重发客户端的 0-RTT 数据包。OpenSSL 实现了基于 **session 缓存原子删除** 的 anti-replay 机制来防御此攻击。

## 一、为什么 0-RTT 存在重放风险

```
正常连接:
  Client ──[ClientHello + 0-RTT data]──> Server ✓

重放攻击:
  Attacker ──[相同 ClientHello + 0-RTT data 复制品]──> Server ✓ (如果无防护)
```

0-RTT 数据用 `client_early_traffic_secret` 加密，该密钥仅依赖 PSK（不包含新鲜的 DH 共享密钥），因此任何持有相同数据包的人都可以向服务端重放。

## 二、OpenSSL Anti-Replay 架构

### 2.1 核心思想

**"每个 PSK/Ticket 只能使用一次"** — 通过 session 缓存的原子删除实现。

### 2.2 启用条件

Anti-replay 在以下条件同时满足时生效：
```c
// 三处一致的判断逻辑
s->max_early_data > 0                        // 服务端允许 0-RTT
&& (s->options & SSL_OP_NO_ANTI_REPLAY) == 0 // 未禁用 anti-replay
```

**配置方式**:
```c
// 启用 (默认当 max_early_data > 0):
SSL_CTX_set_max_early_data(ctx, 16384);

// 禁用 anti-replay (不推荐):
SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);

// 配置文件:
// anti_replay    → 启用
// no_anti_replay → 禁用
```

## 三、Stateful Ticket — Anti-Replay 的前提

### 3.1 为何强制 Stateful

**位置**: `statem_srvr.c:3950-3962`

```c
// 发送 NewSessionTicket 时:
if (SSL_IS_TLS13(s)
        && ((s->options & SSL_OP_NO_TICKET) != 0
            || (s->max_early_data > 0
                && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0))) {
    construct_stateful_ticket(s, pkt, age_add, tick_nonce);  // session ID 作为 ticket
} else {
    construct_stateless_ticket(s, pkt, age_add, tick_nonce); // 加密 session 作为 ticket
}
```

**原理**: Stateless ticket 是自包含的，服务端无状态，无法判断是否已使用过。而 Stateful ticket 本质是一个 session ID，指向服务端缓存中的唯一 session 对象，可以通过 **原子删除** 实现一次性使用。

### 3.2 Stateful Ticket 格式

```c
// statem_srvr.c:3848
WPACKET_memcpy(pkt, s->session->session_id, s->session->session_id_length);
// ticket 内容 = 32 字节的 session_id (指向缓存)
```

### 3.3 缓存写入时机

**位置**: `ssl_lib.c:3712-3719`

```c
// ssl_update_cache() 中:
if (!SSL_IS_TLS13(s) || !s->server
    || (s->max_early_data > 0 && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0)  // ← 关键
    || s->session_ctx->remove_session_cb != NULL
    || (s->options & SSL_OP_NO_TICKET) != 0)
    SSL_CTX_add_session(s->session_ctx, s->session);
```

- TLS 1.3 服务端默认 **不缓存** session（因为 stateless ticket 不需要）
- 启用 anti-replay 时 **强制缓存**（为了后续能原子删除）

## 四、原子删除 — Anti-Replay 核心

### 4.1 触发点

**位置**: `extensions_srvr.c:1120-1127`

```c
// tls_parse_ctos_psk() 中，找到有效 session 后:
if (s->max_early_data > 0
        && (s->options & SSL_OP_NO_ANTI_REPLAY) == 0
        && !SSL_CTX_remove_session(s->session_ctx, sess)) {
    // remove 返回 0 → session 不在缓存中（已被其他线程删除/已过期）
    SSL_SESSION_free(sess);
    sess = NULL;
    continue;  // 跳过此 identity，尝试下一个
}
```

**语义**: "我能成功从缓存中删除这个 session 吗？" → 能 = 首次使用 → 不能 = 重放

### 4.2 SSL_CTX_remove_session 原子性分析

**位置**: `ssl_sess.c:780-812`

```c
int SSL_CTX_remove_session(SSL_CTX *ctx, SSL_SESSION *c) {
    return remove_session_lock(ctx, c, 1);  // lck=1 → 加锁
}

static int remove_session_lock(SSL_CTX *ctx, SSL_SESSION *c, int lck) {
    SSL_SESSION *r;
    int ret = 0;

    if (c != NULL && c->session_id_length != 0) {
        if (lck)
            CRYPTO_THREAD_write_lock(ctx->lock);      // ① 获取写锁

        if ((r = lh_SSL_SESSION_retrieve(ctx->sessions, c)) != NULL) {
            ret = 1;                                    // ② 找到了
            r = lh_SSL_SESSION_delete(ctx->sessions, r); // ③ 从哈希表删除
            SSL_SESSION_list_remove(ctx, r);             // ④ 从链表删除
        }
        c->not_resumable = 1;                           // ⑤ 标记不可恢复

        if (lck)
            CRYPTO_THREAD_unlock(ctx->lock);            // ⑥ 释放写锁

        if (ctx->remove_session_cb != NULL)
            ctx->remove_session_cb(ctx, c);             // ⑦ 回调通知

        if (ret)
            SSL_SESSION_free(r);                        // ⑧ 释放 session
    }
    return ret;  // 1=成功删除, 0=不在缓存中
}
```

**原子性保证**:
- `CRYPTO_THREAD_write_lock(ctx->lock)` — CTX 级别的写锁
- 整个 retrieve + delete 操作在同一把锁内完成
- 多线程并发时，只有一个线程能成功删除（返回 1），其他线程返回 0

### 4.3 并发场景

```
Thread A (正常请求)                Thread B (重放攻击)
─────────────────────────         ─────────────────────────
write_lock(ctx->lock)
  retrieve(sess) → found
  delete(sess) → removed
  ret = 1 ✓
unlock(ctx->lock)
                                  write_lock(ctx->lock)
                                    retrieve(sess) → NOT found
                                    ret = 0 ✗ (重放被检测！)
                                  unlock(ctx->lock)
```

## 五、Ticket Age 验证 — 时间窗口防护

### 5.1 验证逻辑

**位置**: `extensions_srvr.c:1130-1153`

```c
ticket_age = (uint32_t)ticket_agel;        // 客户端报告的年龄 (已 obfuscated)
now = (uint32_t)time(NULL);
agesec = now - (uint32_t)sess->time;       // 服务端计算的年龄 (秒)
agems = agesec * (uint32_t)1000;           // 转为毫秒
ticket_age -= sess->ext.tick_age_add;      // 去掉 obfuscation → 真实年龄 (ms)

if (id == 0                                // 仅第一个 identity
        && sess->timeout >= (long)agesec   // 1. 未过期
        && agems / (uint32_t)1000 == agesec // 2. 无整数溢出
        && ticket_age <= agems + 1000       // 3. 客户端年龄 ≤ 服务端年龄 + 1s
        && ticket_age + TICKET_AGE_ALLOWANCE >= agems + 1000) { // 4. 差值 ≤ 10s
    s->ext.early_data_ok = 1;  // 通过 → 允许 0-RTT
}
```

### 5.2 TICKET_AGE_ALLOWANCE

```c
// ssl_local.h:701
#define TICKET_AGE_ALLOWANCE   (10 * 1000)  // 10 秒容差
```

**含义**: 客户端报告的 ticket 年龄与服务端计算值之差不能超过 10 秒。这防止：
- 很久之后的重放（ticket age 差值过大）
- 但允许正常的网络延迟和时钟漂移

### 5.3 时间窗口图示

```
     session创建                   现在
         │                          │
         ├─── agesec (服务端) ─────┤
         ├─── ticket_age (客户端) ──┤
         │                          │
         │    允许范围:              │
         │    |ticket_age - agems| ≤ TICKET_AGE_ALLOWANCE (10s)
         │                          │
   过早 ←│→ 有效窗口 (≤10s差) →│← 过晚
```

### 5.4 为何加 1000ms

```c
ticket_age <= agems + 1000
ticket_age + TICKET_AGE_ALLOWANCE >= agems + 1000
```

注释说明: 服务端用秒级精度计算，客户端用毫秒。由于网络延迟，服务端计算的年龄应始终 ≥ 客户端。加 1000ms 补偿秒级舍入误差。

## 六、0-RTT 是否接受的决策矩阵

```c
s->ext.early_data_ok = 1  // 当且仅当以下全部满足:
```

| 检查项 | 位置 | 说明 |
|--------|------|------|
| PSK identity index == 0 | extensions_srvr.c:1143 | 仅首个 identity 可 0-RTT |
| session 未过期 | extensions_srvr.c:1144 | `sess->timeout >= agesec` |
| 无整数溢出 | extensions_srvr.c:1145 | `agems / 1000 == agesec` |
| 时钟一致性 | extensions_srvr.c:1146-1147 | age 差值 ≤ 10s |
| Anti-replay 通过 | extensions_srvr.c:1123 | `SSL_CTX_remove_session` 成功 |
| cipher hash 匹配 | extensions_srvr.c:1157 | PSK hash == 协商 cipher hash |
| binder 验证通过 | extensions_srvr.c:1192 | HMAC 校验 |
| ALPN 匹配 | final_early_data | 应用协议一致 |
| `max_early_data > 0` | 配置 | 服务端允许 0-RTT |

## 七、Session 缓存的数据结构

### 7.1 双重索引

```
SSL_CTX {
    LHASH_OF(SSL_SESSION) *sessions;  // 哈希表: session_id → SSL_SESSION*
    SSL_SESSION *session_cache_head;   // LRU 双向链表头 (最近使用)
    SSL_SESSION *session_cache_tail;   // LRU 链表尾 (最久未用)
    CRYPTO_RWLOCK *lock;               // CTX 级别读写锁
    unsigned long session_cache_size;  // 最大缓存数量
}
```

### 7.2 缓存容量管理

**位置**: `ssl_sess.c:767-773`

```c
// SSL_CTX_add_session 中，新 session 加入后:
if (SSL_CTX_sess_get_cache_size(ctx) > 0) {
    while (SSL_CTX_sess_number(ctx) > SSL_CTX_sess_get_cache_size(ctx)) {
        remove_session_lock(ctx, ctx->session_cache_tail, 0);  // 驱逐最旧的
    }
}
```

### 7.3 查找流程 (Stateful Ticket)

**位置**: `ssl_sess.c:480-543` — `lookup_sess_in_cache()`

```
1. 内部缓存查找:
   CRYPTO_THREAD_read_lock(ctx->lock)
   lh_SSL_SESSION_retrieve(ctx->sessions, &data)   // 哈希查找
   SSL_SESSION_up_ref(ret)                          // 引用计数 +1 防竞争
   CRYPTO_THREAD_unlock(ctx->lock)

2. 外部缓存回调 (若内部未命中):
   ctx->get_session_cb(s, sess_id, sess_id_len, &copy)
   → 可从 Redis/Memcached 等外部存储获取
   → 获取后加入内部缓存
```

## 八、外部缓存与分布式 Anti-Replay

### 8.1 问题

单进程的 `SSL_CTX_remove_session` 原子性依赖 `CRYPTO_THREAD_write_lock`。但在多进程或分布式部署中，每个进程有独立的 session 缓存，无法跨进程防重放。

### 8.2 OpenSSL 的回调接口

```c
// 应用可以设置:
SSL_CTX_sess_set_new_cb(ctx, new_session_cb);      // session 创建时通知
SSL_CTX_sess_set_remove_cb(ctx, remove_session_cb); // session 删除时通知
SSL_CTX_sess_set_get_cb(ctx, get_session_cb);       // 查找未命中时回调

// 通过这些回调可实现分布式缓存 (Redis, etc.)
// 但原子性需要外部存储自身保证 (如 Redis SETNX/DEL)
```

### 8.3 应用层建议

```
方案 A: 单机部署
  → OpenSSL 内置 anti-replay 足够 (基于内存哈希表 + 写锁)

方案 B: 多 worker 进程 (如 Nginx)
  → 共享内存 session cache 或 SSL_OP_NO_ANTI_REPLAY + 应用层防重放

方案 C: 分布式多服务器
  → SSL_OP_NO_ANTI_REPLAY + 使用 Redis SETNX 实现分布式原子删除
  → 或完全禁用 0-RTT (max_early_data = 0)
```

## 九、禁用 Anti-Replay 时的退化

当 `SSL_OP_NO_ANTI_REPLAY` 设置时:

| 变化 | 效果 |
|------|------|
| Ticket 类型 | Stateless (自包含加密) |
| Session 缓存 | 不写入 (除非有 remove_cb) |
| PSK 解析 | 不调用 `SSL_CTX_remove_session` |
| 0-RTT | 仍由 ticket age 验证保护（有限防护） |
| 重放防护 | **无** — 在 ticket 有效期内可无限重放 |

## 十、完整 Anti-Replay 时序

```
[Ticket 发放阶段 — 上一连接]
Server:
  1. construct_stateful_ticket() → session_id 作为 ticket 发给客户端
  2. ssl_update_cache() → SSL_CTX_add_session() 写入缓存

[恢复阶段 — 新连接]
Client:
  1. 发送 ClientHello + pre_shared_key(identity = session_id) + early_data

Server (tls_parse_ctos_psk):
  2. tls_get_stateful_ticket() → lookup_sess_in_cache() 找到 session  ✓
  3. SSL_CTX_remove_session(sess)                                       ← 原子删除
     ├── 成功 (ret=1): 首次使用 → 继续
     └── 失败 (ret=0): 重放 → sess=NULL, continue (跳过)
  4. Ticket age 验证 → 设置 early_data_ok
  5. Cipher hash 兼容性检查
  6. Binder 验证
  7. 接受 PSK → s->hit = 1

[握手完成后]
Server:
  8. tls_construct_new_session_ticket() → 发送新 ticket (新 session_id + 新 PSK)
  9. 新 session 写入缓存 (供下次使用)
```

## 十一、安全性总结

| 攻击类型 | 防护机制 | 有效性 |
|----------|----------|--------|
| 即时重放 (同一服务器) | 原子 remove | ✅ 完全防护 |
| 延迟重放 (>10s) | Ticket age 窗口 | ✅ 超时拒绝 |
| 跨服务器重放 | ❌ 内置不支持 | 需应用层方案 |
| Ticket 过期后重放 | session timeout | ✅ 过期拒绝 |
| 10s 窗口内跨服务器 | ❌ 无法检测 | 需分布式锁 |

**结论**: OpenSSL 的 anti-replay 对单机场景提供了强保护，但分布式场景需要应用层补充。RFC 8446 也明确指出 0-RTT 的重放问题无法完全在协议层解决，应用必须确保 0-RTT 数据是 **幂等** 的。

## 文件索引

| 功能 | 文件 | 行号 |
|------|------|------|
| SSL_CTX_remove_session | ssl_sess.c | 780 |
| remove_session_lock (原子删除) | ssl_sess.c | 785-812 |
| SSL_CTX_add_session (缓存写入) | ssl_sess.c | 697-778 |
| lookup_sess_in_cache | ssl_sess.c | 480-543 |
| Anti-replay 检查 (PSK 解析) | extensions_srvr.c | 1120-1127 |
| Ticket age 验证 | extensions_srvr.c | 1130-1153 |
| TICKET_AGE_ALLOWANCE 定义 | ssl_local.h | 701 |
| Stateful ticket 强制条件 | statem_srvr.c | 3950-3962 |
| Session 缓存写入条件 | ssl_lib.c | 3712-3719 |
| tls_get_stateful_ticket | extensions_srvr.c | 949-975 |
| Anti-replay 配置项 | ssl_conf.c | 393, 703-704, 791-794 |
