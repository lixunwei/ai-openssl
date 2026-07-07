# OpenSSL Session Cache LRU 管理与外部回调分析

## 1. 整体架构

OpenSSL 的 Session 缓存采用**双层架构**：

```
┌─────────────────────────────────────────────────────────────┐
│                        SSL_CTX                               │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │  Internal Cache (内部缓存)                              │ │
│  │  ┌──────────────┐   ┌────────────────────────────────┐ │ │
│  │  │ LHASH 哈希表 │   │ 双向链表 (按超时时间排序)       │ │ │
│  │  │ O(1) 查找    │   │ head(最新) ←→ ... ←→ tail(最旧)│ │ │
│  │  └──────────────┘   └────────────────────────────────┘ │ │
│  └─────────────────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │  External Cache (外部回调)                              │ │
│  │  new_session_cb / get_session_cb / remove_session_cb    │ │
│  └─────────────────────────────────────────────────────────┘ │
│  ┌──────────────────────┐                                   │
│  │  Statistics (stats)   │ ← sess_hit, sess_miss,           │
│  │                       │   sess_cache_full, sess_timeout  │
│  └──────────────────────┘                                   │
└─────────────────────────────────────────────────────────────┘
```

## 2. SSL_CTX 中的缓存结构字段

```c
// ssl/ssl_local.h:840-900
struct ssl_ctx_st {
    LHASH_OF(SSL_SESSION) *sessions;       // 哈希表 — O(1) 按 session_id 查找
    size_t session_cache_size;             // 最大容量，默认 20480
    struct ssl_session_st *session_cache_head; // 链表头 — 最长超时(最新)
    struct ssl_session_st *session_cache_tail; // 链表尾 — 最短超时(最旧)
    uint32_t session_cache_mode;           // 缓存模式标志位
    long session_timeout;                  // 默认超时(秒)

    // 三个外部回调
    int (*new_session_cb)(SSL *ssl, SSL_SESSION *sess);
    void (*remove_session_cb)(SSL_CTX *ctx, SSL_SESSION *sess);
    SSL_SESSION *(*get_session_cb)(SSL *ssl, const unsigned char *data,
                                   int len, int *copy);

    struct {
        TSAN_QUALIFIER int sess_miss;       // 缓存未命中
        TSAN_QUALIFIER int sess_timeout;    // 超时被移除
        TSAN_QUALIFIER int sess_cache_full; // 缓存满LRU淘汰
        TSAN_QUALIFIER int sess_hit;        // 缓存命中
        TSAN_QUALIFIER int sess_cb_hit;     // 通过外部回调命中
    } stats;
};
```

## 3. 缓存模式标志 (session_cache_mode)

```c
// include/openssl/ssl.h.in:663-673
#define SSL_SESS_CACHE_OFF                 0x0000  // 完全禁用
#define SSL_SESS_CACHE_CLIENT              0x0001  // 客户端缓存
#define SSL_SESS_CACHE_SERVER              0x0002  // 服务端缓存
#define SSL_SESS_CACHE_BOTH                0x0003  // 客户端+服务端

#define SSL_SESS_CACHE_NO_AUTO_CLEAR       0x0080  // 禁用自动清理
#define SSL_SESS_CACHE_NO_INTERNAL_LOOKUP  0x0100  // 禁用内部查找
#define SSL_SESS_CACHE_NO_INTERNAL_STORE   0x0200  // 禁用内部存储
#define SSL_SESS_CACHE_NO_INTERNAL         0x0300  // 禁用内部查找+存储
#define SSL_SESS_CACHE_UPDATE_TIME         0x0400  // 复用时更新时间
```

**典型配置组合：**
| 场景 | 配置 | 说明 |
|------|------|------|
| 默认(服务端) | `CACHE_SERVER` | 内部缓存+自动清理 |
| 纯外部缓存 | `NO_INTERNAL \| SERVER` | 仅用回调 (如 Redis/Memcached) |
| 禁用缓存 | `CACHE_OFF` | 每次全握手 |
| 分布式缓存 | `NO_INTERNAL_STORE \| SERVER` | 内部查找+外部存储 |

## 4. LHASH 哈希表 — O(1) 查找

### 4.1 哈希与比较函数

```c
// ssl/ssl_lib.c:3129-3163
static unsigned long ssl_session_hash(const SSL_SESSION *a) {
    // 取 session_id 前 4 字节作为哈希值 (低 32 位)
    return (session_id[0]) | (session_id[1] << 8)
         | (session_id[2] << 16) | (session_id[3] << 24);
}

static int ssl_session_cmp(const SSL_SESSION *a, const SSL_SESSION *b) {
    if (a->ssl_version != b->ssl_version) return 1;  // 版本不同 → 不匹配
    if (a->session_id_length != b->session_id_length) return 1;
    return memcmp(a->session_id, b->session_id, a->session_id_length);
}
```

**比较语义**：session_id + ssl_version 共同唯一标识一个缓存条目。

### 4.2 初始化

```c
// ssl/ssl_lib.c:3222
ret->sessions = lh_SSL_SESSION_new(ssl_session_hash, ssl_session_cmp);
ret->session_cache_size = SSL_SESSION_CACHE_MAX_SIZE_DEFAULT; // 20480
```

## 5. 双向链表 — 按超时排序

链表按 `calc_timeout` (= time + timeout) **降序排列**：
- **head** = 超时最晚的（最新的）
- **tail** = 超时最早的（最旧的）— LRU 淘汰目标

### 5.1 超时计算

```c
// ssl/ssl_sess.c:60-77
void ssl_session_calculate_timeout(SSL_SESSION *ss) {
    if (ss->timeout < 0) ss->timeout = 0;
    ss->calc_timeout = ss->time + ss->timeout;
    ss->timeout_ovf = ss->time > 0 && ss->calc_timeout < ss->time;
}

static int sess_timedout(time_t t, SSL_SESSION *ss) {
    if (ss->timeout_ovf) return 0;  // 溢出 → 永不超时
    return t > ss->calc_timeout;
}
```

### 5.2 插入排序 — SSL_SESSION_list_add

```c
// ssl/ssl_sess.c:1224-1271
static void SSL_SESSION_list_add(SSL_CTX *ctx, SSL_SESSION *s) {
    // 如果已在链表中，先移除
    if ((s->next != NULL) && (s->prev != NULL))
        SSL_SESSION_list_remove(ctx, s);

    if (ctx->session_cache_head == NULL) {
        // 空链表 — 直接设为头尾
        ctx->session_cache_head = s;
        ctx->session_cache_tail = s;
    } else {
        if (timeoutcmp(s, ctx->session_cache_head) >= 0) {
            // 超时 >= 头部 → 插入头部（常见路径）
            s->next = ctx->session_cache_head;
            ctx->session_cache_head = s;
        } else if (timeoutcmp(s, ctx->session_cache_tail) < 0) {
            // 超时 < 尾部 → 插入尾部
            ctx->session_cache_tail = s;
        } else {
            // 中间插入 — 线性查找位置
            // 从 head->next 开始，找到第一个 timeout < s 的位置
        }
    }
    s->owner = ctx;
}
```

**哨兵技巧**: `prev/next` 使用 `&ctx->session_cache_head` / `&ctx->session_cache_tail` 地址作为哨兵，简化边界判断。

## 6. SSL_CTX_add_session — 入缓存核心

```c
// ssl/ssl_sess.c:697-778
int SSL_CTX_add_session(SSL_CTX *ctx, SSL_SESSION *c) {
    SSL_SESSION_up_ref(c);                  // 1. 增引用计数

    CRYPTO_THREAD_write_lock(ctx->lock);    // 2. 加写锁

    s = lh_SSL_SESSION_insert(ctx->sessions, c);  // 3. 插入哈希表

    if (s != NULL && s != c) {
        // 3a. 冲突：已存在不同的 session 有相同 ID
        //     删旧的，留新的
        SSL_SESSION_list_remove(ctx, s);
        SSL_SESSION_free(s);
        s = NULL;
    } else if (s == NULL && lh_retrieve(ctx->sessions, c) == NULL) {
        // 3b. OOM: insert 返回 NULL 但 retrieve 也找不到
        s = c;  // 标记失败
    }

    // 4. 如果启用 UPDATE_TIME，更新 session.time 为当前时间
    if (ctx->session_cache_mode & SSL_SESS_CACHE_UPDATE_TIME) {
        c->time = time(NULL);
        ssl_session_calculate_timeout(c);
    }

    SSL_SESSION_list_add(ctx, c);           // 5. 插入排序链表

    if (s == NULL) {
        // 6. 新条目 — 检查是否需要 LRU 淘汰
        ret = 1;
        if (SSL_CTX_sess_get_cache_size(ctx) > 0) {
            while (SSL_CTX_sess_number(ctx) > SSL_CTX_sess_get_cache_size(ctx)) {
                // 从 tail 淘汰最旧的
                if (!remove_session_lock(ctx, ctx->session_cache_tail, 0))
                    break;
                else
                    tsan_counter(&ctx->stats.sess_cache_full);
            }
        }
    }

    CRYPTO_THREAD_unlock(ctx->lock);        // 7. 解锁
    return ret;
}
```

### LRU 淘汰关键路径：

```
add_session → cache_size 超限? → remove tail → remove_session_lock(lck=0)
                                              → lh_delete + list_remove
                                              → remove_session_cb (通知外部)
                                              → SSL_SESSION_free
                                              → stats.sess_cache_full++
```

**淘汰策略**：严格按 timeout 排序的 **tail 淘汰**（非 LRU-access-time，而是 LRU-by-expiry）。如果启用 `SSL_SESS_CACHE_UPDATE_TIME`，复用时会更新 time，使得活跃 session 超时延后 → 接近真正的 LRU。

## 7. lookup_sess_in_cache — 查找流程

```c
// ssl/ssl_sess.c:480-543
SSL_SESSION *lookup_sess_in_cache(SSL *s, const unsigned char *sess_id,
                                  size_t sess_id_len) {
    // 步骤 1: 内部缓存查找 (如果未禁用)
    if (!(mode & SSL_SESS_CACHE_NO_INTERNAL_LOOKUP)) {
        CRYPTO_THREAD_read_lock(ctx->lock);         // 读锁
        ret = lh_SSL_SESSION_retrieve(ctx->sessions, &data);
        if (ret != NULL)
            SSL_SESSION_up_ref(ret);                // 防止并发释放
        CRYPTO_THREAD_unlock(ctx->lock);
        if (ret == NULL)
            tsan_counter(&ctx->stats.sess_miss);
    }

    // 步骤 2: 外部回调查找 (内部未命中或已禁用内部查找)
    if (ret == NULL && ctx->get_session_cb != NULL) {
        int copy = 1;
        ret = ctx->get_session_cb(s, sess_id, sess_id_len, &copy);

        if (ret != NULL) {
            tsan_counter(&ctx->stats.sess_cb_hit);

            if (copy)
                SSL_SESSION_up_ref(ret);  // copy=1 → OpenSSL 负责引用

            // 回填内部缓存 (如果未禁用内部存储)
            if (!(mode & SSL_SESS_CACHE_NO_INTERNAL_STORE))
                SSL_CTX_add_session(ctx, ret);
        }
    }

    return ret;
}
```

**copy 参数语义**：
- `copy = 1` (默认): OpenSSL 会 up_ref，回调返回的 session 由 OpenSSL 管理
- `copy = 0`: 回调自己管理引用计数（多线程共享场景）

## 8. 自动清理机制

```c
// ssl/ssl_lib.c:3734-3741
// ssl_update_cache() 中 — 每次握手完成后调用
if (!(i & SSL_SESS_CACHE_NO_AUTO_CLEAR) && ((i & mode) == mode)) {
    // 每 256 次成功握手执行一次 flush
    if ((tsan_load(stat) & 0xff) == 0xff)
        SSL_CTX_flush_sessions(s->session_ctx, (unsigned long)time(NULL));
}
```

### SSL_CTX_flush_sessions

```c
// ssl/ssl_sess.c:1134-1180
void SSL_CTX_flush_sessions(SSL_CTX *s, long t) {
    CRYPTO_THREAD_write_lock(s->lock);

    // 临时禁用 lhash 的 auto-resize (down_load = 0)
    lh_SSL_SESSION_set_down_load(s->sessions, 0);

    // 从 tail（最旧）向前遍历，删除所有已超时的 session
    while (s->session_cache_tail != NULL) {
        current = s->session_cache_tail;
        if (t == 0 || sess_timedout((time_t)t, current)) {
            lh_SSL_SESSION_delete(s->sessions, current);
            SSL_SESSION_list_remove(s, current);
            current->not_resumable = 1;

            // 在锁内调用 remove_session_cb
            if (s->remove_session_cb != NULL)
                s->remove_session_cb(s, current);

            // 延迟释放 — 放入临时栈
            sk_SSL_SESSION_push(sk, current);
        } else {
            break;  // 链表有序，遇到未超时的就停止
        }
    }

    // 恢复 lhash 的 down_load
    lh_SSL_SESSION_set_down_load(s->sessions, i);
    CRYPTO_THREAD_unlock(s->lock);

    // 锁外批量释放 — 避免长时间持锁
    sk_SSL_SESSION_pop_free(sk, SSL_SESSION_free);
}
```

**t = 0 特殊语义**：清空所有 session（用于 SSL_CTX_free 时）。

### 清理触发条件汇总：

| 触发方式 | 时机 | 条件 |
|----------|------|------|
| 自动清理 | 每 256 次握手 | 未设 `NO_AUTO_CLEAR` |
| LRU 淘汰 | add_session 时 | cache_size > 0 且超限 |
| 手动调用 | 应用主动调 `SSL_CTX_flush_sessions` | 任何时候 |
| CTX 销毁 | `SSL_CTX_free` | 总是 (t=0 全清) |
| 查找超时 | `ssl_get_prev_session` | 超时 session 被移除 |

## 9. 三个外部回调详解

### 9.1 new_session_cb — 新 Session 通知

```c
void SSL_CTX_sess_set_new_cb(SSL_CTX *ctx,
    int (*cb)(SSL *ssl, SSL_SESSION *sess));
```

**调用时机**: `ssl_update_cache()` — 握手完成后

**语义**:
- 收到新创建的 session (已 up_ref)
- 返回值: `1` = 回调负责 `SSL_SESSION_free()`; `0` = OpenSSL 自行释放
- TLS 1.3 中**最重要的客户端接口**: ticket 可能在握手完成后异步到达

**典型用途**：将 DER 序列化的 session 写入 Redis/Memcached

### 9.2 get_session_cb — 外部查找

```c
void SSL_CTX_sess_set_get_cb(SSL_CTX *ctx,
    SSL_SESSION *(*cb)(SSL *ssl, const unsigned char *data,
                       int len, int *copy));
```

**调用时机**: `lookup_sess_in_cache()` — 内部缓存未命中时

**参数**:
- `data` + `len`: session_id 的字节和长度
- `*copy`: 输出参数
  - 设为 1 (默认): OpenSSL 会 up_ref
  - 设为 0: 回调自己管理引用计数

**典型实现**: 从 Redis 读取 DER → `d2i_SSL_SESSION()` → 返回

### 9.3 remove_session_cb — 删除通知

```c
void SSL_CTX_sess_set_remove_cb(SSL_CTX *ctx,
    void (*cb)(SSL_CTX *ctx, SSL_SESSION *sess));
```

**调用时机**:
- LRU 淘汰 (`SSL_CTX_add_session`)
- 超时清理 (`SSL_CTX_flush_sessions`)
- 主动移除 (`SSL_CTX_remove_session`)
- Anti-replay 删除

**注意**: 回调在 **write_lock 内** 被调用（flush_sessions 中），不能在回调内调用其他缓存 API，否则死锁。

## 10. TLS 1.3 的特殊缓存行为

```c
// ssl/ssl_lib.c:3700-3719
// 服务端 TLS 1.3 session 何时入内部缓存：
if (!SSL_IS_TLS13(s)                        // 非 TLS 1.3 → 总是缓存
    || !s->server                            // 客户端 → 总是缓存
    || (s->max_early_data > 0               // 启用 early_data
        && !(s->options & SSL_OP_NO_ANTI_REPLAY))  // 且需要 anti-replay
    || s->session_ctx->remove_session_cb != NULL    // 设置了 remove 回调
    || (s->options & SSL_OP_NO_TICKET) != 0)        // 强制 stateful
    SSL_CTX_add_session(s->session_ctx, s->session);

// 外部 new_session_cb 总是被调用 (不受上述限制)
if (s->session_ctx->new_session_cb != NULL) {
    SSL_SESSION_up_ref(s->session);
    if (!s->session_ctx->new_session_cb(s, s->session))
        SSL_SESSION_free(s->session);
}
```

**关键区别**: TLS 1.3 stateless ticket 默认不入内部缓存（因为 session_id 是 dummy），除非需要 anti-replay 或 stateful 模式。

## 11. s_server 示例 — 纯外部缓存实现

```c
// apps/s_server.c:3660-3668
static void init_session_cache_ctx(SSL_CTX *sctx) {
    SSL_CTX_set_session_cache_mode(sctx,
        SSL_SESS_CACHE_NO_INTERNAL | SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_new_cb(sctx, add_session);
    SSL_CTX_sess_set_get_cb(sctx, get_session);
    SSL_CTX_sess_set_remove_cb(sctx, del_session);
}

// add_session: i2d_SSL_SESSION → 存入链表 (id + DER)
// get_session: 按 id 查链表 → d2i_SSL_SESSION → 返回 (copy=0)
// del_session: 按 id 从链表删除 → OPENSSL_free
```

## 12. 线程安全分析

| 操作 | 锁类型 | 锁对象 |
|------|--------|--------|
| `lookup_sess_in_cache` (内部) | read_lock | `ctx->lock` |
| `SSL_CTX_add_session` | write_lock | `ctx->lock` |
| `SSL_CTX_remove_session` | write_lock | `ctx->lock` |
| `SSL_CTX_flush_sessions` | write_lock | `ctx->lock` |
| `new_session_cb` 调用 | 锁外 | — |
| `remove_session_cb` 调用 | 锁内* | `ctx->lock` (flush中) |
| `get_session_cb` 调用 | 锁外 | — |

**⚠️ remove_session_cb 死锁风险**: 在 `flush_sessions` 中回调在写锁内执行，回调内不可调用 `SSL_CTX_add/remove_session`。

## 13. 性能特征

| 操作 | 复杂度 | 说明 |
|------|--------|------|
| 查找 (LHASH) | O(1) 平均 | session_id 前 4 字节做哈希 |
| 插入 (LHASH + list) | O(1) 通常 | 新 session 通常 timeout 最大 → 插入 head |
| LRU 淘汰 | O(1) | 直接删 tail |
| flush 超时 | O(k) | k = 超时条目数，从 tail 线性扫描 |
| 全清 (t=0) | O(n) | 遍历整个链表 |

**默认缓存容量**: `SSL_SESSION_CACHE_MAX_SIZE_DEFAULT = 20480`

## 14. 部署模式建议

### 模式 A: 单进程默认模式
```c
// 无需特殊配置，默认:
// - SSL_SESS_CACHE_SERVER
// - 内部缓存 20480 条
// - 每 256 次握手自动清理
```

### 模式 B: 分布式 Redis 缓存
```c
SSL_CTX_set_session_cache_mode(ctx,
    SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL);
SSL_CTX_sess_set_new_cb(ctx, redis_new_session);
SSL_CTX_sess_set_get_cb(ctx, redis_get_session);
SSL_CTX_sess_set_remove_cb(ctx, redis_del_session);

// redis_new_session: i2d → SETEX key=session_id, val=DER, ttl=timeout
// redis_get_session: GET key → d2i, *copy=0 (新创建的对象)
// redis_del_session: DEL key
```

### 模式 C: 内部查找 + 外部存储
```c
// 内部 LHASH 做热缓存，外部做持久化
SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
SSL_CTX_sess_set_new_cb(ctx, persist_new_session);  // 写DB
// 不需要 get_cb (内部缓存命中即可)
// 设 remove_cb 同步删除外部
```

## 15. 数据流总结

```
握手完成 → ssl_update_cache()
  │
  ├─── 内部缓存入口决策 (TLS1.3 特殊规则)
  │    └─── SSL_CTX_add_session()
  │         ├── lh_insert (哈希表)
  │         ├── SSL_SESSION_list_add (排序链表)
  │         └── LRU 淘汰 (while size > max)
  │              └── remove tail → remove_session_cb
  │
  ├─── 外部回调通知
  │    └─── new_session_cb(s, session)
  │
  └─── 自动清理 (每 256 次)
       └─── SSL_CTX_flush_sessions(ctx, now)
            └── 从 tail 删所有 sess_timedout 的
                └── remove_session_cb → 延迟 free

恢复连接 → ssl_get_prev_session()
  │
  └─── lookup_sess_in_cache()
       ├── 1) lh_retrieve (内部缓存, read_lock)
       │   └── 命中 → up_ref → 返回
       └── 2) get_session_cb (外部回调)
           └── 命中 → (回填内部缓存) → 返回
```
