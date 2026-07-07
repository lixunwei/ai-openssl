# OpenSSL RAND_POOL 设计原理分析

## 源码位置

- 接口定义：`include/crypto/rand_pool.h`
- 核心实现：`crypto/rand/rand_pool.c`
- 消费者（创建 pool 的一方）：
  - `crypto/rand/prov_seed.c` — `ossl_rand_get_entropy()` / `ossl_rand_get_nonce()`
  - `providers/implementations/rands/seed_src.c` — `seed_src_generate()`
- 生产者（填充 pool 的一方）：
  - 各个系统熵源的 `ossl_pool_acquire_entropy()` 回调

## RAND_POOL 的本质

RAND_POOL 是一个**带熵计数的智能字节容器**。它不只是收集随机字节，还跟踪其中"实际包含多少比特的熵"。这解决了随机数采集中一个核心问题：

> 并不是每个随机字节都包含 8 bits 的熵。一个低质量的熵源可能每 256 字节才包含 8 bits 的熵（entropy_factor = 256）。RAND_POOL 的职责就是：**持续收集数据，直到熵计数和字节数都达到目标**。

## 数据结构

```c
typedef struct rand_pool_st {
    unsigned char *buffer;   // 数据缓冲区指针
    size_t len;              // 当前已收集的字节数
    int attached;            // 是否 attach 到外部 buffer（不可扩容、不可清零）
    int secure;              // 1: 使用 secure heap, 0: 使用普通 heap
    size_t min_len;          // 最少需要收集的字节数
    size_t max_len;          // 最大允许收集的字节数（即 buffer 容量上限）
    size_t alloc_len;        // 当前实际分配的字节数
    size_t entropy;          // 当前已收集的熵（单位：bits）
    size_t entropy_requested; // 需要收集的目标熵（单位：bits）
} RAND_POOL;
```

## 四个核心字段的含义

### 1. `entropy_requested` — 目标熵（bits）

这是创建 pool 时指定的**准入条件之一**：pool 必须收集到至少这么多 bits 的熵才算"可用"。

**谁设置它？** 调用 `ossl_rand_pool_new()` 的第一个参数：

| 场景 | entropy_requested |
|------|-------------------|
| `ossl_rand_get_entropy()` 获取种子 | `drbg->strength`（如 AES-256-CTR DRBG 为 256） |
| `ossl_rand_get_nonce()` 获取 nonce | **0**（nonce 不要求熵） |
| `seed_src_generate()` 获取系统熵 | `strength` 参数 |

**判断逻辑**（`rand_pool.c:180-189`）：

```c
size_t ossl_rand_pool_entropy_available(RAND_POOL *pool)
{
    if (pool->entropy < pool->entropy_requested)  // 条件1：熵不够
        return 0;
    if (pool->len < pool->min_len)                 // 条件2：字节不够
        return 0;
    return pool->entropy;  // 两个条件都满足才算可用
}
```

### 2. `min_len` — 最少字节数

无论熵计数多大，pool 至少需要收集这么多字节。这是**两个准入条件之二**。

**谁设置它？** 由 DRBG 层根据算法需求决定：

```c
// prov_seed.c:23 — 获取熵时，min_len = max_len = drbg->min_entropylen
pool = ossl_rand_pool_new(entropy, 1, min_len, max_len);

// prov_seed.c:54 — 获取 nonce 时，min_len = drbg->min_noncelen
pool = ossl_rand_pool_new(0, 0, min_len, max_len);
```

对于 HMAC_DRBG SHA-256：
- `min_entropylen` = security_strength / 8 = **32 bytes**
- `min_noncelen` = min_entropylen / 2 = **16 bytes**

**为什么需要 min_len？** 因为 DRBG 的 `seedlen` 有最低要求。即使某熵源声称 256 bits 的熵只需要 1 字节数据（显然不可能），DRBG 仍然需要足够的字节数来填充其内部状态。

### 3. `max_len` — 最大字节数（容量上限）

buffer 最多能容纳多少字节。它是 pool 的**硬上限**。

**谁设置它？** 同样由 DRBG 层设定：
- 获取熵时，`max_len = drbg->max_entropylen`
- 获取 nonce 时，`max_len = drbg->max_noncelen`

**与 `alloc_len` 的区别**：`alloc_len` 是当前实际分配的物理内存大小，而 `max_len` 是逻辑上限。`alloc_len ≤ max_len`。当需要更多字节时，`rand_pool_grow()` 会扩大 `alloc_len`，但不会超过 `max_len`：

```c
// rand_pool.c:34-35
pool->max_len = (max_len > RAND_POOL_MAX_LENGTH) ?
    RAND_POOL_MAX_LENGTH : max_len;     // 全局上限
pool->alloc_len = min_len < min_alloc_size ? min_alloc_size : min_len;
if (pool->alloc_len > pool->max_len)
    pool->alloc_len = pool->max_len;
```

溢出检查在 `ossl_rand_pool_bytes_needed()` 中：

```c
// rand_pool.c:258-260
if (bytes_needed > pool->max_len - pool->len) {
    ERR_raise(ERR_LIB_RAND, RAND_R_RANDOM_POOL_OVERFLOW);
    return 0;
}
```

### 4. `len` — 当前已收集字节数

pool 中实际已有的数据量。随着 `ossl_rand_pool_add()` 调用逐步增长。

```c
// rand_pool.c:340-342
memcpy(pool->buffer + pool->len, buffer, len);
pool->len += len;
pool->entropy += entropy;  // 同时累加熵计数
```

## 收集过程的工作流

以 `ossl_rand_get_entropy()` 为例（`prov_seed.c:15-39`）：

```
1. pool = ossl_rand_pool_new(entropy=256, secure=1, min_len=32, max_len=32)
   ├── 分配 buffer（16 bytes initial，secure heap）
   ├── min_len=32, max_len=32, entropy_requested=256
   └── alloc_len 暂为 16，但 min_len=32 的约束会在 bytes_needed 时触发 grow

2. entropy_available = ossl_pool_acquire_entropy(pool)
   └── 循环轮询各系统熵源：
       while (pool 未满足条件) {
           bytes_needed = ossl_rand_pool_bytes_needed(pool, entropy_factor)
           ├── 计算：需要多少额外的字节才能达到 entropy_requested
           ├── 同时保证：至少满足 min_len 要求
           └── rand_pool_grow(pool, bytes_needed)  // 不够就扩容
           
           调用各熵源回调填充 pool->buffer
           └── ossl_rand_pool_add(pool, buf, len, entropy)
               └── pool->len += len, pool->entropy += entropy
       }

3. if (entropy_available > 0) {
       ret   = ossl_rand_pool_length(pool);  // 返回实际收集的字节数
       *pout = ossl_rand_pool_detach(pool);  // 取出 buffer 所有权
   }

4. ossl_rand_pool_free(pool)
   └── 注意：此时 buffer 已被 detach，free 只释放 pool 结构体本身
```

### `ossl_rand_pool_bytes_needed()` 的核心逻辑

```c
size_t ossl_rand_pool_bytes_needed(RAND_POOL *pool, unsigned int entropy_factor)
{
    size_t entropy_needed = ossl_rand_pool_entropy_needed(pool);
    // entropy_needed = entropy_requested - pool->entropy

    bytes_needed = ENTROPY_TO_BYTES(entropy_needed, entropy_factor);
    // bytes_needed = (entropy_needed * entropy_factor + 7) / 8
    // 即：根据该熵源的"质量"，需要多少字节数据才能凑够需要的熵

    if (bytes_needed > pool->max_len - pool->len) {
        // 需要的数据超过剩余容量 → 溢出错
        return 0;
    }

    if (pool->len < pool->min_len &&
        bytes_needed < pool->min_len - pool->len) {
        // 即使熵够了，字节数也必须满足 min_len
        bytes_needed = pool->min_len - pool->len;
    }

    // 确保 buffer 物理大小足够（自动扩容）
    if (!rand_pool_grow(pool, bytes_needed)) {
        pool->max_len = pool->len = 0;  // 致命错误，锁死 pool
        return 0;
    }

    return bytes_needed;
}
```

## 两个准入条件的协同机制

Pool "可用"必须同时满足两个条件：

```
         entropy >= entropy_requested      ← 熵足够了
    AND  len >= min_len                    ← 字节数足够了
    AND  len <= max_len                    ← 没有溢出
```

设计原理：
- **`entropy_requested`** 保证密码学强度——我们有足够多的"不可预测性"
- **`min_len`** 保证工程可用性——我们有足够多的字节来填充 DRBG 状态
- **`max_len`** 防止无限收集——防止低质量熵源导致 buffer 无限膨胀

## 扩容策略 (rand_pool_grow)

```c
// rand_pool.c:205-238
static int rand_pool_grow(RAND_POOL *pool, size_t len)
{
    if (len > pool->alloc_len - pool->len) {
        size_t newlen = pool->alloc_len;

        // attached pool 不可扩容（指向外部 buffer）
        if (pool->attached || len > pool->max_len - pool->len)
            return 0;

        // 翻倍扩容直到能容纳 len，或达到 max_len
        do
            newlen = newlen < limit ? newlen * 2 : pool->max_len;
        while (len > newlen - pool->len);

        // 分配新 buffer（secure 或 normal）
        if (pool->secure)
            p = OPENSSL_secure_zalloc(newlen);
        else
            p = OPENSSL_zalloc(newlen);

        // 拷贝旧数据、清零释放旧 buffer
        memcpy(p, pool->buffer, pool->len);
        if (pool->secure)
            OPENSSL_secure_clear_free(pool->buffer, pool->alloc_len);
        else
            OPENSSL_clear_free(pool->buffer, pool->alloc_len);

        pool->buffer = p;
        pool->alloc_len = newlen;
    }
    return 1;
}
```

关键行为：
1. 初始分配 = `max(min_len, 16 or 48)`，不超过 `max_len`
2. 当需要更多空间时，**翻倍**扩容直到能容纳数据量或达到 `max_len`
3. 扩容阈值是 `max_len / 2`：超过此值后直接一步扩到 `max_len`
4. 安全拷贝：旧 buffer 的数据被 `memcpy` 到新 buffer，旧 buffer 被 `OPENSSL_cleanse` 后释放

## 两种使用模式的对比

### 模式 1：熵采集 (entropy collection)

```c
// prov_seed.c:23 — 用于 get_entropy
pool = ossl_rand_pool_new(entropy, 1, min_len, max_len);
//                        ^^^^^^  ^  ^^^^^^^  ^^^^^^^
//                        目标熵   secure  min=max=min_entropylen
```

- `secure = 1`：熵数据使用 secure heap
- `min_len == max_len`：精确控制 buffer 大小，不需要弹性
- `entropy_requested = drbg->strength`：必须达到安全强度要求的熵

### 模式 2：Nonce 采集 (nonce collection)

```c
// prov_seed.c:54 — 用于 get_nonce
pool = ossl_rand_pool_new(0, 0, min_len, max_len);
//                        ^  ^  ^^^^^^^  ^^^^^^^
//                        熵=0  normal  nonce 范围
```

- `secure = 0`：nonce 数据使用普通 heap（nonce 本身不敏感）
- `min_len < max_len`：允许弹性，收集多少用多少
- `entropy_requested = 0`：nonce **不要求熵**（只需要足够多的随机字节）

### 模式 3：附加数据 (additional input)

通过 `ossl_rand_pool_attach()` 将外部 buffer 包装为 pool：

```c
RAND_POOL *ossl_rand_pool_attach(const unsigned char *buffer, size_t len,
                                 size_t entropy)
{
    pool->buffer = (unsigned char *) buffer;  // 不拥有所有权
    pool->len = len;
    pool->attached = 1;                       // 标志：不可扩容、不可清零
    pool->min_len = pool->max_len = pool->alloc_len = pool->len;
    pool->entropy = entropy;
}
```

- `attached = 1`：不拥有 buffer 所有权，释放时**不会** cleanse/free buffer
- `min_len = max_len = len`：固定大小，不可扩容


## 总结：各字段的角色

```
┌─────────────────────────────────────────────────┐
│                  RAND_POOL                       │
│                                                  │
│  entropy_requested ─── 目标：需要多少比特熵       │
│  min_len           ─── 目标：至少需要多少字节     │
│  max_len           ─── 硬上限：最多允许多少字节   │
│                                                  │
│  entropy           ─── 当前：已收集多少比特熵     │
│  len               ─── 当前：已收集多少字节       │
│                                                  │
│  alloc_len         ─── 物理：buffer 实际分配大小  │
│  secure            ─── 是否使用 secure heap      │
│  attached          ─── 是否绑定外部 buffer       │
└─────────────────────────────────────────────────┘

可用条件：entropy >= entropy_requested AND len >= min_len AND len <= max_len
```
