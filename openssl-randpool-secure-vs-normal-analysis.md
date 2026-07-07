# OpenSSL RAND_POOL Normal vs Secure 分配分析

## 概述

`RAND_POOL` 是 OpenSSL 随机数生成器中用于收集熵数据的临时容器。它支持两种分配模式：**Normal（普通）**和 **Secure（安全）**。

## 源码位置

- 头文件：`include/crypto/rand_pool.h`
- 实现：`crypto/rand/rand_pool.c`
- Secure heap 实现：`crypto/mem_sec.c`

## 核心区别

### 初始分配大小

```c
// rand_pool.h:60
#define RAND_POOL_MIN_ALLOCATION(secure) ((secure) ? 16 : 48)
```

- **Normal**: 初始分配 **48 bytes**
- **Secure**: 初始分配 **16 bytes**（必须是 2 的幂）

### 内存分配函数

```c
// rand_pool.c:40-43
if (secure)
    pool->buffer = OPENSSL_secure_zalloc(pool->alloc_len);  // secure heap
else
    pool->buffer = OPENSSL_zalloc(pool->alloc_len);          // 普通 heap
```

### 内存释放函数

```c
// rand_pool.c:105-109
if (!pool->attached) {
    if (pool->secure)
        OPENSSL_secure_clear_free(pool->buffer, pool->alloc_len);
    else
        OPENSSL_clear_free(pool->buffer, pool->alloc_len);
}
```

## Normal vs Secure 对比表

| 维度 | Normal (secure=0) | Secure (secure=1) |
|------|-------------------|-------------------|
| 初始分配大小 | 48 bytes | 16 bytes |
| 内存来源 | 普通堆 (`calloc`) | 专用 mmap 堆 (buddy allocator) |
| Swap 到磁盘 | 可能 | 不可能 (`mlock`) |
| 出现在 core dump | 可能 | 不可能 (`MADV_DONTDUMP`) |
| Guard pages | 无 | 前后各一个 `PROT_NONE` 页 |
| 元数据存放 | 和数据混在一起 | bitmap/freelist 独立存放 |
| 释放时清零 | `OPENSSL_clear_free` | `OPENSSL_secure_clear_free` |
| 大小约束 | 无 | 必须是 2 的幂（buddy allocator 要求） |

## Secure Heap 的五层安全保护

### 1. mlock — 防止 swap 泄露

```c
// mem_sec.c:529-543
#if defined(OPENSSL_SYS_LINUX) && defined(MLOCK_ONFAULT) && defined(SYS_mlock2)
    syscall(SYS_mlock2, sh.arena, sh.arena_size, MLOCK_ONFAULT);
#else
    mlock(sh.arena, sh.arena_size);
#endif
```

内存被锁定在物理 RAM 中，永远不会被操作系统 swap 到磁盘。防止攻击者从 swap 分区恢复敏感的密钥材料（如 DRBG 的 K/V 值）。

Linux 上优先使用 `mlock2(MLOCK_ONFAULT)`：只在页面实际被访问时才锁定，避免一次性锁定大量未使用的页面。

### 2. MADV_DONTDUMP — 防止 core dump 泄露

```c
// mem_sec.c:545-547
#ifdef MADV_DONTDUMP
    madvise(sh.arena, sh.arena_size, MADV_DONTDUMP);
#endif
```

进程 crash 产生 core dump 时，secure heap 的内容不会被写入 core 文件。即使运维人员或攻击者获取到 core dump，也无法从中提取密钥材料。

### 3. Guard Pages — 防止越界访问

```c
// mem_sec.c:510-527
// 起始保护页
mprotect(sh.map_result, pgsize, PROT_NONE);

// 结束保护页
mprotect(sh.map_result + aligned, pgsize, PROT_NONE);
```

mmap 区域的前后各设置一个 `PROT_NONE` 保护页（不可读、不可写、不可执行）。任何 heap overflow 或 underflow 都会立即触发 **SIGSEGV**，实现 fail-fast，而不是静默破坏相邻内存数据。

### 4. 分离元数据 — 防止堆布局推断

```c
// mem_sec.c:261-263
// bitmap 和 freelist 存放在普通堆上（OPENSSL_zalloc）
// arena 中只存放实际的安全数据
sh.freelist = OPENSSL_zalloc(sh.freelist_size * sizeof(char *));
sh.bittable = OPENSSL_zalloc(sh.bittable_size >> 3);
sh.bitmalloc = OPENSSL_zalloc(sh.bittable_size >> 3);
```

buddy allocator 的 bitmap 和 freelist 存放在普通堆中，由 `OPENSSL_zalloc` 分配；而 arena 通过 mmap 独立分配。这意味着：

- 即使攻击者能够读取普通堆的内存布局，也无法推断 secure arena 中数据的分布
- 堆元数据不会混入敏感数据区域，减少了信息泄露面

### 5. 释放时清零 — 防止 use-after-free 泄露

```c
// mem_sec.c:172
// sh_free() 在归还内存前用 OPENSSL_cleanse() 清零
```

已释放的 secure 内存会被立即清零，确保敏感数据不会残留在"空闲"内存中。这比普通堆的 `free()` 更安全——普通空闲内存可能长时间保留原始数据。

## 初始分配大小的设计逻辑

### 为什么 Secure 从 16 bytes 开始？

```c
// rand_pool.h:50-53
// The secure value is based on 128 bits of secure material, which is 16 bytes.
// Typically, the DRBGs will set a minimum larger than this so optimal
// allocation ought to take place (for full quality seed material).
```

1. **16 bytes = 128 bits**，是安全材料的最小基本单位
2. **必须是 2 的幂**，满足 buddy allocator 的对齐要求
3. Secure heap 是**稀缺资源**（需显式调用 `CRYPTO_secure_malloc_init` 初始化，受物理内存限制），起始分配应尽可能小
4. 实际使用中 DRBG 会设置更大的 `min_len`，届时会触发 realloc 扩到合适大小

### 为什么 Normal 从 48 bytes 开始？

```c
// rand_pool.h:54-58
// The normal value has been chosen by noticing that the rand_drbg_get_nonce
// function is usually the largest of the built in allocation (twenty four
// bytes and then appending another sixteen bytes).  This means the buffer ends
// with 40 bytes.  The value of forty eight is comfortably above this which
// allows some slack in the platform specific values used.
```

1. `rand_drbg_get_nonce` 通常需要 **~40 bytes**（24 bytes nonce + 16 bytes 额外数据）
2. **48 bytes** 刚好覆盖这个常见场景，避免首次使用就触发 realloc
3. 普通堆不受大小约束，不需要 2 的幂对齐

## 使用场景

### Normal pool 使用场景

- **Additional input** 的收集（非关键安全数据）
- 普通随机数种子采集，不需要防 swap/core dump 保护的场景
- `RAND_add()` 和 `RAND_seed()` 用户提供的随机数据

### Secure pool 使用场景

- **熵数据（entropy data）** 的收集：来自硬件随机源或 OS 熵源的高质量随机数
- **Nonce 数据** 的收集
- 任何包含密钥材料等价物的数据

## 总结

| 保护目标 | Normal | Secure |
|---------|--------|--------|
| 防 swap 泄露 | ✗ | ✓ (`mlock`) |
| 防 core dump 泄露 | ✗ | ✓ (`MADV_DONTDUMP`) |
| 防越界读写 | ✗ | ✓ (guard pages) |
| 防堆布局推断 | ✗ | ✓ (元数据分离) |
| 防释放后泄露 | ✓ (memset) | ✓ (OPENSSL_cleanse) |
| 分配效率 | 高 | 较低（mmap + buddy allocator） |
| 内存利用率 | 高 | 较低（2 的幂对齐 + guard pages 开销） |
