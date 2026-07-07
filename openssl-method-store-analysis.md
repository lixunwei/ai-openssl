# OpenSSL METHOD_STORE 缓存机制深度分析

## 一、整体架构

OpenSSL 3.0 的 `OSSL_METHOD_STORE` 是一个**两级缓存系统**，用于存储和快速查找从 Provider 获取的算法实现。核心代码位于 `crypto/property/property.c`。

```
┌─────────────────────────────────────────────────────┐
│                  OSSL_METHOD_STORE                   │
│                                                     │
│  ┌──────────────────────────────────────────────┐   │
│  │   SPARSE_ARRAY_OF(ALGORITHM)  (一级索引)      │   │
│  │   key = meth_id (name_id<<8 | operation_id)  │   │
│  │                                              │   │
│  │   [meth_id] ──→ ALGORITHM {                  │   │
│  │                   nid                        │   │
│  │                   impls → STACK(IMPLEMENTATION)│  │
│  │                   cache → LHASH(QUERY)        │  │
│  │                 }                            │   │
│  └──────────────────────────────────────────────┘   │
│                                                     │
│  nelem: 缓存元素总数                                  │
│  need_flush: 是否需要清理                              │
│  lock: 读写锁                                        │
└─────────────────────────────────────────────────────┘
```

## 二、核心数据结构

### 2.1 `ossl_method_store_st`（property.c:62）

```c
struct ossl_method_store_st {
    OSSL_LIB_CTX *ctx;                    // 所属的库上下文
    size_t nelem;                         // 查询缓存中的元素总数
    SPARSE_ARRAY_OF(ALGORITHM) *algs;     // 一级索引：稀疏数组
    int need_flush;                       // 缓存是否需要清理
    CRYPTO_RWLOCK *lock;                  // 读写锁（并发控制）
};
```

### 2.2 `ALGORITHM`（property.c:56）

每个 meth_id 对应一个 ALGORITHM 节点，包含两个子结构：

```c
typedef struct {
    int nid;                              // 方法 ID (name_id<<8 | op_id)
    STACK_OF(IMPLEMENTATION) *impls;      // 注册的所有实现（有序栈）
    LHASH_OF(QUERY) *cache;              // 查询结果缓存（哈希表）
} ALGORITHM;
```

### 2.3 `IMPLEMENTATION`（property.c:39）— 注册的实现

```c
typedef struct {
    const OSSL_PROVIDER *provider;        // 提供此实现的 Provider
    OSSL_PROPERTY_LIST *properties;       // 属性列表（如 "provider=default"）
    METHOD method;                        // 实际方法指针 + 引用计数管理
} IMPLEMENTATION;
```

### 2.4 `QUERY`（property.c:47）— 查询缓存条目

```c
typedef struct {
    const OSSL_PROVIDER *provider;        // 绑定的 provider（可为 NULL）
    const char *query;                    // 属性查询字符串（如 "provider=fips"）
    METHOD method;                        // 缓存的查找结果
    char body[1];                         // 柔性数组，存储 query 字符串副本
} QUERY;
```

### 2.5 `OSSL_PROPERTY_LIST`（property_local.h:31）— 属性列表

```c
struct ossl_property_list_st {
    int num_properties;
    unsigned int has_optional : 1;
    OSSL_PROPERTY_DEFINITION properties[1];  // 柔性数组，按 name_idx 排序
};

struct ossl_property_definition_st {
    OSSL_PROPERTY_IDX name_idx;              // 属性名索引（全局 NAMEMAP）
    OSSL_PROPERTY_TYPE type;                 // 类型（int/string/undefined）
    OSSL_PROPERTY_OPER oper;                 // 操作（EQ/NE/OVERRIDE）
    unsigned int optional : 1;               // 是否可选匹配
    union {
        int64_t             int_val;
        OSSL_PROPERTY_IDX   str_val;
    } v;
};
```

## 三、一级索引：稀疏数组（Sparse Array）

**位置**: `crypto/sparse_array.c`

稀疏数组是一种**基数树（Radix Tree/Trie）**，用整数 key 索引：

```c
struct sparse_array_st {
    int levels;           // 当前树深度
    ossl_uintmax_t top;   // 能索引的最大值
    size_t nelem;         // 元素个数
    void **nodes;         // 根节点指针数组
};
```

### 参数配置

| 配置 | 大内存模型 | 小内存模型 |
|------|-----------|-----------|
| `OPENSSL_SA_BLOCK_BITS` | 12 | 4 |
| 每节点指针数 | 4096 | 16 |
| 典型查找复杂度 | **O(1)** 单次数组访问 | O(log₁₆ N) |

**大内存模型下**：由于 NID 值通常 < 4096，所以一次数组下标访问即可定位，等价于 **O(1)** 常量时间。

### 关键操作

```c
// 按 nid 查找 → O(1)
ALGORITHM *ossl_method_store_retrieve(store, nid) {
    return ossl_sa_ALGORITHM_get(store->algs, nid);
}

// 按 nid 插入
int ossl_method_store_insert(store, alg) {
    return ossl_sa_ALGORITHM_set(store->algs, alg->nid, alg);
}
```

## 四、二级缓存：LHASH 查询缓存

每个 `ALGORITHM` 节点内部有一个 **LHASH（线性哈希表）**，缓存 `(query_string, provider) → method` 的映射。

### 哈希与比较

```c
// 哈希函数：对 query 字符串做哈希
static unsigned long query_hash(const QUERY *a) {
    return OPENSSL_LH_strhash(a->query);
}

// 比较函数：先比 query 字符串，再比 provider 指针
static int query_cmp(const QUERY *a, const QUERY *b) {
    int res = strcmp(a->query, b->query);
    if (res == 0 && a->provider != NULL && b->provider != NULL)
        res = b->provider > a->provider ? 1
            : b->provider < a->provider ? -1 : 0;
    return res;
}
```

### 缓存命中 — `ossl_method_store_cache_get()`（property.c:592）

```c
int ossl_method_store_cache_get(store, prov, nid, prop_query, &method) {
    // 1. 读锁
    ossl_property_read_lock(store);
    // 2. 稀疏数组按 nid 查 ALGORITHM → O(1)
    alg = ossl_method_store_retrieve(store, nid);
    // 3. LHASH 按 (query, provider) 查缓存 → O(1) 摊销
    elem.query = prop_query;
    elem.provider = prov;
    r = lh_QUERY_retrieve(alg->cache, &elem);
    // 4. 引用计数 ++，返回
    *method = r->method.method;
}
```

### 缓存写入 — `ossl_method_store_cache_set()`（property.c:622）

```c
int ossl_method_store_cache_set(store, prov, nid, prop_query, method, ...) {
    // 1. 写锁
    ossl_property_write_lock(store);
    // 2. 如果缓存达到阈值，先清理
    if (store->need_flush)
        ossl_method_cache_flush_some(store);
    // 3. 构造 QUERY 条目，插入 LHASH
    p = OPENSSL_malloc(sizeof(*p) + strlen(prop_query));
    p->query = p->body;  // 指向柔性数组
    p->provider = prov;
    p->method.method = method;
    lh_QUERY_insert(alg->cache, p);
    // 4. 检查是否超过阈值（500）
    if (++store->nelem >= IMPL_CACHE_FLUSH_THRESHOLD)
        store->need_flush = 1;
}
```

## 五、查找流程详解

### 完整的两阶段查找

```
EVP_SIGNATURE_fetch("RSA", "provider=fips")
  │
  └→ inner_evp_generic_fetch()
       │
       ├─ 阶段1: 查询缓存（快路径）
       │   ossl_method_store_cache_get(store, prov, meth_id, "provider=fips", &method)
       │   │
       │   ├─ sparse_array[meth_id] → ALGORITHM                   ← O(1)
       │   └─ LHASH_retrieve(alg->cache, {query="provider=fips"}) ← O(1) 摊销
       │       │
       │       ├── 命中 → 直接返回 method（引用计数++）
       │       └── 未命中 → 进入阶段2
       │
       └─ 阶段2: 构造并查找（慢路径）
           ossl_method_construct()
           │
           ├─ 先尝试从全局 store 按属性查
           │   ossl_method_store_fetch(store, meth_id, "provider=fips", &method)
           │   │
           │   ├─ sparse_array[meth_id] → ALGORITHM               ← O(1)
           │   ├─ 解析 prop_query → OSSL_PROPERTY_LIST
           │   ├─ 合并全局属性（如有）
           │   └─ 遍历 alg->impls（STACK），属性评分匹配：
           │       for each IMPLEMENTATION:
           │         score = ossl_property_match_count(query, impl->properties)
           │         保留最高分的 impl                               ← O(n) n=实现数
           │
           ├─ 如果 store 中也没有 → 向所有 Provider 查询
           │   ossl_algorithm_do_all(libctx, OSSL_OP_SIGNATURE, ...)
           │   │
           │   └─ 对每个 provider:
           │       provider->query_operation(OSSL_OP_SIGNATURE)
           │       → 返回 OSSL_ALGORITHM[] （如 deflt_signature[]）
           │       → 对每条记录:
           │           construct_evp_method() → evp_signature_from_algorithm()
           │           put_evp_method_in_store()  → ossl_method_store_add()
           │
           └─ 再次从 store 查找
               → ossl_method_store_fetch() → 返回匹配的 method
               → ossl_method_store_cache_set() 写入查询缓存
```

### 属性匹配算法 — `ossl_property_match_count()`（property_parse.c:441）

属性列表按 `name_idx` 排序，匹配使用**双指针归并比较**：

```
query:  [fips=yes, provider=fips]     ← 按 name_idx 排序
defn:   [fips=yes, provider=default]  ← 按 name_idx 排序

i=0, j=0: name_idx 相同 → 比较 fips: yes==yes → matches++
i=1, j=1: name_idx 相同 → 比较 provider: fips≠default → 非 optional 则返回 -1（不匹配）
```

**评分规则**：
- 必选属性不匹配 → 返回 -1（立即淘汰）
- 可选属性匹配 → matches++（加分）
- 可选属性不匹配 → 不扣分，继续
- 最终选 score 最高的 IMPLEMENTATION

## 六、缓存淘汰策略

### 阈值触发

当查询缓存条目数 `nelem >= 500`（`IMPL_CACHE_FLUSH_THRESHOLD`）时设置 `need_flush = 1`。

### 随机淘汰 — `ossl_method_cache_flush_some()`（property.c:579）

使用 **xorshift32** 伪随机数生成器，**随机淘汰约 50%** 的缓存条目：

```c
static void impl_cache_flush_cache(QUERY *c, IMPL_CACHE_FLUSH *state) {
    uint32_t n = state->seed;
    n ^= n << 13;
    n ^= n >> 17;
    n ^= n << 5;
    state->seed = n;

    if ((n & 1) != 0)
        impl_cache_free(lh_QUERY_delete(state->cache, c));  // 50% 概率删除
    else
        state->nelem++;  // 50% 概率保留
}
```

**设计理由**（源码注释）：
> 为避免写锁或原子操作维护 LRU/LFU 信息，使用随机淘汰。正常运行中缓存不应达到上限，缓存满通常意味着某种攻击。一个不影响正常性能的次优清理策略优于引入性能开销的精细策略。

### 精确失效

当**新的实现被注册**（`ossl_method_store_add`）或**实现被移除**（`ossl_method_store_remove`）时，对应 nid 的**整个查询缓存被清空**：

```c
// 在 add/remove 时调用
static void ossl_method_cache_flush(store, nid) {
    ALGORITHM *alg = ossl_method_store_retrieve(store, nid);
    if (alg != NULL) {
        ossl_provider_clear_all_operation_bits(store->ctx);
        store->nelem -= lh_QUERY_num_items(alg->cache);
        lh_QUERY_flush(alg->cache);  // 清空该 nid 的所有缓存
    }
}
```

## 七、并发控制

| 操作 | 锁类型 | 说明 |
|------|--------|------|
| `cache_get` | **读锁** | 查询缓存，多线程可并发 |
| `fetch`（属性匹配） | **读锁** | 遍历 impls 栈做属性评分 |
| `cache_set` | **写锁** | 写入缓存条目 |
| `add`（注册实现） | **写锁** | 修改 impls 栈 + 清空缓存 |
| `remove`（移除实现） | **写锁** | 修改 impls 栈 + 清空缓存 |
| `flush_cache` | **写锁** | 批量清理 |

## 八、总结：数据结构与复杂度

```
OSSL_METHOD_STORE
 │
 ├── SPARSE_ARRAY[meth_id] ──→ ALGORITHM        查找: O(1)
 │                               │
 │                               ├── impls: STACK_OF(IMPLEMENTATION)
 │                               │   └── 线性遍历，属性评分匹配
 │                               │       查找: O(n), n=同名算法实现数（通常 1-3）
 │                               │
 │                               └── cache: LHASH_OF(QUERY)
 │                                   └── 按 (query_str, provider) 哈希查找
 │                                       查找: O(1) 摊销
 │
 └── 全局属性（OSSL_GLOBAL_PROPERTIES）
     └── 在 fetch 时与 prop_query 合并
```

| 场景 | 路径 | 复杂度 |
|------|------|--------|
| **热路径（缓存命中）** | cache_get → sparse_array → LHASH | **O(1)** |
| **冷路径（首次查找）** | fetch → sparse_array → 遍历 impls + 属性匹配 | O(n), n ≈ 1-3 |
| **最冷路径（首次构造）** | construct → 遍历所有 provider → 注册 → 再查找 | O(P × A), P=provider 数, A=算法数 |
| **缓存淘汰** | xorshift 随机淘汰 ~50% | O(C), C=缓存条目数 |
