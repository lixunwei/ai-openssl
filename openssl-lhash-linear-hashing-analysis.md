# OpenSSL LHASH 线性哈希实现分析 — 动态扩容/缩容

## 1. 算法基础

OpenSSL 的 LHASH 实现基于 **Linear Hashing** (Litwin, 1980)：

> 论文: "Linear hashing: A new tool for file and table addressing"
> Proc. 6th Conference on Very Large Databases: 212-223

**核心特点**：
- **渐进式扩容**：每次只分裂一个桶，避免一次性 rehash 所有元素
- **两级哈希**：通过 `p` 指针跟踪分裂进度，实现 O(1) 摊还扩容
- **负载因子驱动**：超过上限自动扩容，低于下限自动缩容

## 2. 数据结构

```c
// crypto/lhash/lhash_local.h
struct lhash_node_st {
    void *data;                    // 存储的元素指针
    struct lhash_node_st *next;    // 链表下一节点
    unsigned long hash;            // 缓存的哈希值 (避免重复计算)
};

struct lhash_st {
    OPENSSL_LH_NODE **b;           // 桶数组 (指针数组)
    OPENSSL_LH_COMPFUNC comp;      // 比较函数
    OPENSSL_LH_HASHFUNC hash;      // 哈希函数

    unsigned int num_nodes;        // 当前活跃桶数 (逻辑桶数)
    unsigned int num_alloc_nodes;  // 已分配的桶数 (物理容量)
    unsigned int p;                // 下一个要分裂的桶 (split pointer)
    unsigned int pmax;             // 当前轮次的桶数上限

    unsigned long up_load;         // 扩容阈值 (load × 256)
    unsigned long down_load;       // 缩容阈值 (load × 256)
    unsigned long num_items;       // 当前元素总数

    // 统计计数器 (省略)
    int error;                     // 错误标志
};
```

## 3. 初始化

```c
// crypto/lhash/lhash.c:47-74
#define MIN_NODES  16
#define UP_LOAD    (2 * LH_LOAD_MULT)   // 2 × 256 = 512 → 负载因子 > 2 时扩容
#define DOWN_LOAD  (LH_LOAD_MULT)       // 1 × 256 = 256 → 负载因子 < 1 时缩容

OPENSSL_LHASH *OPENSSL_LH_new(hash_func, comp_func) {
    ret->b = OPENSSL_zalloc(sizeof(*ret->b) * MIN_NODES);  // 16 个桶
    ret->num_nodes = MIN_NODES / 2;        // 逻辑上 8 个活跃桶
    ret->num_alloc_nodes = MIN_NODES;      // 物理分配 16 个桶位
    ret->pmax = MIN_NODES / 2;             // 当前轮次上限 = 8
    ret->p = 0;                            // 分裂指针从 0 开始
    ret->up_load = UP_LOAD;                // 512
    ret->down_load = DOWN_LOAD;            // 256
}
```

**初始状态图**:
```
p=0, pmax=8, num_nodes=8, num_alloc_nodes=16
桶: [0][1][2][3][4][5][6][7] [8][9][10][11][12][13][14][15]
     ^^^^^^^^^^^^^^^^^^^^^^^^  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
     逻辑活跃区 (num_nodes=8)   预分配但未使用 (NULL)
     ^
     p (下一个要分裂的桶)
```

## 4. 桶定位 — getrn()

```c
// crypto/lhash/lhash.c:304-333
static OPENSSL_LH_NODE **getrn(OPENSSL_LHASH *lh, const void *data,
                               unsigned long *rhash) {
    hash = lh->hash(data);
    *rhash = hash;

    // 线性哈希的两级定位
    nn = hash % lh->pmax;           // 先用 pmax 取模
    if (nn < lh->p)
        nn = hash % lh->num_alloc_nodes;  // 如果落在已分裂区域，用更大模数

    // 在桶内链表中查找
    ret = &(lh->b[(int)nn]);
    for (n1 = *ret; n1 != NULL; n1 = n1->next) {
        if (n1->hash != hash) { ret = &(n1->next); continue; }
        if (cf(n1->data, data) == 0) break;  // 找到
        ret = &(n1->next);
    }
    return ret;  // 返回指向节点指针的指针 (方便插入/删除)
}
```

**两级定位逻辑**：
```
hash % pmax = nn
  如果 nn >= p → 桶号 = nn (未分裂)
  如果 nn < p  → 桶号 = hash % (2*pmax) (已分裂，需要更细的模数)
```

这确保了：
- 已分裂的桶 [0..p-1] 使用 `hash % num_alloc_nodes` (= 2*pmax) 精确定位
- 未分裂的桶 [p..pmax-1] 使用 `hash % pmax` 定位

## 5. 扩容 — expand()

```c
// crypto/lhash/lhash.c:223-267
static int expand(OPENSSL_LHASH *lh) {
    nni = lh->num_alloc_nodes;
    p = lh->p;
    pmax = lh->pmax;

    if (p + 1 >= pmax) {
        // 一轮分裂完成 → 翻倍分配
        j = nni * 2;
        n = OPENSSL_realloc(lh->b, sizeof(OPENSSL_LH_NODE *) * j);
        memset(n + nni, 0, sizeof(*n) * (j - nni));  // 新桶清零
        lh->b = n;
        lh->pmax = nni;           // pmax 翻倍
        lh->num_alloc_nodes = j;  // 物理容量翻倍
        lh->p = 0;               // p 重置为 0
    } else {
        lh->p++;                  // 只推进分裂指针
    }

    lh->num_nodes++;              // 多一个逻辑桶

    // 分裂桶 p 的元素
    n1 = &(lh->b[p]);            // 原桶
    n2 = &(lh->b[p + pmax]);    // 新桶 (位于 p + pmax 位置)
    *n2 = NULL;

    for (np = *n1; np != NULL;) {
        hash = np->hash;
        if ((hash % nni) != p) {
            // 元素应该移到新桶
            *n1 = (*n1)->next;
            np->next = *n2;
            *n2 = np;
        } else {
            // 元素留在原桶
            n1 = &((*n1)->next);
        }
        np = *n1;
    }
    return 1;
}
```

### 扩容触发条件 (在 insert 中检查)：

```c
// lhash.c:112
if (lh->up_load <= (lh->num_items * LH_LOAD_MULT / lh->num_nodes))
    expand(lh);

// 等价于: num_items / num_nodes >= up_load / 256
// 即: 负载因子 >= 2.0 时扩容
```

### 扩容过程示例：

```
初始: p=0, pmax=4, num_nodes=4, alloc=8
桶: [0:A,E][1:B][2:C][3:D]  [4:][5:][6:][7:]

第1次expand: 分裂桶0
  hash(A)%8==0 → 留在桶0
  hash(E)%8==4 → 移到桶4
  p=1, num_nodes=5
桶: [0:A][1:B][2:C][3:D]  [4:E][5:][6:][7:]

第2次expand: 分裂桶1
  p=2, num_nodes=6
  ...

第4次expand: p+1 >= pmax → realloc 翻倍
  pmax=8, alloc=16, p=0, num_nodes=8
  开始新一轮分裂...
```

## 6. 缩容 — contract()

```c
// crypto/lhash/lhash.c:269-302
static void contract(OPENSSL_LHASH *lh) {
    // 取最后一个桶 (p + pmax - 1) 的所有元素
    np = lh->b[lh->p + lh->pmax - 1];
    lh->b[lh->p + lh->pmax - 1] = NULL;

    if (lh->p == 0) {
        // 一轮收缩完成 → 物理空间减半
        n = OPENSSL_realloc(lh->b, sizeof(*) * lh->pmax);
        lh->num_alloc_nodes /= 2;
        lh->pmax /= 2;
        lh->p = lh->pmax - 1;
        lh->b = n;
    } else {
        lh->p--;   // 分裂指针回退
    }

    lh->num_nodes--;

    // 将取出的元素追加到桶 p 的末尾
    n1 = lh->b[(int)lh->p];
    if (n1 == NULL)
        lh->b[(int)lh->p] = np;
    else {
        while (n1->next != NULL)
            n1 = n1->next;
        n1->next = np;  // 直接拼接 (无需 rehash，因为这些元素本来就属于桶 p)
    }
}
```

### 缩容触发条件 (在 delete 中检查)：

```c
// lhash.c:158-160
if ((lh->num_nodes > MIN_NODES) &&
    (lh->down_load >= (lh->num_items * LH_LOAD_MULT / lh->num_nodes)))
    contract(lh);

// 等价于: num_items / num_nodes <= down_load / 256
// 即: 负载因子 <= 1.0 时缩容
// 额外约束: 桶数不低于 MIN_NODES(16)
```

## 7. Session 缓存中的特殊用法

### 7.1 flush_sessions 临时禁用缩容

```c
// ssl/ssl_sess.c:1144-1176
lh_SSL_SESSION_set_down_load(s->sessions, 0);  // ← 设为 0，禁止缩容

while (尾部超时) {
    lh_SSL_SESSION_delete(s->sessions, current);  // 删除不触发 contract
    ...
}

lh_SSL_SESSION_set_down_load(s->sessions, i);  // ← 恢复原值
```

**原因**: flush 可能批量删除大量 session，如果每次 delete 都可能触发 contract + realloc，性能会很差。设 `down_load=0` 使条件 `0 >= items*256/nodes` 永远为假，跳过缩容。

### 7.2 Session ID 哈希

```c
// ssl/ssl_lib.c:3129-3146
static unsigned long ssl_session_hash(const SSL_SESSION *a) {
    // session_id 本身是随机字节 → 前 4 字节已经足够均匀
    return session_id[0] | (session_id[1]<<8)
         | (session_id[2]<<16) | (session_id[3]<<24);
}
```

由于 session_id 是随机生成的，前 4 字节本身就有很好的均匀分布，不需要复杂的哈希函数。

## 8. 负载因子与性能分析

| 参数 | 值 | 含义 |
|------|-----|------|
| `LH_LOAD_MULT` | 256 | 定点数乘法器 |
| `UP_LOAD` | 512 | 负载因子 > 2.0 触发扩容 |
| `DOWN_LOAD` | 256 | 负载因子 < 1.0 触发缩容 |
| `MIN_NODES` | 16 | 最小桶数 (不再缩容) |

**性能特征**：
- 平均链长: 负载因子 1.0~2.0 → 平均每桶 1~2 个元素
- 查找: O(1) 平均 (链长极短)
- 扩容摊还: 每次 expand 只移动一个桶的元素
- realloc 频率: 每 `pmax` 次扩容才做一次 realloc (翻倍时)

### 20480 session 的典型状态：

```
items = 20480, 负载因子目标 ≈ 1.5
num_nodes ≈ 10240~20480 (在 1.0~2.0 之间)
num_alloc_nodes ≈ 下一个 2^n ≥ num_nodes
每桶平均 1~2 个 session → 查找极快
```

## 9. 与标准哈希表的对比

| 特性 | OpenSSL LHASH | 标准链地址哈希 |
|------|--------------|---------------|
| 扩容方式 | 渐进式 (一次一桶) | 一次性 rehash 全部 |
| 扩容延迟 | O(链长) ≈ O(1) | O(n) 最坏情况 |
| 内存分配 | realloc (偶发) | malloc 新数组 + free 旧 |
| 缩容 | 支持 (合并回桶) | 通常不支持 |
| 迭代安全 | doall 遍历 (反向) | 不安全 |
| 哈希缓存 | 节点存储 hash 值 | 通常不存储 |

## 10. 线性哈希的完整分裂周期

```
Round 0: pmax=8, p循环 0→7
  expand 8次: 桶数 8→16, realloc 1次 (第8次时翻倍到32)
  
Round 1: pmax=16, p循环 0→15
  expand 16次: 桶数 16→32, realloc 1次

Round 2: pmax=32, p循环 0→31
  expand 32次: 桶数 32→64, realloc 1次

总结: 每轮 realloc 一次，轮内所有 expand 只做桶分裂 (O(链长))
```

## 11. getrn 返回值的巧妙设计

```c
OPENSSL_LH_NODE **getrn(...)
```

返回 `OPENSSL_LH_NODE **` (指向节点指针的指针)：

- **找到元素**: 返回指向该节点的 prev->next 或 b[i] 的地址
  - 删除: `*rn = (*rn)->next` (直接摘除)
  - 替换: `(*rn)->data = new_data`
  
- **未找到**: 返回指向链表尾部 NULL 的地址
  - 插入: `*rn = new_node` (直接挂上)

这消除了插入/删除时对头节点的特殊处理。

## 12. 完整数据流

```
insert(data):
  1. 检查负载: items*256/nodes >= up_load(512)?
     └── 是 → expand() (分裂一个桶或翻倍)
  2. getrn(data, &hash) → 定位
     ├── 找到 → 替换 data (返回旧值)
     └── 未找到 → 分配新节点, 挂上, items++

delete(data):
  1. getrn(data, &hash) → 定位
     ├── 找到 → 摘除节点, free, items--
     └── 未找到 → 返回 NULL
  2. 检查负载: nodes>MIN && items*256/nodes <= down_load(256)?
     └── 是 → contract() (合并一个桶或减半)

retrieve(data):
  1. getrn(data, &hash) → 定位
     ├── 找到 → 返回 data
     └── 未找到 → 返回 NULL
  (只读操作, 无结构变更)
```
