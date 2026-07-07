# OpenSSL NID 与 NAMEMAP 命名机制深度分析

## 一、两套命名系统

OpenSSL 存在**两套并行的命名系统**：

| 系统 | 时代 | 位置 | 用途 |
|------|------|------|------|
| **Legacy OBJ NID** | OpenSSL 1.x 及之前 | `crypto/objects/` | OID ↔ 短名 ↔ 长名 ↔ NID 的静态映射 |
| **OSSL_NAMEMAP** | OpenSSL 3.0+ | `crypto/core_namemap.c` | Provider 时代的动态名称→数字 ID 映射 |

两者通过**预填充机制**桥接：NAMEMAP 初始化时从 legacy OBJ 数据库中导入所有名称。

## 二、Legacy OBJ NID 系统

### 2.1 NID 的生成过程

NID 是在**编译时静态生成**的，流程如下：

```
crypto/objects/objects.txt        ← 人工维护的定义文件
        │                            格式: OID   短名   长名
        ↓
crypto/objects/objects.pl         ← Perl 脚本，解析 objects.txt
        │
        ├→ include/openssl/obj_mac.h  ← #define NID_xxx 数字常量
        │     例: #define NID_rsaEncryption 6
        │
        ├→ crypto/objects/obj_mac.num ← NID 分配表（名称→数字映射）
        │     例: rsaEncryption    6
        │
        └→ crypto/objects/obj_dat.h   ← 编译用的静态数据表
              包含: nid_objs[1248] 数组，按 NID 索引
```

### 2.2 静态 NID 表结构

`obj_dat.h` 生成的核心数组（共 1248 个条目）：

```c
#define NUM_NID 1248
static const ASN1_OBJECT nid_objs[NUM_NID] = {
    // nid_objs[0] = NID_undef
    // nid_objs[6] = { "rsaEncryption", "RSA", OID = 1.2.840.113549.1.1.1, NID=6 }
    // ...
};
```

每个 `ASN1_OBJECT` 包含：
- **短名（sn）**: 如 `"RSA"`
- **长名（ln）**: 如 `"rsaEncryption"`
- **OID 编码**: DER 编码的对象标识符
- **NID**: 数字索引

### 2.3 查找方式

```c
// NID → 对象（直接数组索引）→ O(1)
ASN1_OBJECT *OBJ_nid2obj(int n) {
    if (n >= 0 && n < NUM_NID)
        return &nid_objs[n];       // 直接下标访问
    // 否则查 added 哈希表（运行时动态添加的 OID）
}

// NID → 短名 → O(1)
const char *OBJ_nid2sn(int n) {
    return nid_objs[n].sn;
}

// NID → 长名 → O(1)
const char *OBJ_nid2ln(int n) {
    return nid_objs[n].ln;
}
```

### 2.4 objects.txt 中的别名定义

```
# 格式: OID    : 短名    : 长名
iso 2 840 113549 1 1 1    : RSA    : rsaEncryption

# 别名（Alias）— 不分配新 NID，指向已有对象
!Alias ccitt itu-t
```

别名在 `objects.txt` 中通过 `!Alias` 指令定义，不分配独立 NID，只是 OID 树的另一个路径名。

## 三、OSSL_NAMEMAP — 新一代命名系统

### 3.1 数据结构（core_namemap.c:33）

```c
struct ossl_namemap_st {
    unsigned int stored:1;           // 是否存储在 LIB_CTX 中
    CRYPTO_RWLOCK *lock;             // 读写锁
    LHASH_OF(NAMENUM_ENTRY) *namenum; // 名称→数字的哈希表
    int max_number;                  // 当前最大编号（原子递增）
};

// 哈希表条目
typedef struct {
    char *name;    // 算法名称（如 "RSA"、"rsaEncryption"、"1.2.840.113549.1.1.1"）
    int number;    // 数字标识（name_id）
} NAMENUM_ENTRY;
```

### 3.2 核心机制：别名如何映射到同一 number

**关键函数：`ossl_namemap_add_names()`**（core_namemap.c:304）

当 Provider 注册算法时，名称字符串用 `:` 分隔多个别名：

```c
// 来自 prov/names.h
#define PROV_NAMES_RSA       "RSA:rsaEncryption:1.2.840.113549.1.1.1"
#define PROV_NAMES_AES_256_CBC "AES-256-CBC:AES256:2.16.840.1.101.3.4.1.42"
#define PROV_NAMES_ECDSA     "ECDSA"
#define PROV_NAMES_SHA2_256  "SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1"
```

`ossl_namemap_add_names()` 的处理流程：

```
输入: names = "RSA:rsaEncryption:1.2.840.113549.1.1.1", separator = ':'

第一遍（验证）:
  按 ':' 分割 → ["RSA", "rsaEncryption", "1.2.840.113549.1.1.1"]
  对每个子名查 namemap_name2num_n():
    "RSA" → 已有 number=42?
    "rsaEncryption" → 已有 number=42? ← 必须相同或为 0
    "1.2.840.113549.1.1.1" → number=0（新名称）
  
  如果任何两个名称有不同的非零 number → 报错 CRYPTO_R_CONFLICTING_NAMES

第二遍（注册）:
  对每个子名调用 namemap_add_name_n(namemap, number, name, len):
    ├─ 已存在相同名称 → 直接返回已有 number（不重复添加）
    └─ 不存在 → 创建新 NAMENUM_ENTRY:
         entry.name = strdup("1.2.840.113549.1.1.1")
         entry.number = (number != 0) ? number : ++max_number
         lh_NAMENUM_ENTRY_insert(namenum, entry)

结果: "RSA"、"rsaEncryption"、"1.2.840.113549.1.1.1" 三个名称
      全部映射到同一个 number（如 42）
```

### 3.3 单个名称的注册 — `namemap_add_name_n()`（core_namemap.c:249）

```c
static int namemap_add_name_n(OSSL_NAMEMAP *namemap, int number,
                              const char *name, size_t name_len) {
    // 1. 先查是否已存在
    if ((tmp_number = namemap_name2num_n(namemap, name, name_len)) != 0)
        return tmp_number;  // 已存在，直接返回已有 number

    // 2. 不存在，创建新条目
    namenum = OPENSSL_zalloc(sizeof(*namenum));
    namenum->name = OPENSSL_strndup(name, name_len);
    
    // 3. 分配 number
    namenum->number = number != 0 
        ? number                               // 使用指定的 number（别名绑定）
        : 1 + tsan_counter(&namemap->max_number); // 原子递增，生成新 number
    
    // 4. 插入 LHASH
    lh_NAMENUM_ENTRY_insert(namemap->namenum, namenum);
    return namenum->number;
}
```

### 3.4 查找 — 名称到数字

```c
// 大小写不敏感的哈希
static unsigned long namenum_hash(const NAMENUM_ENTRY *n) {
    return ossl_lh_strcasehash(n->name);  // 大小写不敏感哈希
}

// 大小写不敏感的比较
static int namenum_cmp(const NAMENUM_ENTRY *a, const NAMENUM_ENTRY *b) {
    return strcasecmp(a->name, b->name);  // 大小写不敏感比较
}

// 查找: O(1) 摊销
int ossl_namemap_name2num(namemap, "RSA")
  → LHASH_retrieve → 找到 {name="RSA", number=42}
  → 返回 42

int ossl_namemap_name2num(namemap, "rsaEncryption")
  → LHASH_retrieve → 找到 {name="rsaEncryption", number=42}
  → 返回 42（同一个 number！）
```

### 3.5 反向查找 — 数字到名称

```c
// number → name（遍历整个 LHASH，O(n)）
const char *ossl_namemap_num2name(namemap, 42, idx)
  → 遍历所有 NAMENUM_ENTRY，找 number==42 的第 idx 个
  → idx=0 返回第一个匹配名称（如 "RSA"）
```

反向查找效率较低（O(n)），但只在错误报告等非关键路径使用。

## 四、Legacy NID → NAMEMAP 的桥接

### 4.1 预填充过程

`ossl_namemap_stored()`（core_namemap.c:467）在首次获取 NAMEMAP 时触发预填充：

```c
OSSL_NAMEMAP *ossl_namemap_stored(OSSL_LIB_CTX *libctx) {
    namemap = ossl_lib_ctx_get_data(libctx, ...);
    
    if (ossl_namemap_empty(namemap)) {
        // 1. 初始化 legacy 数据库
        OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS
                          | OPENSSL_INIT_ADD_ALL_DIGESTS, NULL);
        
        // 2. 导入所有 cipher 名称
        OBJ_NAME_do_all(OBJ_NAME_TYPE_CIPHER_METH, get_legacy_cipher_names, namemap);
        
        // 3. 导入所有 digest 名称
        OBJ_NAME_do_all(OBJ_NAME_TYPE_MD_METH, get_legacy_md_names, namemap);
        
        // 4. 导入所有 PKEY 算法名称
        for (i = 0; i < EVP_PKEY_asn1_get_count(); i++)
            get_legacy_pkey_meth_names(EVP_PKEY_asn1_get0(i), namemap);
    }
}
```

### 4.2 每个 legacy 算法的名称导入

`get_legacy_evp_names()`（core_namemap.c:383）为每个算法注册多个名称到同一 number：

```c
static void get_legacy_evp_names(int base_nid, int nid, 
                                  const char *pem_name, void *arg) {
    int num = 0;  // 从 0 开始，让第一个名称分配新 number

    // 1. 注册 base_nid 的短名和长名
    if (base_nid != NID_undef) {
        num = ossl_namemap_add_name(arg, num, OBJ_nid2sn(base_nid));  // "RSA"
        num = ossl_namemap_add_name(arg, num, OBJ_nid2ln(base_nid));  // "rsaEncryption"
    }
    
    // 2. 注册 nid 的短名、长名和 OID 文本
    if (nid != NID_undef) {
        num = ossl_namemap_add_name(arg, num, OBJ_nid2sn(nid));
        num = ossl_namemap_add_name(arg, num, OBJ_nid2ln(nid));
        // OID 文本形式
        if (OBJ_obj2txt(txtoid, sizeof(txtoid), OBJ_nid2obj(nid), 1) > 0)
            num = ossl_namemap_add_name(arg, num, txtoid);  // "1.2.840.113549.1.1.1"
    }
    
    // 3. 注册 PEM 名称
    if (pem_name != NULL)
        num = ossl_namemap_add_name(arg, num, pem_name);
}
```

**关键**：所有 `add_name` 调用使用同一个 `num` 变量。第一个调用时 `num=0`，分配新 number（如 42），后续调用传入 `num=42`，所有名称都绑定到同一个 number。

### 4.3 RSA 的完整别名示例

```
Legacy OBJ 系统:
  NID=6 → sn="RSA", ln="rsaEncryption", OID=1.2.840.113549.1.1.1

预填充到 NAMEMAP:
  "RSA"                      → number=42
  "rsaEncryption"            → number=42
  "1.2.840.113549.1.1.1"     → number=42

Provider 注册时:
  PROV_NAMES_RSA = "RSA:rsaEncryption:1.2.840.113549.1.1.1"
  → ossl_namemap_add_names(namemap, 0, "RSA:rsaEncryption:1.2.840.113549.1.1.1", ':')
  → 第一遍验证: "RSA" → 42, "rsaEncryption" → 42, "1.2.840..." → 42 (一致)
  → 第二遍注册: 全部已存在，不重复添加
  → 返回 42

fetch 时:
  EVP_SIGNATURE_fetch(ctx, "RSA", NULL)
    → ossl_namemap_name2num(namemap, "RSA") → 42
    → evp_method_id(42, OSSL_OP_SIGNATURE=12) → (42 << 8) | 12 = 10764
    → 查 METHOD_STORE[10764]
```

## 五、name_id 与 meth_id 的计算

### 5.1 name_id

- 由 NAMEMAP 分配的**递增整数**
- 第一个注册的算法得到 1，第二个得到 2，以此类推
- 同一算法的所有别名共享同一个 name_id
- 取值范围：1 ~ 2^23 - 1（约 838 万）

### 5.2 meth_id

在 METHOD_STORE 中使用的复合 key，由 name_id 和 operation_id 组合：

```c
#define METHOD_ID_OPERATION_MASK   0x000000FF   // 低 8 位: operation_id
#define METHOD_ID_NAME_MASK        0x7FFFFF00   // 高 23 位: name_id
#define METHOD_ID_NAME_OFFSET      8

static uint32_t evp_method_id(int name_id, unsigned int operation_id) {
    return ((name_id << 8) & 0x7FFFFF00) | (operation_id & 0xFF);
}
```

**编码格式**：
```
 bit31                  bit8 bit7           bit0
 ┌──────────────────────┬────────────────────┐
 │     name_id (23位)    │  operation_id (8位) │
 └──────────────────────┴────────────────────┘

例: RSA(42) + SIGNATURE(12) = (42 << 8) | 12 = 10764
```

这意味着：
- 最多支持 **255 种操作类型**（operation_id: 1-255）
- 最多支持约 **838 万种算法名称**

## 六、完整的名称解析流程

```
用户调用 EVP_SIGNATURE_fetch(ctx, "rsaEncryption", "provider=fips")
        │
        ↓
evp_generic_fetch(ctx, OSSL_OP_SIGNATURE=12, "rsaEncryption", "provider=fips", ...)
        │
        ├─ ① NAMEMAP 查找 name_id
        │   ossl_namemap_name2num(namemap, "rsaEncryption")
        │   → LHASH: strcasehash("rsaEncryption") → bucket → 找到 {name, number=42}
        │   → name_id = 42
        │
        ├─ ② 计算 meth_id
        │   evp_method_id(42, 12) = (42 << 8) | 12 = 10764
        │
        ├─ ③ 查询缓存
        │   ossl_method_store_cache_get(store, prov, 10764, "provider=fips", &method)
        │   → SPARSE_ARRAY[10764] → ALGORITHM → LHASH("provider=fips") → 命中?
        │
        ├─ ④ 若未命中，属性匹配查找
        │   ossl_method_store_fetch(store, 10764, "provider=fips", &method)
        │   → SPARSE_ARRAY[10764] → ALGORITHM → 遍历 impls 栈
        │   → ossl_property_match_count(query, impl->properties)
        │
        └─ ⑤ 若 store 为空，从 Provider 构造
            ossl_method_construct()
            → provider->query_operation(12) → deflt_signature[] 或 fips_signature[]
            → 对 "RSA:rsaEncryption:1.2.840.113549.1.1.1" 条目:
                ossl_namemap_add_names(...) → 确认 number=42
                evp_signature_from_algorithm() → 创建 EVP_SIGNATURE
                ossl_method_store_add(store, ..., 10764, ...) → 存入 store
```

## 七、总结

| 维度 | Legacy NID | NAMEMAP name_id |
|------|-----------|-----------------|
| **分配时机** | 编译时（objects.pl 生成） | 运行时（原子递增） |
| **值域** | 0 ~ 1247（当前） | 1 ~ 2^23 |
| **存储** | 静态数组 `nid_objs[]` | LHASH 哈希表 |
| **查找** | O(1) 数组下标 | O(1) 哈希查找 |
| **别名** | OBJ_NAME 哈希表 | 同一 number 的多个 NAMENUM_ENTRY |
| **大小写** | 敏感 | **不敏感**（strcasecmp） |
| **OID 支持** | 原生支持 | 作为普通字符串名称 |
| **桥接** | → 预填充到 NAMEMAP | ← 从 legacy 导入 |

**别名统一的核心机制**：
1. `ossl_namemap_add_names("RSA:rsaEncryption:1.2.840.113549.1.1.1", ':')`
2. 第一个名称分配新 number（或复用已有）
3. 后续名称使用**相同的 number**
4. 查找任何一个别名都返回同一个 number
5. METHOD_STORE 用 `(number << 8 | op_id)` 索引，不同别名查到同一个 method
