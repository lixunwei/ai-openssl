# OpenSSL Provider 加载与初始化机制深度分析

## 1. 总体架构

OpenSSL 3.x 的 Provider 架构是一个插件系统，将密码算法实现从核心库中解耦。

```
┌──────────────────────────────────────────────┐
│           应用层 (EVP API)                    │
│  EVP_DigestInit / EVP_EncryptInit / ...      │
└──────────────┬───────────────────────────────┘
               │ evp_generic_fetch()
               ▼
┌──────────────────────────────────────────────┐
│         方法构造层 (ossl_method_construct)     │
│  ossl_algorithm_do_all()                      │
│  → ossl_provider_doall_activated()            │
│  → provider->query_operation(op_id)           │
│  → construct() + put_in_store()               │
└──────────────┬───────────────────────────────┘
               │ OSSL_DISPATCH 函数表
               ▼
┌─────────┬─────────┬────────┬────────┬────────┐
│ default │  base   │  fips  │ legacy │ custom │
│ provider│ provider│ module │provider│provider│
└─────────┴─────────┴────────┴────────┴────────┘
```

### 1.1 核心数据结构

```c
// provider_core.c:136
struct ossl_provider_st {
    // === 状态标志 ===
    unsigned int flag_initialized:1;  // 是否已调用 init
    unsigned int flag_activated:1;    // 是否已激活
    unsigned int flag_fallback:1;     // 是否可作为 fallback

    // === 标识 ===
    char *name;                       // provider 名称 ("default", "fips", ...)
    char *path;                       // DSO 模块路径 (动态加载时)
    DSO *module;                      // DSO 句柄 (动态加载时)
    OSSL_provider_init_fn *init_function;  // 初始化函数指针
    STACK_OF(INFOPAIR) *parameters;   // 配置参数

    // === 环境 ===
    OSSL_LIB_CTX *libctx;           // 所属的库上下文
    struct provider_store_st *store;  // 所属的 provider store

    // === Provider 提供的回调 ===
    OSSL_FUNC_provider_teardown_fn *teardown;
    OSSL_FUNC_provider_query_operation_fn *query_operation;  // 核心!
    OSSL_FUNC_provider_gettable_params_fn *gettable_params;
    OSSL_FUNC_provider_get_params_fn *get_params;
    OSSL_FUNC_provider_self_test_fn *self_test;
    OSSL_FUNC_provider_get_capabilities_fn *get_capabilities;

    // === 操作位图缓存 ===
    unsigned char *operation_bits;    // 已查询的操作 ID 位图
    size_t operation_bits_sz;

    // === Provider 私有数据 ===
    void *provctx;                   // Provider 上下文 (PROV_CTX)
    const OSSL_DISPATCH *dispatch;   // Provider 返回的 dispatch 表

    // === 引用计数 ===
    CRYPTO_REF_COUNT refcnt;
    int activatecnt;                 // 激活计数
};
```

### 1.2 Provider Store

```c
// provider_core.c:210
struct provider_store_st {
    OSSL_LIB_CTX *libctx;
    STACK_OF(OSSL_PROVIDER) *providers;        // 已加载的 provider 列表
    STACK_OF(OSSL_PROVIDER_CHILD_CB) *child_cbs;  // 子 libctx 回调
    CRYPTO_RWLOCK *lock;
    char *default_path;                        // DSO 搜索路径
    OSSL_PROVIDER_INFO *provinfo;              // 配置文件注册的 provider 信息
    size_t numprovinfo;
    unsigned int use_fallbacks:1;              // 是否启用 fallback 加载
};
```

Provider store 是一个 `OSSL_LIB_CTX` 级别的数据结构（每个 libctx 有自己的 provider store）。

## 2. 预定义 Provider 列表

```c
// provider_predefined.c:20
const OSSL_PROVIDER_INFO ossl_predefined_providers[] = {
#ifdef FIPS_MODULE
    { "fips", NULL, ossl_fips_intern_provider_init, NULL, 1 },
#else
    { "default", NULL, ossl_default_provider_init, NULL, 1 },  // is_fallback=1
#ifdef STATIC_LEGACY
    { "legacy",  NULL, ossl_legacy_provider_init,  NULL, 0 },
#endif
    { "base",    NULL, ossl_base_provider_init,    NULL, 0 },
    { "null",    NULL, ossl_null_provider_init,    NULL, 0 },
#endif
    { NULL, NULL, NULL, NULL, 0 }
};
```

| Provider | 编译方式 | is_fallback | 角色 |
|----------|---------|-------------|------|
| **default** | 静态链接 | ✅ Yes | 完整密码算法 (RSA/EC/AES/SHA...) + encoder/decoder/store |
| **base** | 静态链接 | ❌ No | 最小 encoder/decoder/store (不含密码算法) |
| **legacy** | 动态加载 (默认) / 静态 (STATIC_LEGACY) | ❌ No | 旧算法 (MD2/MD4/RC4/DES/CAST...) |
| **null** | 静态链接 | ❌ No | 空 provider (禁用所有算法) |
| **fips** | 仅 FIPS 模块内部 | ✅ Yes | FIPS 认证算法 |

**关键**：只有 `is_fallback=1` 的 provider 会被自动加载。

## 3. Provider 加载的四种路径

### 3.1 路径 1: Fallback 自动加载（最常见）

当没有任何 provider 被显式加载时，OpenSSL 在第一次算法 fetch 时自动加载 fallback provider。

```
EVP_MD_fetch("SHA256", NULL)
  → inner_evp_generic_fetch()
    → ossl_method_construct()
      → ossl_algorithm_do_all()
        → ossl_provider_doall_activated()  (provider_core.c:1271)
          ├─ OPENSSL_init_crypto(LOAD_CONFIG)  // 先加载配置
          └─ provider_activate_fallbacks()     // 关键!
```

```c
// provider_core.c:1204
static int provider_activate_fallbacks(struct provider_store_st *store)
{
    // 只执行一次 (use_fallbacks 初始为 1)
    if (!store->use_fallbacks)
        return 1;  // 已经禁用了 fallback

    for (p = ossl_predefined_providers; p->name != NULL; p++) {
        if (!p->is_fallback)
            continue;  // 跳过 base/legacy/null

        // 对 is_fallback=1 的 provider (只有 "default"):
        prov = provider_new(p->name, p->init, NULL);
        prov->libctx = store->libctx;
        provider_activate(prov, 0, 0);  // → provider_init() + flag_activated=1
        prov->store = store;
        sk_OSSL_PROVIDER_push(store->providers, prov);
    }
    store->use_fallbacks = 0;  // 标记完成，下次不再执行
}
```

**结论**：如果用户什么都不做，第一次 `EVP_*_fetch()` 会自动加载 default provider。

### 3.2 路径 2: 显式 API 加载 (`OSSL_PROVIDER_load`)

```c
// 用户代码:
OSSL_PROVIDER *prov = OSSL_PROVIDER_load(NULL, "legacy");
```

```c
// provider.c:52
OSSL_PROVIDER *OSSL_PROVIDER_load(OSSL_LIB_CTX *libctx, const char *name)
{
    // ★ 禁用 fallback 自动加载!
    ossl_provider_disable_fallback_loading(libctx);  // use_fallbacks = 0

    return OSSL_PROVIDER_try_load(libctx, name, 0);
}
```

`OSSL_PROVIDER_try_load` 流程：

```
OSSL_PROVIDER_try_load("legacy")
  │
  ├─ ossl_provider_find() → NULL (未加载)
  │
  ├─ ossl_provider_new(libctx, "legacy", NULL, 0)
  │   ├─ 查 ossl_predefined_providers[] → 找到 legacy → template.init = ossl_legacy_provider_init
  │   │   (如果是非预定义 provider → template.init = NULL → 将动态加载 DSO)
  │   ├─ 查 store->provinfo[] → 查找用户通过 config 添加的信息 (path/params)
  │   └─ provider_new(name, init, params) → 创建 OSSL_PROVIDER 对象
  │
  ├─ ossl_provider_activate(prov, 1, 0)
  │   └─ provider_activate()
  │       └─ provider_init()  // 见 §4
  │
  └─ ossl_provider_add_to_store(prov, &actual, 0)
      ├─ sk_OSSL_PROVIDER_push(store->providers, prov)
      ├─ create_provider_children(prov)  // 通知子 libctx
      └─ store->use_fallbacks = 0  // retain_fallbacks=0 时禁用

注意: OSSL_PROVIDER_load() 会禁用 fallback!
所以如果只 load("legacy")，default provider 不会自动加载，
需要显式 load("default") 或使用 try_load + retain_fallbacks=1。
```

**重要陷阱**：`OSSL_PROVIDER_load()` 会禁用 fallback。如果只加载 legacy 而不加载 default，所有标准算法都不可用。

### 3.3 路径 3: 配置文件加载 (`openssl.cnf`)

```ini
# openssl.cnf 示例:
[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
fips = fips_sect

[default_sect]
activate = 1

[fips_sect]
activate = 1
module = /usr/lib/ossl-modules/fips.so
```

配置加载流程：

```
OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG)
  → provider_conf_init()  // CONF 模块回调
    → NCONF_get_section("provider_sect")
    → for each entry:
        provider_conf_load(libctx, name, value, cnf)
```

```c
// provider_conf.c:139
static int provider_conf_load(...)
{
    // 解析配置节:
    for (ecmd in section) {
        if (confname == "identity")  name = confvalue;   // 覆盖 provider 名
        if (confname == "soft_load") soft = 1;           // 软加载 (失败不报错)
        if (confname == "module")    path = confvalue;   // DSO 路径
        if (confname == "activate")  activate = 1;       // 是否立即激活
    }

    if (activate) {
        // ★ 有 activate=1 的 provider → 禁用 fallback
        ossl_provider_disable_fallback_loading(libctx);

        prov = ossl_provider_find(libctx, name, 1)
            || ossl_provider_new(libctx, name, NULL, 1);
        ossl_provider_set_module_path(prov, path);
        provider_conf_params(prov, NULL, NULL, value, cnf);
        ossl_provider_activate(prov, 1, 0);
        ossl_provider_add_to_store(prov, &actual, 0);
    } else {
        // 没有 activate → 只记录信息到 store->provinfo[]
        // 后续 ossl_provider_new() 会查找这些信息
        entry = {name, path, params};
        ossl_provider_info_add_to_store(libctx, &entry);
    }
}
```

**配置有 `activate=1` 也会禁用 fallback**，所以配置 FIPS 时必须同时配置 `default` 或 `base`。

### 3.4 路径 4: 第三方/动态加载 Provider

当 `init_function == NULL`（未在预定义列表中找到），`provider_init()` 触发 DSO 动态加载：

```c
// provider_core.c:837
if (prov->init_function == NULL) {
    // 1. 确定搜索路径
    load_dir = store->default_path        // openssl.cnf 中设置的路径
            || getenv("OPENSSL_MODULES")  // 环境变量
            || MODULESDIR;                // 编译时默认路径

    // 2. 构造文件名
    module_path = prov->path              // 配置中指定的路径
               || DSO_convert_filename(prov->module, prov->name);
    //   例: name="myprov" → "myprov.so" (Linux) / "myprov.dll" (Windows)
    merged_path = DSO_merge(module_path, load_dir);
    //   例: "/usr/lib/ossl-modules/myprov.so"

    // 3. 加载动态库
    DSO_load(prov->module, merged_path, NULL, 0);

    // 4. 绑定入口函数
    prov->init_function = DSO_bind_func(prov->module, "OSSL_provider_init");
}
```

第三方 provider 必须导出 `OSSL_provider_init` 符号。

## 4. Provider 初始化流程 (`provider_init`)

`provider_init()` 是 provider 的核心初始化函数（provider_core.c:817）：

```
provider_init(prov)
  │
  ├─ [如果 init_function == NULL → 动态加载 DSO (§3.4)]
  │
  ├─ 调用 provider 的 init 函数:
  │   prov->init_function(
  │       (OSSL_CORE_HANDLE *)prov,  // 核心句柄 (就是 OSSL_PROVIDER 指针)
  │       core_dispatch,              // 核心提供给 provider 的 upcall 函数表
  │       &provider_dispatch,         // provider 返回给核心的 dispatch 表
  │       &tmp_provctx               // provider 返回的上下文
  │   )
  │
  ├─ 保存 provider 返回的数据:
  │   prov->provctx = tmp_provctx;
  │   prov->dispatch = provider_dispatch;
  │
  ├─ 解析 provider_dispatch 表:
  │   for each entry:
  │     OSSL_FUNC_PROVIDER_TEARDOWN     → prov->teardown
  │     OSSL_FUNC_PROVIDER_QUERY_OPERATION → prov->query_operation  // ★核心
  │     OSSL_FUNC_PROVIDER_GET_PARAMS   → prov->get_params
  │     OSSL_FUNC_PROVIDER_SELF_TEST    → prov->self_test
  │     ...
  │
  ├─ [加载错误字符串 (p_get_reason_strings)]
  │
  └─ prov->flag_initialized = 1  // 标记初始化完成
```

### 4.1 Core↔Provider 双向通信

```
┌────────────────────────────┐     ┌─────────────────────────────┐
│         Core (libcrypto)   │     │       Provider (.so)        │
│                            │     │                             │
│  core_dispatch[] ────────────────→ Provider 接收的 upcalls:    │
│  ├─ core_get_params()      │     │  ├─ CRYPTO_malloc/free      │
│  ├─ core_get_libctx()      │     │  ├─ BIO_read/write          │
│  ├─ BIO_*()                │     │  ├─ ERR_*()                 │
│  ├─ CRYPTO_malloc/free()   │     │  ├─ get_params()            │
│  ├─ ERR_*()                │     │  └─ RAND_*()                │
│  ├─ RAND_get_entropy()     │     │                             │
│  └─ SELF_TEST_get_cb()     │     │  provider_dispatch[] ──────→│
│                            │  ←──── Provider 提供的回调:      │
│  prov->query_operation ◄───│     │  ├─ teardown()              │
│  prov->teardown ◄──────────│     │  ├─ query_operation()  ★    │
│  prov->get_params ◄────────│     │  ├─ get_params()            │
│  prov->self_test ◄─────────│     │  └─ self_test()             │
│                            │     │                             │
└────────────────────────────┘     └─────────────────────────────┘
```

### 4.2 Default Provider 的 init 函数

```c
// defltprov.c:538
int ossl_default_provider_init(const OSSL_CORE_HANDLE *handle,
                               const OSSL_DISPATCH *in,
                               const OSSL_DISPATCH **out,
                               void **provctx)
{
    // 1. 从 core_dispatch 提取需要的 upcall
    for (; in->function_id != 0; in++) {
        OSSL_FUNC_CORE_GET_PARAMS → c_get_params
        OSSL_FUNC_CORE_GET_LIBCTX → c_get_libctx
    }

    // 2. 创建 provider 上下文
    *provctx = ossl_prov_ctx_new();
    ossl_prov_ctx_set0_libctx(*provctx, c_get_libctx(handle));
    ossl_prov_ctx_set0_handle(*provctx, handle);

    // 3. 返回 dispatch 表
    *out = deflt_dispatch_table;  // → {teardown, query_operation, get_params, ...}

    return 1;
}
```

## 5. Provider 激活机制

### 5.1 `provider_activate()` — 激活一个 Provider

```c
// provider_core.c:1090
static int provider_activate(OSSL_PROVIDER *prov, int lock, int upcalls)
{
    // 1. 如果还没加入 store，先初始化
    if (prov->store == NULL) {
        if (!provider_init(prov))  // 调用 init_function
            return -1;
    }

    // 2. 增加激活计数
    count = ++prov->activatecnt;
    prov->flag_activated = 1;

    // 3. 首次激活时，通知子 libctx 创建对应的 child provider
    if (prov->activatecnt == 1 && prov->store != NULL)
        create_provider_children(prov);

    return count;
}
```

### 5.2 `ossl_provider_activate()` — 公开的激活接口

```c
// provider_core.c:1164
int ossl_provider_activate(OSSL_PROVIDER *prov, int upcalls, int aschild)
{
    count = provider_activate(prov, 1, upcalls);

    // 首次激活时刷新 METHOD_STORE 缓存
    if (count == 1)
        provider_flush_store_cache(prov);
        // → evp_method_store_flush() → 清空所有 query cache

    return count > 0;
}
```

**重要**：首次激活会清空 EVP 层的 METHOD_STORE query cache，确保新 provider 的算法能被发现。

### 5.3 `ossl_provider_deactivate()` — 停用

```c
// provider_core.c:1015
static int provider_deactivate(OSSL_PROVIDER *prov, ...)
{
    count = --prov->activatecnt;
    if (count < 1)
        prov->flag_activated = 0;

    // 通知子 libctx 移除 child provider
    if (removechildren)
        for (child_cb in store->child_cbs)
            child_cb->remove_cb(prov, ...);
}
```

注意：deactivate 不会立即 teardown。Teardown 在 `ossl_provider_free()` 中 refcnt 降到 0 时才执行。

## 6. 算法发现：`query_operation`

Provider 被激活后，核心通过 `query_operation()` 获取算法列表。

### 6.1 `ossl_algorithm_do_all()` — 遍历所有 Provider 的算法

```c
// core_algorithm.c:88
void ossl_algorithm_do_all(libctx, operation_id, provider, pre, fn, post, data)
{
    if (provider == NULL)
        // 遍历所有激活的 provider
        ossl_provider_doall_activated(libctx, algorithm_do_this, &cbdata);
    else
        // 只查询指定 provider
        algorithm_do_this(provider, &cbdata);
}
```

### 6.2 `algorithm_do_this()` — 查询单个 Provider

```c
// core_algorithm.c:27
static int algorithm_do_this(OSSL_PROVIDER *provider, void *cbdata)
{
    for (cur_operation = first_op; cur_operation <= last_op; cur_operation++) {

        // pre-condition: 检查操作位图，避免重复查询
        if (operation_bits[operation_id] == 1)
            continue;  // 已查询过，跳过

        // ★ 调用 provider 的 query_operation
        map = ossl_provider_query_operation(provider, cur_operation, &no_store);
        // 返回 OSSL_ALGORITHM[] 数组

        // 遍历算法数组，调用回调函数
        for (thismap = map; thismap->algorithm_names != NULL; thismap++)
            fn(provider, thismap, no_store, data);
            // → ossl_method_construct_this()
            //   → construct() → put_in_store()

        // post-condition: 设置操作位图
        operation_bits[operation_id] = 1;  // 标记已查询
    }
}
```

### 6.3 Default Provider 的 `deflt_query()`

```c
// defltprov.c:483
static const OSSL_ALGORITHM *deflt_query(void *provctx, int operation_id,
                                         int *no_cache)
{
    *no_cache = 0;  // 允许缓存
    switch (operation_id) {
    case OSSL_OP_DIGEST:    return deflt_digests;   // SHA*, MD5, BLAKE2...
    case OSSL_OP_CIPHER:    return exported_ciphers; // AES, ChaCha20, ...
    case OSSL_OP_MAC:       return deflt_macs;       // HMAC, CMAC, GMAC...
    case OSSL_OP_KDF:       return deflt_kdfs;       // HKDF, PBKDF2, ...
    case OSSL_OP_KEYMGMT:   return deflt_keymgmt;    // RSA, EC, DH, ...
    case OSSL_OP_KEYEXCH:   return deflt_keyexch;    // ECDH, DH, X25519...
    case OSSL_OP_SIGNATURE: return deflt_signature;  // RSA, ECDSA, EdDSA...
    case OSSL_OP_ENCODER:   return deflt_encoder;    // PEM/DER encoder
    case OSSL_OP_DECODER:   return deflt_decoder;    // PEM/DER decoder
    case OSSL_OP_STORE:     return deflt_store;      // file: store
    }
    return NULL;
}
```

### 6.4 操作位图缓存 (`operation_bits`)

```c
// provider_core.c 中的 ossl_provider_test_operation_bit / set_operation_bit

// 每个 provider 有一个动态增长的位图:
// operation_bits[operation_id / 8] & (1 << (operation_id % 8))

// 作用: 避免重复调用 query_operation()
// 一旦某个 operation_id 被查询过，位图标记为 1
// 后续再查询同一 operation_id 时，pre-condition 返回 false → 跳过
```

## 7. 完整时序：从 `EVP_MD_fetch("SHA256")` 到算法可用

```
应用: EVP_MD_fetch(NULL, "SHA256", NULL)
  │
  ├─ evp_generic_fetch(libctx, OSSL_OP_DIGEST, "SHA256", NULL)
  │   │
  │   ├─ inner_evp_generic_fetch()
  │   │   ├─ ossl_namemap_name2num("SHA256") → id=0 (首次，未注册)
  │   │   ├─ ossl_method_store_cache_get(id=0) → miss
  │   │   │
  │   │   └─ ossl_method_construct(libctx, OSSL_OP_DIGEST, ...)
  │   │       │
  │   │       ├─ mcm->get(store) → NULL (空)
  │   │       │
  │   │       └─ ossl_algorithm_do_all(libctx, OSSL_OP_DIGEST, NULL, ...)
  │   │           │
  │   │           └─ ossl_provider_doall_activated(libctx, ...)
  │   │               │
  │   │               ├─ OPENSSL_init_crypto(LOAD_CONFIG) [如果是 default libctx]
  │   │               │   → 加载 openssl.cnf
  │   │               │   → 如果有 [providers] 节 → provider_conf_load() 各个 provider
  │   │               │
  │   │               ├─ provider_activate_fallbacks(store)
  │   │               │   (如果没有任何 provider 被配置加载)
  │   │               │   → provider_new("default", ossl_default_provider_init, NULL)
  │   │               │   → provider_activate() → provider_init()
  │   │               │     → ossl_default_provider_init(handle, core_dispatch,
  │   │               │                                   &provider_dispatch, &provctx)
  │   │               │       → *out = deflt_dispatch_table
  │   │               │       → *provctx = {libctx, handle, bio_method}
  │   │               │     → 解析 provider_dispatch:
  │   │               │       prov->query_operation = deflt_query
  │   │               │       prov->teardown = deflt_teardown
  │   │               │     → prov->flag_initialized = 1
  │   │               │   → prov->activatecnt = 1, flag_activated = 1
  │   │               │   → store->use_fallbacks = 0 (不再触发)
  │   │               │
  │   │               └─ 遍历 store->providers:
  │   │                   → algorithm_do_this(default_prov, ...)
  │   │                     → pre-condition: operation_bits[DIGEST] == 0 → true
  │   │                     → deflt_query(provctx, OSSL_OP_DIGEST, &no_cache)
  │   │                       → return deflt_digests[]  
  │   │                       //= [{"SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1",
  │   │                       //    "provider=default,fips=yes",
  │   │                       //    ossl_sha256_functions}, ...]
  │   │                     → for each algorithm:
  │   │                         ossl_method_construct_this(prov, algo, ...)
  │   │                           → construct() = construct_digest()
  │   │                             → ossl_namemap_add_names(namemap, 0,
  │   │                                 "SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1")
  │   │                               → namemap["SHA256"] = 1
  │   │                               → namemap["SHA-256"] = 1
  │   │                               → namemap["SHA2-256"] = 1
  │   │                               → namemap["2.16.840.1.101.3.4.2.1"] = 1 (OID)
  │   │                             → evp_md_from_algorithm(id=1, algo, prov)
  │   │                               → 解析 ossl_sha256_functions dispatch 表
  │   │                               → 创建 EVP_MD 对象
  │   │                           → put(store, method, prov, names, props)
  │   │                             → ossl_method_store_add(store, prov, meth_id,
  │   │                                 propdef, method)
  │   │                               // meth_id = (name_id << 8) | OSSL_OP_DIGEST
  │   │                     → post-condition: set operation_bits[DIGEST] = 1
  │   │
  │   │       ├─ mcm->get(store) → 找到 SHA256 的 EVP_MD
  │   │       └─ return method
  │   │
  │   ├─ id = ossl_namemap_name2num("SHA256") → id=1 (已注册)
  │   ├─ ossl_method_store_cache_set(store, id, props, method) // 写入 query cache
  │   └─ return EVP_MD*
  │
  └─ EVP_MD_fetch 完成, 返回 EVP_MD 对象
```

## 8. Fallback 机制详解

### 8.1 use_fallbacks 状态机

```
初始状态: use_fallbacks = 1
  │
  ├─ OSSL_PROVIDER_load() 被调用
  │   → ossl_provider_disable_fallback_loading()
  │   → use_fallbacks = 0  ★ 永久禁用
  │
  ├─ 配置文件有 activate=1 的 provider
  │   → ossl_provider_disable_fallback_loading()
  │   → use_fallbacks = 0  ★ 永久禁用
  │
  ├─ ossl_provider_add_to_store(retain_fallbacks=0)
  │   → use_fallbacks = 0  ★ 永久禁用
  │
  └─ provider_activate_fallbacks() 成功
      → use_fallbacks = 0  ★ 完成后禁用

一旦 use_fallbacks = 0，永远不会回到 1。
```

### 8.2 常见配置错误

```c
// ❌ 错误: 只加载 legacy，忘记加载 default
OSSL_PROVIDER_load(NULL, "legacy");   // use_fallbacks = 0!
EVP_MD_fetch(NULL, "SHA256", NULL);   // → NULL! default 没有加载!

// ✅ 正确方式 1: 同时加载 default
OSSL_PROVIDER_load(NULL, "default");
OSSL_PROVIDER_load(NULL, "legacy");

// ✅ 正确方式 2: 使用 try_load + retain_fallbacks
OSSL_PROVIDER_try_load(NULL, "legacy", 1);  // retain_fallbacks=1
EVP_MD_fetch(NULL, "SHA256", NULL);  // 触发 fallback 加载 default
```

## 9. FIPS 模式的特殊处理

### 9.1 FIPS Provider 的双层结构

FIPS module 有两个 provider：

1. **外部 FIPS provider** (`fips.so`)：独立 DSO，导出 `OSSL_provider_init`
2. **内部 FIPS provider** (`ossl_fips_intern_provider_init`)：编译在 FIPS 模块内部

```
┌──────────────────────────────┐
│ 应用 (libcrypto)             │
│  OSSL_LIB_CTX                │
│   └── provider_store         │
│        ├── "fips" provider ──────→ fips.so (DSO)
│        └── "base" provider   │     │
│             (encoder/decoder)│     │ OSSL_provider_init()
└──────────────────────────────┘     │
                                     ▼
                               ┌──────────────────┐
                               │ FIPS Module       │
                               │  inner OSSL_LIB_CTX│
                               │   └── provider_store
                               │        └── "fips" ──→ ossl_fips_intern_provider_init
                               │                      (内部 provider)
                               └──────────────────┘
```

### 9.2 FIPS 自检

```c
// fipsprov.c:539
int OSSL_provider_init_int(...)
{
    // 1. 获取 FIPS 配置参数
    // 2. 创建独立的 OSSL_LIB_CTX
    libctx = OSSL_LIB_CTX_new_child(handle, in);

    // 3. 执行 POST (Power-On Self-Test)
    SELF_TEST_post(&selftest_params, 0);
    // → 运行 Known Answer Tests (KATs)
    // → 完整性检查 (HMAC-SHA256 验证 fips.so)

    // 4. 返回 dispatch 表
    *out = fips_dispatch_table;
}
```

## 10. 子 Library Context 机制

Provider 可以注册 child callback，用于在子 libctx 中镜像 provider 状态：

```c
// provider_core.c:576
static int create_provider_children(OSSL_PROVIDER *prov)
{
    for (i = 0; i < max; i++) {
        child_cb = sk_OSSL_PROVIDER_CHILD_CB_value(store->child_cbs, i);
        child_cb->create_cb((OSSL_CORE_HANDLE *)prov, child_cb->cbdata);
    }
}
```

这主要用于 FIPS 模块，使 FIPS 内部的 libctx 能自动获得外部 provider 的算法。

## 11. 锁定策略

Provider 系统使用多级锁，严格按序获取以避免死锁：

```
获取顺序（从高到低）:
  1. store->lock          (provider store 锁)
  2. prov->flag_lock      (provider 标志锁)
  3. prov->refcnt_lock    (引用计数锁)

规则:
- 持锁时不得调用 upcall (可能触发对方加锁)
- 持锁时可以调用 child callback
- provider_activate_fallbacks() 在持有 store lock 时调用 provider_init()
  (只允许内置 provider，不允许第三方 provider)
```

## 12. 总结

| 阶段 | 核心函数 | 文件 | 说明 |
|------|----------|------|------|
| 预定义注册 | `ossl_predefined_providers[]` | provider_predefined.c | 编译时确定 |
| 配置加载 | `provider_conf_load()` | provider_conf.c | openssl.cnf 解析 |
| 对象创建 | `provider_new()` | provider_core.c:448 | 分配 OSSL_PROVIDER |
| 查找 builtin | `ossl_provider_new()` | provider_core.c:518 | 匹配预定义/config |
| DSO 加载 | `provider_init()` → `DSO_load()` | provider_core.c:817 | 动态加载 .so |
| 初始化 | `provider_init()` → `init_function()` | provider_core.c:904 | 调用 OSSL_provider_init |
| 激活 | `provider_activate()` | provider_core.c:1090 | activatecnt++ |
| Store 注册 | `ossl_provider_add_to_store()` | provider_core.c:598 | 加入 provider_store |
| Fallback | `provider_activate_fallbacks()` | provider_core.c:1204 | 自动加载 default |
| 算法发现 | `query_operation()` | defltprov.c:483 | 返回 OSSL_ALGORITHM[] |
| 方法构造 | `ossl_method_construct()` | core_fetch.c:107 | construct + store |
| 缓存刷新 | `provider_flush_store_cache()` | provider_core.c:1146 | 首次激活时 |
| 停用 | `provider_deactivate()` | provider_core.c:1015 | activatecnt-- |
| 销毁 | `ossl_provider_free()` | provider_core.c:666 | refcnt→0 时 teardown |
