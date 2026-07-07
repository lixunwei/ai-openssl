# OpenSSL OSSL_STORE 文件加载完整流程分析

## 1. 架构总览

OSSL_STORE 是 OpenSSL 3.x 的统一对象加载框架，支持从文件、URI、目录加载密钥、证书、CRL、PKCS#12 等对象。

```
用户 API 层:
  OSSL_STORE_open("file:/path/to/key.pem")
  OSSL_STORE_load(ctx) → OSSL_STORE_INFO

框架层 (crypto/store/store_lib.c):
  ┌──────────────────────────────────────┐
  │  OSSL_STORE_CTX                       │
  │  ├─ scheme 路由 (file/pkcs11/...)     │
  │  ├─ 调度 loader->p_load()            │
  │  └─ 结果处理 ossl_store_handle_load_result() │
  └──────────────────────────────────────┘

Provider 层 (providers/implementations/storemgmt/file_store.c):
  ┌──────────────────────────────────────┐
  │  file: scheme STORE_LOADER            │
  │  ├─ file_open(): URI→BIO             │
  │  ├─ file_load(): OSSL_DECODER 链执行  │
  │  └─ any2obj: 最后兜底 decoder         │
  └──────────────────────────────────────┘

Decoder 链:
  PEM→DER → DER→RSA/EC/DSA/... → any2obj(DER/MSBLOB/PVK)
```

## 2. 完整流程分解

### 2.1 Phase 1: `OSSL_STORE_open()` — URI 解析与 Loader 获取

```c
// store_lib.c:62
OSSL_STORE_CTX *
OSSL_STORE_open_ex(const char *uri, ...)
{
    // 1. Scheme 解析与优先级
    schemes[0] = "file";  // 永远先尝试 file scheme

    if (strncasecmp(uri, "file:", 5) == 0) {
        // 去掉 "file:" 前缀
    } else if (strchr(uri, ':') != NULL) {
        // 有其他 scheme (如 "pkcs11:")
        if (strncmp(p, "//", 2) == 0)
            schemes_n--;  // 有 authority "://"，不再尝试 file
        schemes[1] = extracted_scheme;
    }

    // 2. 按优先级尝试 Loader
    for (i = 0; i < schemes_n; i++) {
        // 先尝试 legacy engine loader
        loader = ossl_store_get0_loader_int(scheme);
        // 再尝试 provider fetched loader
        fetched_loader = OSSL_STORE_LOADER_fetch(libctx, scheme, propq);
        loader_ctx = fetched_loader->p_open(provctx, uri);  // → file_open()
    }

    // 3. 构造 OSSL_STORE_CTX
    ctx->fetched_loader = fetched_loader;
    ctx->loader_ctx = loader_ctx;
}
```

### 2.2 Phase 2: `file_open()` — 文件打开

```c
// file_store.c:197
static void *file_open(void *provctx, const char *uri)
{
    // 1. 解析 URI 路径（支持 "file:///path" 和裸路径）
    // 2. stat() 判断是文件还是目录
    if (S_ISDIR(st.st_mode))
        ctx = file_open_dir(path, uri, provctx);   // 目录模式
    else {
        bio = BIO_new_file(path, "rb");             // 二进制模式打开文件
        ctx = file_open_stream(bio, uri, provctx);  // 文件模式
    }
}
```

**关键**：文件以 `"rb"` (二进制只读) 模式打开，不做任何格式预判。

### 2.3 Phase 3: `OSSL_STORE_load()` — 加载循环

```c
// store_lib.c:401
OSSL_STORE_INFO *OSSL_STORE_load(OSSL_STORE_CTX *ctx)
{
    ctx->loading = 1;

    // 1. 检查缓存（PKCS#12 展开的多个对象）
    if (ctx->cached_info != NULL)
        return sk_OSSL_STORE_INFO_shift(ctx->cached_info);

    // 2. 调用 provider loader
    struct ossl_load_result_data_st load_data;
    load_data.v = NULL;
    load_data.ctx = ctx;

    ctx->fetched_loader->p_load(
        ctx->loader_ctx,
        ossl_store_handle_load_result,   // 结果回调
        &load_data,
        ossl_pw_passphrase_callback_dec, // 密码回调
        &ctx->pwdata
    );
    // → file_load() → file_load_file()

    v = load_data.v;  // 从回调中提取结果

    // 3. 后处理
    if (ctx->post_process != NULL)
        v = ctx->post_process(v, ctx->post_process_data);

    return v;
}
```

每次 `OSSL_STORE_load()` 从文件中读取**一个对象**。对于 PEM 文件，可以连续调用来读取多个对象。

### 2.4 Phase 4: `file_load_file()` — Decoder 链执行

```c
// file_store.c:516
static int file_load_file(struct file_ctx_st *ctx, ...)
{
    // 1. 首次调用时构建 decoder 链
    file_setup_decoders(ctx);

    // 2. 设置 construct 回调
    data.object_cb = object_cb;  // = ossl_store_handle_load_result
    OSSL_DECODER_CTX_set_construct_data(ctx->_.file.decoderctx, &data);

    // 3. 启动 decoder 链
    OSSL_DECODER_from_bio(ctx->_.file.decoderctx, ctx->_.file.file);
}
```

### 2.5 Phase 4a: `file_setup_decoders()` — 构建 Decoder 链

这是最关键的函数之一，构建了一条完整的 decoder 处理链：

```c
// file_store.c:420
static int file_setup_decoders(struct file_ctx_st *ctx)
{
    // Step 1: 创建 OSSL_DECODER_CTX
    ctx->_.file.decoderctx = OSSL_DECODER_CTX_new();

    // Step 2: 设置输入类型过滤（默认 NULL = 自动检测）
    OSSL_DECODER_CTX_set_input_type(ctx->_.file.decoderctx,
                                    ctx->_.file.input_type);

    // Step 3: 根据 expected_type 设置 input_structure
    switch (ctx->expected_type) {
    case OSSL_STORE_INFO_CERT:
        OSSL_DECODER_CTX_set_input_structure(decoderctx, "Certificate");
        break;
    case OSSL_STORE_INFO_CRL:
        OSSL_DECODER_CTX_set_input_structure(decoderctx, "CertificateList");
        break;
    }

    // Step 4: 添加 any2obj "兜底" decoder（DER/MSBLOB/PVK → raw object）
    for (to_algo = ossl_any_to_obj_algorithm; ...) {
        to_obj = ossl_decoder_from_algorithm(0, to_algo, NULL);
        ossl_decoder_ctx_add_decoder_inst(decoderctx, to_obj_inst);
    }
    // 此时栈: [der2obj, msblob2obj, pvk2obj]

    // Step 5: 自动扩展 decoder 链
    OSSL_DECODER_CTX_add_extra(ctx->_.file.decoderctx, libctx, propq);
    // 此时栈: [der2obj, msblob2obj, pvk2obj, PEM→DER, ...]

    // Step 6: 设置 construct 回调
    OSSL_DECODER_CTX_set_construct(decoderctx, file_load_construct);
}
```

**最终的 Decoder 栈（从底到顶）：**

```
┌─────────────────────────────────────┐
│ der2obj    (input=DER, 兜底)         │ ← 读取 ASN.1 DER blob
│ msblob2obj (input=MSBLOB, 兜底)      │ ← 读取 MS BLOB 格式
│ pvk2obj    (input=PVK, 兜底)         │ ← 读取 PVK 格式
├─────────────────────────────────────┤
│ PEM→DER    (input=PEM, output=DER)  │ ← add_extra 自动添加
└─────────────────────────────────────┘
```

**注意**：STORE 的 decoder 链和 `OSSL_DECODER_CTX_new_for_pkey()` 的不同。
STORE 用 `any2obj` 兜底 + `add_extra` 扩展，产出的是**原始 object abstraction**（类型未知的 DER blob），
而不是直接产出 EVP_PKEY。EVP_PKEY 的构建延迟到 `ossl_store_handle_load_result()` 中。

### 2.6 Phase 5: `ossl_store_handle_load_result()` — 结果类型识别

这是 STORE 的核心结果处理器。它接收 decoder 链产出的 object abstraction，然后按优先级尝试识别类型：

```c
// store_result.c:85
int ossl_store_handle_load_result(const OSSL_PARAM params[], void *arg)
{
    // 1. 提取参数
    helper_data.object_type = params["type"];       // PKEY/CERT/CRL/UNKNOWN
    helper_data.data_type = params["data-type"];     // "RSA", "EC", etc.
    helper_data.data_structure = params["data-structure"];
    helper_data.octet_data = params["data"];          // DER 字节
    helper_data.ref = params["reference"];             // provider 内部引用

    // 2. 按优先级尝试解码（串行尝试，先成功先返回）
    if (*v == NULL) try_name(...);     // OSSL_OBJECT_NAME  (目录项)
    if (*v == NULL) try_key(...);      // OSSL_OBJECT_PKEY  (密钥)
    if (*v == NULL) try_cert(...);     // OSSL_OBJECT_CERT  (证书)
    if (*v == NULL) try_crl(...);      // OSSL_OBJECT_CRL   (CRL)
    if (*v == NULL) try_pkcs12(...);   // OSSL_OBJECT_PKCS12 (容器)
}
```

### 2.7 Phase 5a: `try_key()` — 密钥解码的三重回退

```c
// store_result.c:368
static int try_key(...)
{
    if (data->object_type == OSSL_OBJECT_PKEY && data->ref != NULL) {
        // 路径1: 通过 provider 引用加载（最优）
        pk = try_key_ref(data, ctx, provider, libctx, propq);
        //   → EVP_KEYMGMT_fetch() → evp_keymgmt_load()
    }
    else if (data->octet_data != NULL) {
        // 路径2: 通过 OSSL_DECODER 解码 DER bytes
        pk = try_key_value(data, ctx, cb, cbarg, libctx, propq);
        //   → OSSL_DECODER_CTX_new_for_pkey(&pk, NULL, structure, type, ...)
        //   → OSSL_DECODER_from_data()

        // 路径3: Legacy 兜底
        if (pk == NULL)
            pk = try_key_value_legacy(data, &store_info_new, ...);
            //   → d2i_PUBKEY_ex()
            //   → d2i_X509_SIG() + PKCS12_pbe_crypt() → d2i_PKCS8_PRIV_KEY_INFO()
    }

    // 根据密钥内容确定 STORE_INFO 类型
    if (has_private_key)  → OSSL_STORE_INFO_new_PKEY
    if (has_public_key)   → OSSL_STORE_INFO_new_PUBKEY
    else                  → OSSL_STORE_INFO_new_PARAMS
}
```

### 2.8 Phase 5b: `try_cert()` — 证书解码

```c
// store_result.c:438
static int try_cert(...)
{
    // 先尝试 X509_AUX（带信任信息的证书）
    d2i_X509_AUX(&cert, &data->octet_data, data->octet_data_size);

    // 失败则尝试普通 X509
    if (cert == NULL && ignore_trusted)
        d2i_X509(&cert, &data->octet_data, data->octet_data_size);
}
```

### 2.9 Phase 5c: `try_pkcs12()` — PKCS#12 容器展开

PKCS#12 是最复杂的情况，因为一个 .p12 文件可以包含多个对象：

```c
// store_result.c:512
static int try_pkcs12(...)
{
    // 1. 尝试 ASN.1 解析
    p12 = d2i_PKCS12(NULL, &data->octet_data, data->octet_data_size);

    // 2. 验证 MAC（尝试空密码 → 询问密码）
    if (PKCS12_verify_mac(p12, "", 0) || PKCS12_verify_mac(p12, NULL, 0))
        pass = "";
    else
        ossl_pw_get_passphrase(...);  // 向用户询问密码

    // 3. 解析出所有内容
    PKCS12_parse(p12, pass, &pkey, &cert, &chain);

    // 4. 转为 OSSL_STORE_INFO 栈，缓存到 ctx->cached_info
    infos = sk_OSSL_STORE_INFO_new_null();
    if (pkey) sk_push(infos, OSSL_STORE_INFO_new_PKEY(pkey));
    if (cert) sk_push(infos, OSSL_STORE_INFO_new_CERT(cert));
    while (sk_X509_num(chain) > 0)
        sk_push(infos, OSSL_STORE_INFO_new_CERT(sk_X509_shift(chain)));

    ctx->cached_info = infos;
    // 后续 OSSL_STORE_load() 从 cached_info 中逐个弹出
}
```

## 3. 数据结构关系图

```
OSSL_STORE_CTX (store_local.h:132)
├── loader: OSSL_STORE_LOADER*         ← legacy/fetched loader
├── loader_ctx: void*                  ← file_ctx_st (provider 侧)
├── expected_type: int                 ← OSSL_STORE_INFO_{CERT,PKEY,...}
├── cached_info: STACK(OSSL_STORE_INFO)← PKCS#12 展开缓存
└── pwdata: ossl_passphrase_data_st    ← 密码管理

file_ctx_st (file_store.c:68)
├── uri: char*
├── type: IS_FILE | IS_DIR
├── _.file.file: BIO*                  ← 打开的文件流
├── _.file.decoderctx: OSSL_DECODER_CTX*  ← decoder 链
├── _.file.input_type: char*           ← "PEM"/"DER"/NULL
└── _.dir.{ctx, search_name, ...}      ← 目录遍历

OSSL_STORE_INFO (store_local.h:26)
├── type: int
└── union {
      name: {name, desc}               ← OSSL_STORE_INFO_NAME
      params: EVP_PKEY*                ← OSSL_STORE_INFO_PARAMS
      pubkey: EVP_PKEY*                ← OSSL_STORE_INFO_PUBKEY
      pkey: EVP_PKEY*                  ← OSSL_STORE_INFO_PKEY
      x509: X509*                      ← OSSL_STORE_INFO_CERT
      crl: X509_CRL*                   ← OSSL_STORE_INFO_CRL
    }
```

## 4. 完整调用链追踪

### 4.1 读取 PEM 格式私钥文件

```
OSSL_STORE_open("file:/path/to/key.pem")
  └─ OSSL_STORE_open_ex()
       ├─ scheme = "file"
       ├─ OSSL_STORE_LOADER_fetch("file")
       └─ file_open("/path/to/key.pem")
            ├─ stat() → IS_FILE
            ├─ BIO_new_file(path, "rb")
            └─ file_open_stream(bio)

OSSL_STORE_load(ctx)
  └─ file_load() → file_load_file()
       ├─ file_setup_decoders()  [首次]
       │    ├─ OSSL_DECODER_CTX_new()
       │    ├─ set_input_type(NULL)  ← 自动检测
       │    ├─ 添加 [der2obj, msblob2obj, pvk2obj]
       │    ├─ OSSL_DECODER_CTX_add_extra()
       │    │    └─ 自动添加 PEM→DER decoder
       │    └─ set_construct(file_load_construct)
       │
       └─ OSSL_DECODER_from_bio(decoderctx, file_bio)
            └─ decoder_process(NULL)
                 │
                 ├─ 尝试 PEM→DER:
                 │   └─ pem2der_decode()
                 │        ├─ PEM_read_bio() → 检测到 "-----BEGIN RSA PRIVATE KEY-----"
                 │        ├─ Base64 解码得到 DER
                 │        ├─ 查 pem_name_map → data_type="RSA", structure="type-specific"
                 │        └─ data_cb(params) → 递归 decoder_process(params)
                 │             │
                 │             └─ 遍历寻找匹配 decoder (跳过不匹配的)
                 │                  └─ 到达 der2obj:
                 │                       └─ asn1_d2i_read_bio() → 读取 DER blob
                 │                            └─ data_cb(params={data=DER, type=UNKNOWN})
                 │                                 └─ file_load_construct(params)
                 │                                      └─ object_cb(params)
                 │                                           = ossl_store_handle_load_result()
                 │
                 └─ ossl_store_handle_load_result(params)
                      ├─ try_name() → 不匹配
                      ├─ try_key()
                      │    ├─ try_key_value() → OSSL_DECODER_CTX_new_for_pkey(NULL, ...)
                      │    │    → OSSL_DECODER_from_data() → der2rsa → d2i_RSAPrivateKey() ✓
                      │    └─ → OSSL_STORE_INFO_new_PKEY(pk)
                      └─ 返回 OSSL_STORE_INFO (type=PKEY)
```

### 4.2 读取 DER 格式证书文件

```
OSSL_STORE_open("cert.der")
  └─ file_open("cert.der") → BIO

OSSL_STORE_load(ctx)
  └─ file_load_file()
       └─ OSSL_DECODER_from_bio()
            └─ decoder_process(NULL)
                 ├─ 尝试 PEM→DER:
                 │   → PEM_read_bio() 找不到 "-----BEGIN"
                 │   → 返回 ok=1, "empty handed"
                 │
                 └─ 尝试 der2obj:
                      → asn1_d2i_read_bio() → 读取完整 ASN.1 TLV
                      → data_cb({data=DER, type=UNKNOWN})
                           └─ file_load_construct() → ossl_store_handle_load_result()
                                ├─ try_key() → OSSL_DECODER → 失败 (不是 key)
                                ├─ try_cert() → d2i_X509() → 成功! ✓
                                └─ → OSSL_STORE_INFO_new_CERT(x509)
```

### 4.3 读取 PKCS#12 文件

```
OSSL_STORE_load(ctx)  [.p12 文件]
  └─ ossl_store_handle_load_result()
       ├─ try_key()  → 失败
       ├─ try_cert() → 失败
       ├─ try_crl()  → 失败
       └─ try_pkcs12()
            ├─ d2i_PKCS12() → 成功
            ├─ PKCS12_verify_mac("") → 尝试空密码
            ├─ ossl_pw_get_passphrase() → 询问密码
            ├─ PKCS12_parse() → 得到 pkey + cert + chain
            ├─ ctx->cached_info = [PKEY, CERT, CERT, CERT, ...]
            └─ 返回第一个: OSSL_STORE_INFO_new_PKEY

// 后续 OSSL_STORE_load() 调用:
  → sk_OSSL_STORE_INFO_shift(cached_info)
  → 依次返回 CERT, CERT, ...
```

## 5. Scheme 路由机制

```
URI: "file:///path/to/file.pem"
  → scheme_copy = "file"
  → schemes[] = ["file"]  (去重)
  → OSSL_STORE_LOADER_fetch("file")
  → file_open()

URI: "/path/to/file.pem"
  → 没有 scheme
  → schemes[] = ["file"]  (默认)
  → file_open()

URI: "pkcs11:token=MyToken;object=MyKey"
  → scheme_copy = "pkcs11"
  → schemes[] = ["pkcs11"]  (有 authority ://，file scheme 被禁用)
  → OSSL_STORE_LOADER_fetch("pkcs11")
  → 第三方 loader

URI: "org.openssl.winstore:"
  → scheme_copy = "org.openssl.winstore"
  → schemes[] = ["file", "org.openssl.winstore"]  (两个都尝试)
  → file_open() 失败 → winstore_open() 成功
```

## 6. 目录遍历模式

当 URI 指向目录时，STORE 变为一个目录迭代器：

```c
// file_store.c:638
static int file_load_dir_entry(struct file_ctx_st *ctx, ...)
{
    do {
        // 读取下一个目录项
        ctx->_.dir.last_entry = OPENSSL_DIR_read(&ctx->_.dir.ctx, ctx->uri);

        // 过滤: 跳过 "." 开头的文件
        if (ctx->_.dir.last_entry[0] != '.'
            && file_name_check(ctx, ctx->_.dir.last_entry)) {
            // 构造完整 URI: dir_uri + "/" + filename
            newname = file_name_to_uri(ctx, ctx->_.dir.last_entry);
        }
    } while (newname == NULL);

    // 返回 OSSL_OBJECT_NAME 类型的结果
    // 调用者可用此 URI 递归 OSSL_STORE_open()
}
```

**目录搜索过滤** (`file_name_check()`):
- 当设置了 `OSSL_STORE_PARAM_SUBJECT` 时，计算 X509_NAME hash
- 只匹配 `<hash>.0`, `<hash>.1`, `<hash>.r0` 等文件名
- 这对应 OpenSSL 的 `c_rehash` 证书目录布局

## 7. any2obj — 文件 STORE 的 "兜底" Decoder

`file_store_any2obj.c` 实现了三个内部 decoder，作为 decoder 链的**最底层兜底**：

| Decoder | 输入 | 检测方式 | 输出 |
|---------|------|---------|------|
| `der2obj` | DER | `asn1_d2i_read_bio()` — 读取完整 ASN.1 TLV | raw bytes, type=UNKNOWN |
| `msblob2obj` | MSBLOB | 读取 16 字节头 + `ossl_do_blob_header()` 验证 magic | raw bytes, type=PKEY |
| `pvk2obj` | PVK | 读取 24 字节头 + `ossl_do_PVK_header()` 验证 magic | raw bytes, type=PKEY |

```c
// file_store_any2obj.c:256
const OSSL_ALGORITHM ossl_any_to_obj_algorithm[] = {
    { "obj", "input=DER",    der_to_obj_decoder_functions },
    { "obj", "input=MSBLOB", msblob_to_obj_decoder_functions },
    { "obj", "input=PVK",    pvk_to_obj_decoder_functions },
    { NULL, }
};
```

**设计意图**：这些 decoder 只负责 **读取原始字节**，不做类型识别。类型识别留给 `ossl_store_handle_load_result()` 中的 `try_key/try_cert/try_crl/try_pkcs12` 函数。

## 8. OSSL_STORE_LOADER Provider 接口

```c
// file_store.c:781
const OSSL_DISPATCH ossl_file_store_functions[] = {
    { OSSL_FUNC_STORE_OPEN,                file_open },
    { OSSL_FUNC_STORE_ATTACH,              file_attach },
    { OSSL_FUNC_STORE_SETTABLE_CTX_PARAMS, file_settable_ctx_params },
    { OSSL_FUNC_STORE_SET_CTX_PARAMS,      file_set_ctx_params },
    { OSSL_FUNC_STORE_LOAD,                file_load },
    { OSSL_FUNC_STORE_EOF,                 file_eof },
    { OSSL_FUNC_STORE_CLOSE,               file_close },
};
```

| 函数 | 用途 |
|------|------|
| `open` | URI→打开文件/目录 |
| `attach` | 附加到已有 BIO |
| `set_ctx_params` | 设置 input_type, expected_type, subject 等 |
| `load` | 加载下一个对象 |
| `eof` | 检测是否到达末尾 |
| `close` | 关闭资源 |

## 9. 使用模式总结

### 9.1 典型使用循环

```c
OSSL_STORE_CTX *ctx = OSSL_STORE_open("file:///path/to/objects.pem",
                                       ui_method, ui_data, NULL, NULL);
// 可选: 过滤
OSSL_STORE_expect(ctx, OSSL_STORE_INFO_PKEY);

while (!OSSL_STORE_eof(ctx)) {
    OSSL_STORE_INFO *info = OSSL_STORE_load(ctx);
    if (info == NULL) continue;

    switch (OSSL_STORE_INFO_get_type(info)) {
    case OSSL_STORE_INFO_PKEY:
        EVP_PKEY *pkey = OSSL_STORE_INFO_get1_PKEY(info);
        break;
    case OSSL_STORE_INFO_CERT:
        X509 *cert = OSSL_STORE_INFO_get1_CERT(info);
        break;
    }
    OSSL_STORE_INFO_free(info);
}
OSSL_STORE_close(ctx);
```

### 9.2 格式/类型检测总结

| 阶段 | 检测什么 | 如何检测 |
|------|---------|---------|
| PEM→DER decoder | PEM 格式 | 扫描 `-----BEGIN xxx-----` |
| der2obj decoder | DER 格式 | `asn1_d2i_read_bio()` 解析 ASN.1 TLV |
| msblob2obj decoder | MSBLOB 格式 | 16 字节 header magic |
| pvk2obj decoder | PVK 格式 | 24 字节 header magic |
| try_key() | 是否为密钥 | OSSL_DECODER → `d2i_*()` 系列函数 |
| try_cert() | 是否为证书 | `d2i_X509_AUX()` / `d2i_X509()` |
| try_crl() | 是否为 CRL | `d2i_X509_CRL()` |
| try_pkcs12() | 是否为 PKCS#12 | `d2i_PKCS12()` |

**所有检测都是"尝试-失败-跳过"策略**，不存在预先的格式判断。
