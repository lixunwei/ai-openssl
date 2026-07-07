# OpenSSL Decoder 注册、选择与 Fallback 流程分析

## 1. Decoder 注册流程

### 1.1 注册入口：Provider `query_operation()`

每个 Provider 通过 `OSSL_FUNC_PROVIDER_QUERY_OPERATION` 回调注册其 decoder：

```c
// defltprov.c:510
case OSSL_OP_DECODER:
    return deflt_decoder;  // → decoders.inc 展开的 OSSL_ALGORITHM 数组
```

两个内置 provider 都提供 decoder：

| Provider | 角色 | decoder 来源 |
|----------|------|-------------|
| **default** | 完整功能 provider | `deflt_decoder[]` ← `decoders.inc` |
| **base** | 最小 encoder/decoder/store | `base_decoder[]` ← 同一个 `decoders.inc` |

**注意**：default 和 base provider 共享同一个 `decoders.inc`，但 property string 不同（`provider=default` vs `provider=base`）。

### 1.2 `decoders.inc` — Decoder 声明表

```c
// providers/decoders.inc 中的宏定义:
#define DECODER(_name, _input, _output, _fips)
    { _name,
      "provider=" DECODER_PROVIDER ",fips=" #_fips ",input=" #_input,
      (ossl_##_input##_to_##_output##_decoder_functions) }

#define DECODER_w_structure(_name, _input, _structure, _output, _fips)
    { _name,
      "provider=" DECODER_PROVIDER ",fips=" #_fips ",input=" #_input
      ",structure=" DECODER_STRUCTURE_##_structure,
      (ossl_##_structure##_##_input##_to_##_output##_decoder_functions) }
```

**展开示例**：
```c
DECODER_w_structure("RSA", der, PrivateKeyInfo, rsa, yes)
// 展开为:
{ "RSA",
  "provider=default,fips=yes,input=der,structure=PrivateKeyInfo",
  ossl_PrivateKeyInfo_der_to_rsa_decoder_functions }
```

### 1.3 完整的 Decoder 注册表

| 算法名 | input | structure | 实现文件 | 说明 |
|--------|-------|-----------|---------|------|
| **RSA** | der | PrivateKeyInfo | decode_der2key.c | PKCS#8 RSA 私钥 |
| **RSA** | der | SubjectPublicKeyInfo | decode_der2key.c | X.509 RSA 公钥 |
| **RSA** | der | type-specific | decode_der2key.c | RSAPrivateKey/RSAPublicKey |
| **RSA** | der | rsa | decode_der2key.c | 原始 RSA 结构 |
| **RSA** | msblob | - | decode_msblob2key.c | Microsoft blob |
| **RSA** | pvk | - | decode_pvk2key.c | PVK 格式 |
| **RSA-PSS** | der | PrivateKeyInfo | decode_der2key.c | PSS 私钥 |
| **RSA-PSS** | der | SubjectPublicKeyInfo | decode_der2key.c | PSS 公钥 |
| **EC** | der | PrivateKeyInfo | decode_der2key.c | PKCS#8 EC 私钥 |
| **EC** | der | SubjectPublicKeyInfo | decode_der2key.c | X.509 EC 公钥 |
| **EC** | der | type-specific | decode_der2key.c | ECPrivateKey |
| **EC** | der | ec | decode_der2key.c | 原始 EC 结构 |
| **ED25519** | der | PrivateKeyInfo | decode_der2key.c | EdDSA 私钥 |
| **ED25519** | der | SubjectPublicKeyInfo | decode_der2key.c | EdDSA 公钥 |
| **DH** | der | PrivateKeyInfo/SPKI/params | decode_der2key.c | DH 相关 |
| **DSA** | der | PrivateKeyInfo/SPKI/type-specific | decode_der2key.c | DSA 相关 |
| **DER** | der | SubjectPublicKeyInfo | decode_spki2typespki.c | **SPKI 类型探测** |
| **DER** | pem | - | decode_pem2der.c | **PEM→DER 转换** |
| **DER** | der | EncryptedPrivateKeyInfo | decode_epki2pki.c | **EPKI 解密** |

### 1.4 从 OSSL_ALGORITHM 到 OSSL_DECODER 对象

```c
// decoder_meth.c:198
void *ossl_decoder_from_algorithm(int id, const OSSL_ALGORITHM *algodef,
                                  OSSL_PROVIDER *prov)
{
    OSSL_DECODER *decoder = ossl_decoder_new();

    decoder->base.id = id;
    decoder->base.name = ossl_algorithm_get1_first_name(algodef);
    decoder->base.algodef = algodef;
    decoder->base.parsed_propdef = ossl_parse_property(libctx, algodef->property_definition);

    // 解析 OSSL_DISPATCH 函数表
    for (; fns->function_id != 0; fns++) {
        switch (fns->function_id) {
        case OSSL_FUNC_DECODER_NEWCTX:    decoder->newctx = ...;
        case OSSL_FUNC_DECODER_FREECTX:   decoder->freectx = ...;
        case OSSL_FUNC_DECODER_DECODE:     decoder->decode = ...;
        case OSSL_FUNC_DECODER_DOES_SELECTION: decoder->does_selection = ...;
        case OSSL_FUNC_DECODER_EXPORT_OBJECT:  decoder->export_object = ...;
        }
    }

    // 完整性检查: 必须有 decode 函数
    if (decoder->decode == NULL) → error

    decoder->base.prov = prov;
}
```

### 1.5 METHOD_STORE 缓存

Decoder 注册到全局 `decoder_store`（一个 METHOD_STORE）：

```c
// decoder_meth.c:163
static int put_decoder_in_store(void *store, void *method, ...)
{
    id = ossl_namemap_name2num_n(namemap, names, l);
    ossl_method_store_add(store, prov, id, propdef, method, up_ref, free);
}
```

获取时通过 name_id + properties 查询：

```c
// decoder_meth.c:128
static void *get_decoder_from_store(void *store, ...)
{
    id = ossl_namemap_name2num_n(namemap, names, l);
    ossl_method_store_fetch(store, id, propquery, &prov, &method);
}
```

## 2. Decoder 选择流程

### 2.1 OSSL_DECODER_CTX_new_for_pkey() 的选择逻辑

这是最常用的 decoder chain 构建函数。选择过程分三步：

#### Step 1: 收集 KEYMGMT 名字

```c
// decoder_pkey.c:303
int ossl_decoder_ctx_setup_for_pkey(...)
{
    // 收集所有 KEYMGMT
    EVP_KEYMGMT_do_all_provided(libctx, collect_keymgmt, keymgmts);

    // 如果指定了 keytype，只保留匹配的 KEYMGMT 名字
    // 如果 keytype=NULL，保留所有名字
    for (i = 0; i < end; i++) {
        if (keytype == NULL || EVP_KEYMGMT_is_a(keymgmt, keytype))
            EVP_KEYMGMT_names_do_all(keymgmt, collect_name, names);
    }
    // names = ["RSA", "rsaEncryption", "EC", "id-ecPublicKey", ...]
}
```

#### Step 2: 匹配 Decoder

```c
// decoder_pkey.c:226
static void collect_decoder(OSSL_DECODER *decoder, void *arg)
{
    // 1. selection 检查
    if (decoder->does_selection != NULL
        && !decoder->does_selection(provctx, ctx->selection))
        return;

    // 2. 名字匹配: decoder 名字必须在 keymgmt names 集合中
    for (i = 0; i < end_i; i++) {
        if (OSSL_DECODER_is_a(decoder, names[i])) {
            // 创建 DECODER_INSTANCE，加入栈
            di = ossl_decoder_instance_new(decoder, decoderctx);
            ossl_decoder_ctx_add_decoder_inst(ctx, di);
            return;
        }
    }
}
```

**关键匹配规则**：`OSSL_DECODER_is_a()` 通过 NAMEMAP 比较 name_id，所以 "RSA" 和 "rsaEncryption" 都能匹配到 RSA decoder。

#### Step 3: 自动扩展链 — `OSSL_DECODER_CTX_add_extra()`

```c
// decoder_lib.c:452
int OSSL_DECODER_CTX_add_extra(OSSL_DECODER_CTX *ctx, ...)
{
    // 使用滑动窗口，最多迭代 10 层
    do {
        // 两轮遍历:
        // Round 0 (IS_SAME): 收集 input_type == decoder_name 的
        //   例: "DER" decoder with input=DER (SPKI→typed SPKI, EPKI→PKI)
        // Round 1 (IS_DIFFERENT): 收集 input_type != decoder_name 的
        //   例: "DER" decoder with input=PEM (PEM→DER)

        for (type_check = IS_SAME; type_check <= IS_DIFFERENT; type_check++) {
            for (i = prev_start; i < prev_end; i++) {
                output_type = decoder_inst[i].input_type;
                // 找所有能产生 output_type 的 decoder
                for (j = 0; j < numdecoders; j++)
                    collect_extra_decoder(skdecoders[j], &data);
            }
        }
    } while (count != 0 && depth <= 10);
}
```

### 2.2 `ossl_decoder_instance_new()` — 提取 property 属性

每个 DECODER_INSTANCE 在创建时从 decoder 的 parsed property 中提取关键属性：

```c
// decoder_lib.c:212
OSSL_DECODER_INSTANCE *ossl_decoder_instance_new(OSSL_DECODER *decoder, ...)
{
    props = ossl_decoder_parsed_properties(decoder);

    // 提取 "input" property (必须)
    prop = ossl_property_find_property(props, libctx, "input");
    decoder_inst->input_type = ossl_property_get_string_value(libctx, prop);
    // 例: "DER", "PEM", "MSBLOB", "PVK"

    // 提取 "structure" property (可选)
    prop = ossl_property_find_property(props, libctx, "structure");
    decoder_inst->input_structure = ossl_property_get_string_value(libctx, prop);
    // 例: "PrivateKeyInfo", "SubjectPublicKeyInfo", "type-specific"
}
```

### 2.3 完整栈的构建过程（以 input_type=NULL, keytype="RSA" 为例）

```
Step 1: ossl_decoder_ctx_setup_for_pkey()
  KEYMGMT names = ["RSA", "rsaEncryption", ...]
  匹配到的 decoder:
  [0] RSA, input=DER, structure=PrivateKeyInfo
  [1] RSA, input=DER, structure=SubjectPublicKeyInfo
  [2] RSA, input=DER, structure=type-specific
  [3] RSA, input=DER, structure=rsa
  [4] RSA, input=MSBLOB
  [5] RSA, input=PVK
  [6] RSA-PSS, input=DER, structure=PrivateKeyInfo
  [7] RSA-PSS, input=DER, structure=SubjectPublicKeyInfo

Step 2: OSSL_DECODER_CTX_add_extra()
  Iteration 1:
    prev_window = [0..7]
    找 output_type="DER" 的 decoder (IS_SAME round):
      → DER(der→der, structure=SubjectPublicKeyInfo)  → SPKI 类型探测
      → DER(der→der, structure=EncryptedPrivateKeyInfo) → EPKI 解密
    找 output_type="DER" 的 decoder (IS_DIFFERENT round):
      → DER(pem→der) → PEM 解封装
    找 output_type="MSBLOB" 的 decoder: 无
    找 output_type="PVK" 的 decoder: 无
    new_window = [8..10]: [SPKI→typed, EPKI→PKI, PEM→DER]

  Iteration 2:
    prev_window = [8..10]
    找能产生这些 decoder 的 input_type 的上游 decoder: 无新增
    → 停止

最终栈 (从底到顶):
  [0] RSA:  der/PrivateKeyInfo → rsa
  [1] RSA:  der/SubjectPublicKeyInfo → rsa
  [2] RSA:  der/type-specific → rsa
  [3] RSA:  der/rsa → rsa
  [4] RSA:  msblob → rsa
  [5] RSA:  pvk → rsa
  [6] RSA-PSS: der/PrivateKeyInfo → rsapss
  [7] RSA-PSS: der/SubjectPublicKeyInfo → rsapss
  [8] DER:  der/SubjectPublicKeyInfo → der (SPKI 探测)
  [9] DER:  der/EncryptedPrivateKeyInfo → der (EPKI 解密)
  [10] DER: pem → der (PEM 解封装)
```

## 3. Decoder Chain 执行与 Fallback 流程

### 3.1 `decoder_process()` — 核心调度循环

```c
// decoder_lib.c:670-996
static int decoder_process(const OSSL_PARAM params[], void *arg)
{
    // === 情况 A: 第一次调用 (params=NULL) ===
    if (params == NULL) {
        current_index = num_decoders;  // 从栈顶开始
        bio = original_bio;
    }

    // === 情况 B: 递归调用 (params != NULL) ===
    else {
        // 先尝试 construct (如果是最终 decoder)
        if (ctx->construct != NULL) {
            rv = ctx->construct(decoder_inst, params, ctx->construct_data);
            if (rv > 0) return ok;  // 构造成功!
        }

        // 构造失败，提取中间数据继续传递
        bio = BIO_new_mem_buf(params["data"]);
        data_type = params["data-type"];
        data_structure = params["data-structure"];
    }

    // === 链遍历 (从当前位置向栈底遍历) ===
    for (i = current_index; i-- > 0;) {
        new_decoder = decoder_insts[i];
        new_input_type = decoder_inst[i].input_type;
        new_input_structure = decoder_inst[i].input_structure;

        // ---- Filter 1: start_input_type 检查 ----
        // 第一次调用时，如果用户指定了 start_input_type，
        // 只匹配 input_type == start_input_type 的 decoder
        if (decoder == NULL && ctx->start_input_type != NULL
            && strcasecmp(ctx->start_input_type, new_input_type) != 0)
            continue;  // 跳过

        // ---- Filter 2: 前级输出类型匹配 ----
        // 如果有前一个 decoder，检查当前 decoder 的 input_type
        // 是否匹配前一个 decoder 的名字
        if (decoder != NULL && !OSSL_DECODER_is_a(decoder, new_input_type))
            continue;  // 跳过

        // ---- Filter 3: data_type 匹配 ----
        // 前级产出的 data_type 必须匹配当前 decoder 的名字
        if (data_type != NULL && !OSSL_DECODER_is_a(new_decoder, data_type))
            continue;  // 跳过

        // ---- Filter 4: data_structure 匹配 ----
        // 前级产出的 structure 必须匹配当前 decoder 的 input_structure
        if (data_structure != NULL
            && (new_input_structure == NULL
                || strcasecmp(data_structure, new_input_structure) != 0))
            continue;  // 跳过

        // ---- Filter 5: 用户 input_structure 检查 ----
        // 只检查一次
        if (!flag_input_structure_checked && ctx->input_structure != NULL
            && new_input_structure != NULL
            && strcasecmp(new_input_structure, ctx->input_structure) != 0)
            continue;  // 跳过

        // ---- 所有过滤通过，尝试执行 ----
        BIO_seek(bio, loc);  // 重置 BIO 位置

        ERR_set_mark();
        ok = new_decoder->decode(new_decoderctx, cbio, selection,
                                 decoder_process, &new_data,    // 递归回调
                                 pw_cb, &ctx->pwdata);
        // decode() 内部如果成功，会调用 data_cb(=decoder_process)
        // 触发递归

        // 判断结果
        if (!ok || data->flag_construct_called) {
            ERR_clear_last_mark();
            break;  // 致命错误 或 已经构造了对象
        }
        ERR_pop_to_mark();

        if (new_data.flag_next_level_called)
            break;  // 成功递归了，不需要再尝试其他 decoder
    }
}
```

### 3.2 五级过滤机制

```
Filter 1: start_input_type ──── 用户指定的初始格式 ("PEM"/"DER"/NULL)
    │
    ▼ 通过
Filter 2: 前级 decoder name ─── 确保 input chain 兼容
    │
    ▼ 通过
Filter 3: data_type ─────────── 前级产出的算法类型 ("RSA"/"EC"/...)
    │
    ▼ 通过
Filter 4: data_structure ────── 前级产出的结构类型 ("PrivateKeyInfo"/...)
    │
    ▼ 通过
Filter 5: user input_structure ─ 用户指定的结构过滤 (只检查一次)
    │
    ▼ 通过
尝试执行 decode()
```

### 3.3 Fallback（回退）机制

回退发生在两个层面：

#### 层面 1: 同级 decoder 间的回退

当一个 decoder 返回 "empty handed"（ok=1 但没有递归），遍历循环自动尝试下一个 decoder：

```
栈遍历 (从顶向底):
  [10] PEM→DER: PEM_read_bio() → 没有 "-----BEGIN" → empty handed → 继续
  [9]  EPKI→PKI: d2i_X509_SIG() → ASN.1 解析失败 → empty handed → 继续
  [8]  SPKI探测: d2i_X509_PUBKEY() → 失败 → empty handed → 继续
  [7]  RSA-PSS/SPKI: 跳过 (filter 不匹配)
  ...
  [2]  RSA/type-specific: d2i_RSAPrivateKey() → 成功! → 递归 → construct
```

#### 层面 2: 递归链中的回退

当上层 decoder 产出数据后递归，但下层所有 decoder 都失败时，上层会继续尝试：

```
decoder_process(NULL) [第一次]
  │
  ├─ [10] PEM→DER: 检测到 "-----BEGIN ENCRYPTED PRIVATE KEY-----"
  │   → Base64 解码得到 DER
  │   → data_cb(type=NULL, structure="EncryptedPrivateKeyInfo")
  │       │
  │       └─ decoder_process(params) [递归]
  │            ├─ try construct → 失败 (construct 需要原始 key, 不是 EPKI)
  │            ├─ [9] EPKI→PKI: d2i_X509_SIG() 成功!
  │            │    → PKCS12_pbe_crypt() 解密
  │            │    → data_cb(type="RSA", structure="PrivateKeyInfo")
  │            │        │
  │            │        └─ decoder_process(params) [再递归]
  │            │             ├─ try construct → 失败
  │            │             ├─ [0] RSA/PrivateKeyInfo: d2i_PKCS8→RSAPrivateKey
  │            │             │    → 成功! construct → EVP_PKEY ✓
  │            │             └─ 返回
  │            └─ 递归成功，返回
  └─ 最终成功
```

### 3.4 "Empty Handed" 规则

**这是 fallback 的关键设计**：

```c
// decode_pem2der.c:142
ok = read_pem(...);
if (!ok)
    return 1;  // ← 返回 1 (成功) 但没有调用 data_cb
               // = "empty handed"，不是错误

// decode_der2key.c:255
next:
    ok = 1;    // ← 即使 key==NULL，也返回成功
```

- `return 1` + 没有调用 `data_cb` = "empty handed"，链继续遍历
- `return 1` + 调用了 `data_cb` = 产出了数据，递归处理
- `return 0` = 致命错误，终止整个链

### 3.5 BIO 位置回退

每次尝试新 decoder 前，BIO 位置被重置：

```c
// decoder_lib.c:938
(void)BIO_seek(bio, loc);  // 重置到上次记录的位置
if (BIO_tell(bio) != loc)  // 验证重置成功
    goto end;
```

对于不支持 seek 的 BIO（如 socket），在入口处包装 readbuffer：

```c
// decoder_lib.c:68
if (BIO_tell(in) < 0) {
    new_bio = BIO_new(BIO_f_readbuffer());
    in = BIO_push(new_bio, in);
}
```

## 4. 特殊 Decoder — DER-to-DER 中间件

### 4.1 SPKI 类型探测器（`decode_spki2typespki.c`）

**功能**：读取 SubjectPublicKeyInfo，提取其中的 AlgorithmIdentifier OID，确定密钥类型。

```c
// 输入: 未知类型的 DER (SubjectPublicKeyInfo 结构)
// 输出: 同样的 DER 数据, 但附带 data_type="RSA" 和 data_structure="SubjectPublicKeyInfo"

static int spki2typespki_decode(...)
{
    xpub = ossl_d2i_X509_PUBKEY_INTERNAL(&derp, len, libctx);
    X509_PUBKEY_get0_param(NULL, NULL, NULL, &algor, xpub);
    X509_ALGOR_get0(&oid, NULL, NULL, algor);
    OBJ_obj2txt(dataname, sizeof(dataname), oid, 0);
    // dataname = "RSA" (从 OID 转换)

    params = {data_type="RSA", data_structure="SubjectPublicKeyInfo", data=der};
    data_cb(params, data_cbarg);  // 递归，带上类型信息
}
```

**作用**：使链中后续的 type-specific decoder（如 RSA/der/SubjectPublicKeyInfo）能通过 Filter 3 的 data_type 匹配。

### 4.2 EPKI 解密器（`decode_epki2pki.c`）

**功能**：检测并解密 EncryptedPrivateKeyInfo（PKCS#8 加密私钥）。

```c
// 输入: 可能是 EncryptedPrivateKeyInfo 或普通 PrivateKeyInfo 的 DER
// 输出: 解密后的 PrivateKeyInfo DER + data_type + data_structure

static int epki2pki_decode(...)
{
    // 1. 尝试 d2i_X509_SIG() (EncryptedPrivateKeyInfo)
    p8 = d2i_X509_SIG(NULL, &pder, der_len);
    if (p8 != NULL) {
        // 2. 要求密码
        pw_cb(pbuf, sizeof(pbuf), &plen, NULL, pw_cbarg);
        // 3. 解密
        PKCS12_pbe_crypt_ex(alg, pbuf, plen, oct->data, oct->length,
                            &new_der, &new_der_len, 0, libctx, NULL);
    }

    // 4. 解析为 PrivateKeyInfo，提取算法类型
    p8inf = d2i_PKCS8_PRIV_KEY_INFO(NULL, &pder, der_len);
    PKCS8_pkey_get0(NULL, NULL, NULL, &alg, p8inf);
    OBJ_obj2txt(keytype, sizeof(keytype), alg->algorithm, 0);
    // keytype = "RSA"

    // 5. 输出: 解密后的 DER + 类型信息
    params = {data_type="RSA", data_structure="PrivateKeyInfo", data=der};
    data_cb(params, data_cbarg);
}
```

### 4.3 PEM→DER 解封装器（`decode_pem2der.c`）

```c
// 输入: PEM 文本
// 输出: DER 数据 + PEM name 推导出的类型信息

static int pem2der_decode(...)
{
    read_pem(provctx, cin, &pem_name, &pem_header, &der, &der_len);
    // pem_name = "RSA PRIVATE KEY"

    // 查表: pem_name → (data_type, data_structure)
    for (i = 0; i < OSSL_NELEM(pem_name_map); i++)
        if (strcmp(pem_name, pem_name_map[i].pem_name) == 0) break;
    // → data_type="RSA", data_structure="type-specific"

    // 处理传统加密 PEM (Proc-Type: 4,ENCRYPTED)
    if (strlen(pem_header) > 10) {
        PEM_get_EVP_CIPHER_INFO(pem_header, &cipher);
        PEM_do_header(&cipher, der, &der_len, ...);
    }

    params = {data_type="RSA", data_structure="type-specific", data=der};
    data_cb(params, data_cbarg);
}
```

## 5. 完整执行时序图

### 场景: 加载一个加密的 PEM RSA 私钥

```
输入文件内容:
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkq...
-----END ENCRYPTED PRIVATE KEY-----

decoder_process(NULL)
│ i=10..0, 从栈顶开始
│
├─ [10] PEM→DER (input=PEM)
│   Filter 1: start_input_type=NULL → 通过
│   Filter 2: decoder=NULL → 通过 (第一次)
│   → pem2der_decode()
│     → PEM_read_bio() 找到 "-----BEGIN ENCRYPTED PRIVATE KEY-----"
│     → pem_name = "ENCRYPTED PRIVATE KEY"
│     → 查 pem_name_map → structure="EncryptedPrivateKeyInfo"
│     → 没有传统加密头
│     → data_cb({type=NULL, structure="EncryptedPrivateKeyInfo", data=DER})
│
│   ┌─ decoder_process(params) [递归层1]
│   │  decoder = PEM→DER
│   │  data_type = NULL
│   │  data_structure = "EncryptedPrivateKeyInfo"
│   │
│   │  try construct → 失败 (没有 object_ref)
│   │
│   │  遍历 i=9..0:
│   │  ├─ [9] EPKI→PKI (input=DER, structure=EncryptedPrivateKeyInfo)
│   │  │   Filter 2: OSSL_DECODER_is_a(PEM→DER, "DER")? → "DER"="DER" ✓
│   │  │   Filter 3: data_type=NULL → 跳过检查
│   │  │   Filter 4: data_structure="EncryptedPrivateKeyInfo" == input_structure ✓
│   │  │   → epki2pki_decode()
│   │  │     → d2i_X509_SIG() → 识别为 EncryptedPrivateKeyInfo ✓
│   │  │     → pw_cb() → 用户输入密码
│   │  │     → PKCS12_pbe_crypt() → 解密成功
│   │  │     → d2i_PKCS8_PRIV_KEY_INFO() → 提取 AlgorithmIdentifier
│   │  │     → keytype = "RSA"
│   │  │     → data_cb({type="RSA", structure="PrivateKeyInfo", data=decrypted_DER})
│   │  │
│   │  │   ┌─ decoder_process(params) [递归层2]
│   │  │   │  decoder = EPKI→PKI
│   │  │   │  data_type = "RSA"
│   │  │   │  data_structure = "PrivateKeyInfo"
│   │  │   │
│   │  │   │  try construct → 失败 (没有 object_ref)
│   │  │   │
│   │  │   │  遍历 i=8..0:
│   │  │   │  ├─ [8] SPKI探测 → Filter 4: "PrivateKeyInfo"≠"SubjectPublicKeyInfo" → 跳过
│   │  │   │  ├─ [7] RSA-PSS/SPKI → Filter 4 不匹配 → 跳过
│   │  │   │  ├─ [6] RSA-PSS/PKI → Filter 3: "RSA"≠"RSA-PSS" → 跳过
│   │  │   │  ├─ [5] RSA/pvk → Filter 2: "DER"≠"PVK" → 跳过
│   │  │   │  ├─ [4] RSA/msblob → Filter 2: "DER"≠"MSBLOB" → 跳过
│   │  │   │  ├─ [3] RSA/der/rsa → Filter 4: "PrivateKeyInfo"≠"rsa" → 跳过
│   │  │   │  ├─ [2] RSA/der/type-specific → Filter 4 不匹配 → 跳过
│   │  │   │  ├─ [1] RSA/der/SPKI → Filter 4 不匹配 → 跳过
│   │  │   │  └─ [0] RSA/der/PrivateKeyInfo → ALL FILTERS PASS ✓
│   │  │   │       → der2key_decode()
│   │  │   │         → d2i_PKCS8 → d2i_RSAPrivateKey() → 成功!
│   │  │   │         → data_cb({type=PKEY, ref=key_ptr})
│   │  │   │
│   │  │   │   ┌─ decoder_process(params) [递归层3]
│   │  │   │   │  try construct: decoder_construct_pkey()
│   │  │   │   │  → EVP_KEYMGMT_fetch("RSA")
│   │  │   │   │  → evp_keymgmt_load(keymgmt, ref)
│   │  │   │   │  → evp_keymgmt_util_make_pkey()
│   │  │   │   │  → *pkey = EVP_PKEY ✓
│   │  │   │   │  → return 1 (成功!)
│   │  │   │   └─
│   │  │   │
│   │  │   │  flag_construct_called = 1 → break
│   │  │   └─
│   │  │
│   │  │  flag_next_level_called = 1 → break
│   │  └─
│   │
│   │  flag_construct_called = 1 → break
│   └─
│
│ 最终返回: ok=1, EVP_PKEY 已填充
```

## 6. 总结

| 机制 | 实现方式 |
|------|---------|
| **注册** | Provider `query_operation(OSSL_OP_DECODER)` → `OSSL_ALGORITHM[]` → `decoders.inc` 宏展开 |
| **缓存** | METHOD_STORE (name_id + properties → OSSL_DECODER*) |
| **选择: 名字** | KEYMGMT 名字集合 ∩ OSSL_DECODER_is_a() (NAMEMAP) |
| **选择: 属性** | property string 中的 `input=`, `structure=` |
| **选择: selection** | `does_selection()` 回调检查 |
| **链扩展** | `add_extra()`: 滑动窗口, 最多 10 层, 两轮(IS_SAME → IS_DIFFERENT) |
| **执行** | 从栈顶向底遍历, 5 级过滤, 递归调用 `decoder_process` |
| **Fallback** | "empty handed" (ok=1 + 无递归) → 自动尝试下一个 decoder |
| **回退保障** | `BIO_seek()` + `BIO_f_readbuffer()` 确保可重读 |
| **中间件** | SPKI 探测器, EPKI 解密器, PEM→DER 解封装器 |
