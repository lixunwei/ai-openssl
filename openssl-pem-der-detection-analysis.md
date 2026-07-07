# OpenSSL PEM/DER 格式自动检测机制分析

## 1. 核心结论

**OpenSSL 3.x 实现了完全自动的 PEM/DER 格式检测**，用户无需指定格式。关键 API 是 `OSSL_DECODER_CTX_new_for_pkey()`，当 `input_type` 参数传 `NULL` 时，会自动构建一条 decoder 链，依次尝试 PEM 和 DER 解码。

## 2. 自动检测 API

### 2.1 用户接口：`OSSL_DECODER_CTX_new_for_pkey()`

```c
// decoder_pkey.c:427
OSSL_DECODER_CTX *
OSSL_DECODER_CTX_new_for_pkey(EVP_PKEY **pkey,
                              const char *input_type,      // "PEM", "DER", 或 NULL(自动检测)
                              const char *input_structure, // "SubjectPublicKeyInfo" 等, 或 NULL
                              const char *keytype,         // "RSA", "EC" 等, 或 NULL(任意类型)
                              int selection,               // 0 = 自动猜测
                              OSSL_LIB_CTX *libctx,
                              const char *propquery);
```

**三种使用模式：**

| input_type | 行为 |
|-----------|------|
| `"PEM"` | 只尝试 PEM 解码 |
| `"DER"` | 只尝试 DER 解码 |
| **`NULL`** | **自动检测：先尝试 PEM，失败后尝试 DER** |

### 2.2 实际调用示例

```c
// 自动检测格式（推荐用法）
dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, NULL, NULL, NULL, 0, NULL, NULL);
OSSL_DECODER_from_bio(dctx, bio);  // 自动判断是 PEM 还是 DER

// 指定 PEM 格式
dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "PEM", NULL, NULL, 0, NULL, NULL);

// 指定 DER 格式
dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", NULL, NULL, 0, NULL, NULL);
```

### 2.3 代码中的实际使用

| 文件 | input_type | 说明 |
|------|-----------|------|
| `crypto/pem/pem_pkey.c:47` | `"PEM"` | `PEM_read_bio_PrivateKey` — 明确只读 PEM |
| `crypto/asn1/d2i_pr.c:49` | `"DER"` | `d2i_PrivateKey` — 明确只读 DER |
| `crypto/store/store_result.c:271` | **`NULL`** | **OSSL_STORE — 自动检测格式** |
| `apps/dhparam.c:253` | `"PEM"` | dhparam 命令行工具 |

## 3. Decoder Chain（解码器链）架构

### 3.1 链的构建过程

当 `input_type=NULL` 时，`OSSL_DECODER_CTX_new_for_pkey()` 构建的 decoder 链如下：

```
步骤1: ossl_decoder_ctx_setup_for_pkey()
  → 收集所有 KEYMGMT（RSA, EC, DSA, DH, ED25519 等）
  → 收集所有能产生这些 key type 的 decoder
  → 结果: [DER→RSA, DER→EC, DER→DSA, DER→DH, ...]

步骤2: OSSL_DECODER_CTX_add_extra()
  → 发现 DER→RSA 需要 "DER" 输入
  → 寻找能产生 "DER" 输出的 decoder
  → 找到 PEM→DER（input=PEM, output=DER）
  → 添加到栈顶
  → 结果: [DER→RSA, DER→EC, ..., PEM→DER]
```

### 3.2 最终的 Decoder 栈（从底到顶）

```
栈底 (先加入):
  ┌─────────────────────────────┐
  │ der2rsa   (input=DER)       │ ← 底层：DER→RSA Key
  │ der2ec    (input=DER)       │ ← 底层：DER→EC Key
  │ der2dsa   (input=DER)       │ ← 底层：DER→DSA Key
  │ der2dh    (input=DER)       │ ← 底层：DER→DH Key
  │ der2ed25519(input=DER)      │ ← 底层：DER→Ed25519 Key
  │ ...                         │
  ├─────────────────────────────┤
  │ PEM→DER   (input=PEM)       │ ← 顶层：PEM 解封装为 DER
  └─────────────────────────────┘
栈顶 (后加入，先执行):
```

### 3.3 链的执行顺序（`decoder_process()`）

```c
// decoder_lib.c:823 — 从栈顶开始反向遍历
for (i = data->current_decoder_inst_index; i-- > 0;) {
    // 每个 decoder 尝试解码
    // 如果匹配，通过 data_cb 递归调用 decoder_process
    // 将结果传给下一级 decoder
}
```

**执行流程（PEM 输入时）：**

```
1. decoder_process(NULL)  ← 第一次调用，params=NULL
   │
   ├─ 尝试 PEM→DER decoder:
   │   → PEM_read_bio() 检测到 "-----BEGIN RSA PRIVATE KEY-----"
   │   → Base64 解码得到 DER 数据
   │   → 通过 data_cb 回调 decoder_process(params={data=DER_bytes, type="RSA"})
   │       │
   │       ├─ 递归: 尝试 der2rsa decoder:
   │       │   → d2i_RSAPrivateKey(DER_bytes) 成功!
   │       │   → 调用 construct callback: decoder_construct_pkey()
   │       │   → 创建 EVP_PKEY
   │       │   → 返回成功 ✓
```

**执行流程（DER 输入时）：**

```
1. decoder_process(NULL)  ← 第一次调用
   │
   ├─ 尝试 PEM→DER decoder:
   │   → PEM_read_bio() 找不到 "-----BEGIN" 标记
   │   → 返回 ok=1 但 "empty handed"（不是错误）
   │   → 没有递归，继续遍历
   │
   ├─ 尝试 der2rsa decoder (如果是 RSA key):
   │   → d2i_RSAPrivateKey(raw_bytes) 成功!
   │   → 调用 construct callback
   │   → 创建 EVP_PKEY
   │   → 返回成功 ✓
```

## 4. PEM 格式检测的具体实现

### 4.1 PEM 标识符检测（`get_name()`）

```c
// pem_lib.c:736-774
static const char beginstr[] = "-----BEGIN ";
static const char endstr[] = "-----END ";
static const char tailstr[] = "-----\n";

static int get_name(BIO *bp, char **name, unsigned int flags)
{
    do {
        len = BIO_gets(bp, linebuf, LINESIZE);  // 逐行读取
        // 跳过空行和不匹配的行
    } while (strncmp(linebuf, beginstr, BEGINLEN) != 0    // 必须以 "-----BEGIN " 开头
             || len < TAILLEN
             || strncmp(linebuf + len - TAILLEN, tailstr, TAILLEN) != 0);  // 必须以 "-----\n" 结尾
    // 提取 name，例如 "RSA PRIVATE KEY"
    memcpy(*name, linebuf + BEGINLEN, len);
}
```

**检测规则**：扫描输入流，查找匹配 `-----BEGIN <name>-----` 模式的行。

### 4.2 PEM Name 到 Object Type 的映射

```c
// decode_pem2der.c:99-130 — pem2der_decode() 中的映射表
static struct pem_name_map_st {
    const char *pem_name;
    int object_type;
    const char *data_type;
    const char *data_structure;
} pem_name_map[] = {
    // PKCS#8 通用格式
    { "ENCRYPTED PRIVATE KEY",  OSSL_OBJECT_PKEY, NULL,  "EncryptedPrivateKeyInfo" },
    { "PRIVATE KEY",            OSSL_OBJECT_PKEY, NULL,  "PrivateKeyInfo" },
    { "PUBLIC KEY",             OSSL_OBJECT_PKEY, NULL,  "SubjectPublicKeyInfo" },

    // 类型特定格式
    { "DH PARAMETERS",          OSSL_OBJECT_PKEY, "DH",  "type-specific" },
    { "DSA PRIVATE KEY",        OSSL_OBJECT_PKEY, "DSA", "type-specific" },
    { "EC PRIVATE KEY",         OSSL_OBJECT_PKEY, "EC",  "type-specific" },
    { "EC PARAMETERS",          OSSL_OBJECT_PKEY, "EC",  "type-specific" },
    { "RSA PRIVATE KEY",        OSSL_OBJECT_PKEY, "RSA", "type-specific" },
    { "RSA PUBLIC KEY",         OSSL_OBJECT_PKEY, "RSA", "type-specific" },

    // 证书/CRL
    { "CERTIFICATE",            OSSL_OBJECT_CERT, NULL,  "Certificate" },
    { "X509 CRL",               OSSL_OBJECT_CRL,  NULL,  "CertificateList" },
};
```

**关键**：PEM header 中的名字（如 "RSA PRIVATE KEY"）直接决定了后续 DER 解码器应该用哪个。

### 4.3 PEM 加密头处理

```c
// decode_pem2der.c:151-162
if (strlen(pem_header) > 10) {
    // 检测 "Proc-Type: 4,ENCRYPTED" 等传统加密头
    EVP_CIPHER_INFO cipher;
    PEM_get_EVP_CIPHER_INFO(pem_header, &cipher);
    PEM_do_header(&cipher, der, &der_len, pem2der_pass_helper, &pass_data);
}
```

## 5. DER 格式检测的具体实现

### 5.1 DER 解码（`der2key_decode()`）

DER 没有像 PEM 那样的明文标记。检测方式是 **尝试 ASN.1 解析，失败则跳过**：

```c
// decode_der2key.c:176-294
static int der2key_decode(void *vctx, OSSL_CORE_BIO *cin, int selection, ...)
{
    // 读取全部原始字节
    ossl_read_der(ctx->provctx, cin, &der, &der_len);

    // 按优先级尝试不同的 ASN.1 结构
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        // 尝试1: PKCS#8 PrivateKeyInfo
        key = ctx->desc->d2i_PKCS8(NULL, &derp, der_len, ctx);
        // 尝试2: 类型特定私钥格式 (如 RSAPrivateKey)
        key = ctx->desc->d2i_private_key(NULL, &derp, der_len);
    }
    if (key == NULL && (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)) {
        // 尝试3: SubjectPublicKeyInfo
        key = ctx->desc->d2i_PUBKEY(NULL, &derp, der_len);
    }
    if (key == NULL && (selection & OSSL_KEYMGMT_SELECT_ALL_PARAMETERS)) {
        // 尝试4: 算法参数
        key = ctx->desc->d2i_key_params(NULL, &derp, der_len);
    }

    // 注意: 返回 ok=1 即使 key==NULL（"empty handed" 不是错误）
    // 这允许链中的下一个 decoder 继续尝试
}
```

### 5.2 多 decoder 竞争机制

当输入是 DER 且没有指定 keytype 时，**所有** der2key decoder 都会被尝试：

```
DER bytes → der2rsa:  d2i_RSAPrivateKey() → 失败（ASN.1 结构不匹配）
DER bytes → der2ec:   d2i_ECPrivateKey()  → 成功! → 返回 EC key
DER bytes → der2dsa:  (不会执行，上面已成功)
```

每个 decoder 尝试前会 `BIO_seek(bio, loc)` 重置读取位置，确保下一个 decoder 从头开始。

## 6. `OSSL_DECODER_CTX_add_extra()` — 链的自动扩展

```c
// decoder_lib.c:452-554
int OSSL_DECODER_CTX_add_extra(OSSL_DECODER_CTX *ctx, ...)
{
    // 使用滑动窗口算法，迭代扩展 decoder 链
    // 最多迭代 10 层深度
    do {
        // 对于已有的每个 decoder，检查它需要什么 input_type
        // 找到所有能产生该 input_type 的新 decoder，加入链中
        //
        // 例: der2rsa 需要 input_type="DER"
        //     → 找到 pem2der (output=DER)
        //     → 加入栈
        //
        // 两轮循环:
        //   第0轮: 收集 input_type == decoder_name 的（同类型解封装器）
        //   第1轮: 收集 input_type != decoder_name 的（格式转换器，如 PEM→DER）
    } while (count != 0 && depth <= 10);
}
```

**窗口示意：**

```
+----------------+
|  DER to RSA    | <--- w_prev_start
+----------------+
|  DER to EC     |
+----------------+
|  DER to DH     |
+----------------+             <- w_prev_end = w_new_start
|  PEM to DER    | <--- 新发现的
+----------------+             <- w_new_end
```

## 7. OSSL_STORE — 文件加载的自动检测

`OSSL_STORE` 是 OpenSSL 的高层对象加载框架，它**默认使用自动检测**：

```c
// store_result.c:271 — input_type 传 NULL
decoderctx = OSSL_DECODER_CTX_new_for_pkey(&pk, NULL, data->data_structure,
                                            data->data_type, selection, ...);
```

```c
// file_store.c:434 — 使用用户设置的 input_type，默认为 NULL
OSSL_DECODER_CTX_set_input_type(ctx->_.file.decoderctx,
                                ctx->_.file.input_type);  // 可以是 NULL
```

## 8. BIO_tell/BIO_seek 回退机制

自动检测的关键基础设施是 **BIO 位置回退**：

```c
// decoder_lib.c:68-73 — 确保 BIO 支持 tell/seek
if (BIO_tell(in) < 0) {
    // 如果 BIO 不支持 seek，插入 readbuffer 过滤器
    new_bio = BIO_new(BIO_f_readbuffer());
    in = BIO_push(new_bio, in);
}

// decoder_lib.c:938-940 — 每次尝试前重置位置
(void)BIO_seek(bio, loc);
if (BIO_tell(bio) != loc)
    goto end;
```

**如果 BIO 不支持 seek**（如网络 socket），会自动插入 `BIO_f_readbuffer()` 来缓冲数据，确保可以回退重试。

## 9. 完整的自动检测流程图

```
OSSL_DECODER_from_bio(ctx, bio)
    │
    ▼
decoder_process(params=NULL)            ← 第一次调用
    │
    │ 从栈顶向下遍历 decoder_insts[]
    │
    ├─① PEM→DER decoder (栈顶)
    │   │
    │   ├─ PEM_read_bio() → 扫描 "-----BEGIN xxx-----"
    │   │
    │   ├─ [找到 PEM 标记] → Base64 解码 → 提取 DER + data_type
    │   │   │
    │   │   ▼ 递归: decoder_process(params={DER_data, type="RSA"})
    │   │       │
    │   │       ├─ 匹配 der2rsa → d2i_RSAPrivateKey() → 成功 ✓
    │   │       └─ 调用 construct → 创建 EVP_PKEY
    │   │
    │   └─ [没找到 PEM 标记] → 返回 ok=1, "empty handed"
    │       → 不递归，继续遍历
    │
    ├─② der2rsa decoder
    │   ├─ ossl_read_der() → 读取原始字节
    │   ├─ d2i_RSAPrivateKey() → 尝试 ASN.1 解析
    │   ├─ [成功] → construct → EVP_PKEY ✓
    │   └─ [失败] → "empty handed", 继续
    │
    ├─③ der2ec decoder
    │   ├─ d2i_ECPrivateKey() → 尝试
    │   └─ ...
    │
    └─ ... 继续尝试其他 decoder
```

## 10. 总结

| 特性 | 说明 |
|------|------|
| **自动检测 API** | `OSSL_DECODER_CTX_new_for_pkey(..., NULL, ...)` — input_type=NULL 启用自动检测 |
| **PEM 检测方式** | 扫描 `-----BEGIN xxx-----` ASCII 标记 |
| **DER 检测方式** | 尝试 ASN.1 `d2i_*()` 解析，失败则跳过 |
| **执行顺序** | PEM 优先尝试（在栈顶），失败后回退到 DER |
| **回退机制** | `BIO_seek()` + `BIO_f_readbuffer()` 确保可重试 |
| **链深度** | `OSSL_DECODER_CTX_add_extra()` 最多 10 层 |
| **多类型支持** | keytype=NULL 时，所有 key type decoder 竞争解码 |
| **OSSL_STORE** | 默认使用自动检测（input_type=NULL） |
| **旧 API 兼容** | `PEM_read_bio_PrivateKey` 固定 PEM, `d2i_PrivateKey` 固定 DER |

**核心设计理念**：OpenSSL 3.x 的 decoder 链采用 **"尝试-失败-回退"** 策略，每个 decoder 返回 "empty handed" 不算错误，只有 ASN.1 解析致命错误才终止链。这使得自动格式检测成为自然而然的结果。
