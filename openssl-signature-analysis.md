# OpenSSL 签名算法选择与 EVP Fetch Signature 机制分析

## 一、签名算法选择机制

核心代码集中在 **`ssl/t1_lib.c`**，围绕以下关键数据结构和函数展开。

### 1. 核心数据结构 — `SIGALG_LOOKUP`（ssl_local.h:1802）

```c
typedef struct sigalg_lookup_st {
    const char *name;      // 名称，如 "rsa_pss_rsae_sha256"
    uint16_t sigalg;       // TLS 扩展中的 2 字节原始值
    int hash;              // 哈希算法 NID（如 NID_sha256）
    int hash_idx;          // 哈希算法索引
    int sig;               // 签名算法 NID（如 EVP_PKEY_RSA_PSS）
    int sig_idx;           // 证书类型索引（SSL_PKEY_*）
    int sigandhash;        // 组合 NID
    int curve;             // ECDSA 要求的曲线
    int enabled;           // 是否可用（由 provider 决定）
} SIGALG_LOOKUP;
```

### 2. 三层数据表

| 表 | 位置 | 作用 |
|---|---|---|
| `sigalg_lookup_tbl[]` | t1_lib.c:1023 | **静态全量表**，包含所有 27 种签名方案（ECDSA/RSA-PSS/RSA-PKCS1/DSA/EdDSA/GOST） |
| `tls12_sigalgs[]` | t1_lib.c:977 | **默认优先级序列**，决定发送给对端的签名算法偏好顺序 |
| `tls_default_sigalg[]` | t1_lib.c:1128 | **Legacy 回退表**，对端不发 sigalgs 扩展时按证书类型选默认算法 |

### 3. 初始化阶段 — `ssl_setup_sig_algs()`（t1_lib.c:1140）

在 `SSL_CTX` 创建时调用，遍历 `sigalg_lookup_tbl`，对每个算法：
1. **检查哈希是否可用**（provider 是否支持该摘要）
2. **检查签名是否可用**（尝试创建 `EVP_PKEY_CTX`）
3. 不可用则设 `enabled = 0`

结果缓存到 `ctx->sigalg_lookup_cache`。

### 4. 选择流程 — `tls_choose_sigalg()`（t1_lib.c:3207）

这是**核心入口**，由服务端 `tls_post_process_client_hello()` 和客户端 `ssl3_check_client_certificate()` 调用。分三条路径：

```
tls_choose_sigalg(s)
├── TLS 1.3 → find_sig_alg()
│     遍历 shared_sigalgs[]，跳过 SHA1/SHA224/DSA/纯RSA，
│     匹配证书 + 曲线 + PSS 最小密钥，返回第一个匹配项
│
├── TLS 1.2 + 对端发了 sigalgs 扩展 → 遍历 shared_sigalgs[]
│     for (shared_sigalgs) {
│       服务端: tls12_get_cert_sigalg_idx() 检查证书匹配
│       客户端: 直接匹配 sig_idx
│       + has_usable_cert() 验证证书可用
│       + rsa_pss_check_min_key_size() RSA-PSS 密钥大小检查
│       + Suite B 曲线匹配
│     }
│
└── TLS < 1.2 或无 sigalgs 扩展 → tls1_get_legacy_sigalg()
      根据密码套件的 auth 类型反查证书索引，
      从 tls_default_sigalg[] 取固定算法
```

### 5. Shared Sigalgs 计算 — `tls1_set_shared_sigalgs()`（t1_lib.c:2199）

这一步确定**双方都支持的算法交集**：

```
本端配置（conf_sigalgs 或 tls12_sigalgs[]）
              ∩
对端发来（peer_sigalgs[]）
              ↓
         shared_sigalgs[]
```

**优先级控制**：如果设了 `SSL_OP_CIPHER_SERVER_PREFERENCE`，则以服务端配置为优先序；否则以对端（通常是客户端）偏好为优先序。

### 6. 过滤层（安全策略）

每个候选算法还要经过 `tls12_sigalg_allowed()`（t1_lib.c ~2050）的过滤：
- ✅ `enabled == 1`（provider 支持）
- ✅ 哈希可用
- ✅ TLS 版本兼容（如 Ed25519/Ed448 需 ≥ TLS 1.2）
- ✅ 安全级别检查（`ssl_security()` 回调）

### 7. 调用链总结

```
ClientHello/CertificateRequest
  → tls1_save_sigalgs()          保存对端 sigalgs
  → tls1_set_shared_sigalgs()    计算交集
  → tls_choose_sigalg()          选出最终算法
     → find_sig_alg()            (TLS 1.3)
     → 或遍历 shared_sigalgs     (TLS 1.2)
     → 或 tls1_get_legacy_sigalg (旧版本)
  → s->s3.tmp.sigalg = lu        存储选择结果
```

---

## 二、EVP Fetch Signature 流程

### 整体架构

EVP 签名 fetch 使用 OpenSSL 3.0 的 **Provider 架构**，是一个统一的"按名称+属性从 provider 查找算法实现"机制。

### 核心调用链

```
用户 API                     EVP 层                        Provider 层
─────────                   ──────                       ────────────
EVP_DigestSignInit()
  └→ do_sigver_init()                                   
       │                                                 
       ├─ ① keymgmt → query_operation_name(OSSL_OP_SIGNATURE)
       │   → 得到 supported_sig（如 "RSA"、"ECDSA"）
       │                                                 
       ├─ ② EVP_SIGNATURE_fetch(libctx, "RSA", propquery)
       │    └→ evp_generic_fetch(OSSL_OP_SIGNATURE=12, ...)
       │         └→ inner_evp_generic_fetch()            
       │              ├─ 名字 → name_id（OSSL_NAMEMAP）   
       │              ├─ (name_id, op_id) → meth_id      
       │              ├─ 查 METHOD_STORE 缓存 ──→ 命中则直接返回
       │              └─ 未命中 → ossl_method_construct() 
       │                   └→ ossl_algorithm_do_all()    
       │                        │ 遍历所有已加载的 Provider
       │                        └→ provider->query_operation(OSSL_OP_SIGNATURE)
       │                             │ default provider 返回 deflt_signature[]
       │                             │ FIPS provider 返回 fips_signature[]
       │                             └→ 对每个 OSSL_ALGORITHM:
       │                                  construct_evp_method()
       │                                   └→ evp_signature_from_algorithm()
       │                                        ├ 解析 OSSL_DISPATCH 函数表
       │                                        ├ 填充 EVP_SIGNATURE 结构体
       │                                        └ 验证函数完整性
       │                                   → put_evp_method_in_store() 缓存
       │                                                 
       ├─ ③ 从同一 provider fetch keymgmt，导出 pkey     
       │    └→ evp_pkey_export_to_provider()              
       │                                                 
       └─ ④ signature->digest_sign_init(algctx, md, provkey)
            → 调用 provider 实现（如 rsa_digest_sign_init）
```

### 关键数据结构

**`EVP_SIGNATURE`**（signature.c:21-41）— fetch 的产物：

```c
struct evp_signature_st {
    int name_id;
    char *type_name;           // 如 "RSA"
    OSSL_PROVIDER *prov;       // 来自哪个 provider
    CRYPTO_REF_COUNT refcnt;
    // 函数指针表 — 从 provider 的 OSSL_DISPATCH 解析而来：
    OSSL_FUNC_signature_newctx_fn      *newctx;
    OSSL_FUNC_signature_sign_init_fn   *sign_init;
    OSSL_FUNC_signature_sign_fn        *sign;
    OSSL_FUNC_signature_verify_init_fn *verify_init;
    OSSL_FUNC_signature_verify_fn      *verify;
    OSSL_FUNC_signature_digest_sign_init_fn   *digest_sign_init;
    OSSL_FUNC_signature_digest_sign_update_fn *digest_sign_update;
    OSSL_FUNC_signature_digest_sign_final_fn  *digest_sign_final;
    // ... 以及 get/set params 等
};
```

### Provider 注册侧

每个 Provider 通过 `query_operation()` 回调返回算法表。以 **default provider** 为例（defltprov.c:369）：

| 算法名 | 属性 | 实现函数表 |
|--------|------|-----------|
| RSA | provider=default | `ossl_rsa_signature_functions` |
| DSA | provider=default | `ossl_dsa_signature_functions` |
| ECDSA | provider=default | `ossl_ecdsa_signature_functions` |
| ED25519 | provider=default | `ossl_ed25519_signature_functions` |
| ED448 | provider=default | `ossl_ed448_signature_functions` |
| SM2 | provider=default | `ossl_sm2_signature_functions` |
| HMAC/CMAC/... | provider=default | legacy MAC 兼容 |

**FIPS provider**（fipsprov.c:479）注册同样的算法但带 `fips=yes` 属性。

### Fetch 的三层查找

`inner_evp_generic_fetch()` 的查找顺序（evp_fetch.c:238）：

```
1. NAMEMAP 查名字 → name_id
2. (name_id << 8 | operation_id) → meth_id
3. METHOD_STORE 缓存查找（按 meth_id + properties 匹配）
   ├→ 命中 → 直接返回（引用计数 ++）
   └→ 未命中 → ossl_method_construct():
       遍历所有 provider → query_operation(12)
       → 每个算法条目调用 construct_evp_method()
         → evp_signature_from_algorithm() 解析 OSSL_DISPATCH
         → put_evp_method_in_store() 存入全局 store
       → 再次从 store 取出匹配项
4. 结果缓存到 METHOD_STORE cache 加速后续查找
```

### `do_sigver_init()` 的两轮迭代（m_sigver.c:140）

这是确保 signature 和 key 来自**同一 provider** 的关键：

| 轮次 | 策略 | 目的 |
|------|------|------|
| **iter=1** | `EVP_SIGNATURE_fetch(libctx, sig_name, props)` — 全局 fetch | 正常路径，尝试从任意 provider 找 |
| **iter=2** | `evp_signature_fetch_from_prov(keymgmt_prov, sig_name, props)` — 从 key 所在的 provider fetch | 确保兼容性，如 key 在 FIPS provider 则 signature 也必须来自 FIPS |

每轮 fetch 到 signature 后，还要尝试 `evp_pkey_export_to_provider()` 将 key 导出到 signature 所在的 provider。只有导出成功（`provkey != NULL`），这轮才算成功。

### 与 TLS 签名选择的衔接

```
TLS 层: tls_choose_sigalg() → 选出 SIGALG_LOOKUP (如 rsa_pss_rsae_sha256)
                                    │
                                    ↓
        ssl_setup_sig_algs() 初始化时已通过 EVP_PKEY_CTX_new_from_pkey()
        验证了每种 sigalg 是否 enabled（隐式触发了 keymgmt fetch）
                                    │
                                    ↓
签名时: tls_do_cert_verify() / tls_construct_cert_verify()
        → EVP_DigestSignInit(ctx, pkey, md)
           → do_sigver_init() → EVP_SIGNATURE_fetch("RSA", ...)
              → provider 返回 ossl_rsa_signature_functions
              → rsa_digest_sign_init() 设置 padding=PSS, saltlen, mgf1_md 等
        → EVP_DigestSignUpdate() / EVP_DigestSignFinal()
```

### RSA 签名 Provider 实现示例

以 `ossl_rsa_signature_functions`（rsa_sig.c:1436）为例，dispatch 表包含：

```c
const OSSL_DISPATCH ossl_rsa_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX,              rsa_newctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT,           rsa_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN,                rsa_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT,         rsa_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY,              rsa_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,    rsa_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,  rsa_digest_signverify_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,   rsa_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,  rsa_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,rsa_digest_signverify_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, rsa_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_FREECTX,             rsa_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX,              rsa_dupctx },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,      rsa_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,      rsa_set_ctx_params },
    // ... MD params getters/setters
    { 0, NULL }
};
```

`evp_signature_from_algorithm()` 在 fetch 时解析此表，将每个 `function_id` 映射到 `EVP_SIGNATURE` 结构体的对应函数指针字段，并验证必须满足以下至少一组完整的函数对：
- `(sign_init, sign)` 或
- `(verify_init, verify)` 或  
- `(digest_sign_init, digest_sign_update, digest_sign_final)` 或
- `(digest_verify_init, digest_verify_update, digest_verify_final)`

加上必须的 `(newctx, freectx)` 上下文管理函数。
