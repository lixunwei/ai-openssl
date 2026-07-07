# OpenSSL X509_verify_cert 证书验证链分析

## 概述

`X509_verify_cert()` 是 OpenSSL 中证书链验证的核心入口，执行完整的 RFC 5280 路径验证。TLS 握手中服务端/客户端收到对方证书后，最终都调用此函数完成验证。

核心源文件：
| 文件 | 职责 |
|------|------|
| `crypto/x509/x509_vfy.c` (3453行) | 主验证逻辑: 链构建、扩展检查、签名验证、CRL |
| `crypto/x509/x509_lu.c` | Trust Store 查找: `X509_STORE_CTX_get1_issuer()` |
| `crypto/x509/v3_purp.c` | 发行者匹配: `ossl_x509_likely_issued()` |

---

## 1. 顶层流程

```
X509_verify_cert(ctx)
│
├─ [前置检查]
│   ├─ ctx->cert 必须已设置
│   ├─ ctx->chain 必须为空 (一次性使用)
│   └─ 初始化 chain = [leaf_cert], num_untrusted = 1
│
├─ check_key_level() — 叶子证书公钥强度检查
│
└─ DANE 启用? → dane_verify(ctx) : verify_chain(ctx)
```

### `verify_chain()` — 验证主流程 (x509_vfy.c:211)

```
verify_chain(ctx)
│
├─ [1] build_chain()        — 构建从叶到信任锚的完整链
├─ [2] check_extensions()   — 验证每个证书的扩展 (CA, pathLen, keyUsage)
├─ [3] check_auth_level()   — 安全级别检查 (签名强度)
├─ [4] check_id()           — 主机名/邮箱/IP 匹配 (仅叶子)
├─ [5] X509_get_pubkey_parameters() — 继承 DSA 参数
├─ [6] check_revocation()   — CRL 吊销检查
├─ [7] X509_chain_check_suiteb() — Suite B 合规性
├─ [8] internal_verify()    — 逐层签名验证 + 有效期检查
├─ [9] check_name_constraints() — 名称约束
├─ [10] X509v3_asid_validate_path() — RFC 3779 AS 号验证
├─ [11] X509v3_addr_validate_path() — RFC 3779 IP 前缀验证
└─ [12] check_policy()      — 证书策略树验证
```

---

## 2. 链构建: `build_chain()` (x509_vfy.c:2987)

这是最复杂的部分，实现了 "trusted-first" 和 "alternate chain" 策略。

### 2.1 搜索策略

```c
#define S_DOUNTRUSTED (1 << 0)  // 从 untrusted 栈中搜索 (peer 提供的中间证书)
#define S_DOTRUSTED   (1 << 1)  // 从 trust_store 中搜索
#define S_DOALTERNATE (1 << 2)  // 回退: 修剪链后重试
```

默认行为 (`X509_V_FLAG_TRUSTED_FIRST` 默认开启):
1. **同时搜索** trusted store 和 untrusted 栈
2. trusted store 优先匹配

### 2.2 核心循环

```
while (search != 0):
│
├─ [尝试 trusted store] (S_DOTRUSTED)
│   curr = chain 顶端证书
│   ok = get1_trusted_issuer(&issuer, ctx, curr)
│   │
│   ├─ 找到 → check_trust() 判断信任状态
│   │   ├─ TRUSTED → 构建完成, 返回成功
│   │   ├─ REJECTED → 返回失败
│   │   └─ UNTRUSTED → 继续 (可能需要更上层)
│   │
│   └─ 没找到:
│       如果之前走了 untrusted 路径失败 → 尝试 S_DOALTERNATE
│       (修剪 untrusted 链尾, 从更短的链重试 trusted)
│
├─ [尝试 untrusted 栈] (S_DOUNTRUSTED)
│   curr = chain 顶端
│   issuer = find_issuer(ctx, sk_untrusted, curr)
│   │
│   ├─ 找到 → 加入 chain, num_untrusted++, 继续搜索
│   └─ 没找到或自签名或深度超限:
│       关闭 S_DOUNTRUSTED, 开启 S_DOTRUSTED
│
└─ 循环结束后:
    trust == TRUSTED → return 1
    trust == UNTRUSTED → 报告具体错误:
      ├─ DEPTH_ZERO_SELF_SIGNED_CERT (自签名叶子)
      ├─ SELF_SIGNED_CERT_IN_CHAIN (链中自签名)
      ├─ UNABLE_TO_GET_ISSUER_CERT (找不到 trusted 发行者)
      └─ UNABLE_TO_GET_ISSUER_CERT_LOCALLY (完全找不到发行者)
```

### 2.3 发行者匹配: `ossl_x509_likely_issued()` (v3_purp.c:915)

```c
int ossl_x509_likely_issued(X509 *issuer, X509 *subject) {
    // [1] issuer.subject_name == subject.issuer_name ?
    if (X509_NAME_cmp(X509_get_subject_name(issuer),
                      X509_get_issuer_name(subject)) != 0)
        return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;

    // [2] Authority Key Identifier 匹配
    ret = X509_check_akid(issuer, subject->akid);
    //   ├─ AKID.keyid == issuer.SKID ?
    //   ├─ AKID.serial == issuer.serial ?
    //   └─ AKID.issuer_name == issuer.subject ?

    // [3] subject 的签名算法与 issuer 公钥类型兼容
    return check_sig_alg_match(X509_get0_pubkey(issuer), subject);
}
```

### 2.4 Trust Store 查找: `X509_STORE_CTX_get1_issuer()` (x509_lu.c:709)

```
X509_STORE_CTX_get1_issuer(issuer, ctx, x)
│
├─ xn = x->issuer_name
├─ X509_STORE_CTX_get_by_subject(ctx, X509_LU_X509, xn, obj)
│   (按 issuer name 在 store 中查找, 同时填充 cache)
│
├─ 如果找到且 check_issued + time_valid → 返回
│
└─ 遍历 store 中所有同名证书:
    for (i = idx; i < idx + nmatch; i++):
      if check_issued(ctx, x, pobj->data.x509):
        优先选择当前有效的
        否则选最近过期的
```

---

## 3. 扩展检查: `check_extensions()` (x509_vfy.c:453)

从链底到顶逐证书检查:

| 检查项 | 适用对象 | 错误码 |
|--------|----------|--------|
| 未处理的 Critical 扩展 | 所有证书 | `UNHANDLED_CRITICAL_EXTENSION` |
| Proxy Certificate 禁止 | 未授权时 | `PROXY_CERTIFICATES_NOT_ALLOWED` |
| **Basic Constraints: CA** | 中间证书必须 CA:TRUE | `INVALID_CA` |
| **pathLenConstraint** | 约束下级 CA 数量 | `PATH_LENGTH_EXCEEDED` |
| **Key Usage: keyCertSign** | CA 必须有此位 | `KEYUSAGE_NO_CERTSIGN` |
| Explicit EC Parameters | 不允许显式参数 | `EC_KEY_EXPLICIT_PARAMS` |
| Issuer/Subject 非空 | Strict 模式 | `ISSUER_NAME_EMPTY` / `SUBJECT_NAME_EMPTY` |
| SAN Critical 检查 | Subject 为空时 | `EMPTY_SUBJECT_SAN_NOT_CRITICAL` |
| 签名算法一致性 | sig_alg == cert_info.signature | mismatch |

### pathLen 约束验证:
```c
// 从顶向下检查
if (i > 1 && x->ex_pathlen != -1) {
    // pathlen 限制了该 CA 下方允许的 CA 数量
    if (plen > x->ex_pathlen)
        → X509_V_ERR_PATH_LENGTH_EXCEEDED
}
plen++;  // 每遇到一个 CA 则递增
```

---

## 4. 签名验证: `internal_verify()` (x509_vfy.c:1737)

从链顶 (trust anchor) 向下逐层验证:

```
internal_verify(ctx)
│
├─ 从 chain[n] (最顶) 开始, 向 chain[0] (叶子) 遍历
│
└─ for each cert xs at depth n, issuer xi at depth n+1:
    │
    ├─ [1] ossl_x509_signing_allowed(xi, xs)
    │   ├─ 普通证书: issuer 必须有 keyCertSign
    │   └─ Proxy cert: issuer 必须有 digitalSignature
    │
    ├─ [2] pkey = X509_get0_pubkey(xi)  — 获取 issuer 公钥
    │
    ├─ [3] X509_verify(xs, pkey)        — 验证 xs 的签名
    │   └─ 内部调用 EVP_DigestVerify 用 issuer 公钥验签
    │
    ├─ [4] ossl_x509_check_cert_time(ctx, xs, n)
    │   ├─ notBefore ≤ current_time?
    │   └─ current_time ≤ notAfter?
    │
    └─ [5] ctx->verify_cb(1, ctx) — 通知回调成功
        (回调可覆盖错误, 也可强制失败)
```

**自签名证书特殊处理:**
- 默认不验证自签名证书的签名 (浪费时间)
- 仅当 `X509_V_FLAG_CHECK_SS_SIGNATURE` 标志时才验证

---

## 5. 主机名验证: `check_id()` (x509_vfy.c:790)

仅对叶子证书 (`ctx->cert`) 检查:

```c
static int check_id(X509_STORE_CTX *ctx) {
    X509_VERIFY_PARAM *vpm = ctx->param;
    X509 *x = ctx->cert;

    // 主机名匹配 (SAN dNSName 或 CN 回退)
    if (vpm->hosts != NULL && check_hosts(x, vpm) <= 0)
        → X509_V_ERR_HOSTNAME_MISMATCH

    // Email 匹配 (SAN rfc822Name)
    if (vpm->email != NULL && X509_check_email(...) <= 0)
        → X509_V_ERR_EMAIL_MISMATCH

    // IP 匹配 (SAN iPAddress)
    if (vpm->ip != NULL && X509_check_ip(...) <= 0)
        → X509_V_ERR_IP_ADDRESS_MISMATCH
}
```

---

## 6. 名称约束: `check_name_constraints()` (x509_vfy.c:648)

从链顶向下, 每个 CA 的 nameConstraints 约束其下属证书:

```c
for (i = sk_X509_num(ctx->chain) - 1; i >= 0; i--) {
    X509 *x = sk_X509_value(ctx->chain, i);
    // 忽略 self-issued 证书 (除非是链尾)
    if (i != 0 && (x->ex_flags & EXFLAG_SI) != 0) continue;

    // 用链中每个更高层 CA 的 nameConstraints 检查 x
    for (j = i + 1; j < num; j++) {
        X509_NAME_CONSTRAINTS *nc = sk_X509_value(ctx->chain, j)->nc;
        if (nc != NULL)
            NAME_CONSTRAINTS_check(x, nc);
            // 检查 permitted/excluded subtrees
            // 对 subject name + SAN 中的所有名称
    }
}
```

约束类型:
- **permitted**: 名称必须在允许的子树内
- **excluded**: 名称不能在排除的子树内

---

## 7. CRL 吊销检查: `check_revocation()` (x509_vfy.c:910)

仅在 `X509_V_FLAG_CRL_CHECK` 启用时执行:

```
check_revocation(ctx)
├─ CRL_CHECK_ALL? → 检查链中所有证书
│  否则 → 仅检查叶子证书
│
└─ for each cert to check:
    check_cert(ctx)
    │
    ├─ 获取 CRL: ctx->get_crl(ctx, &crl, x)
    │   └─ get_crl_delta(): 获取 full CRL + delta CRL
    │
    ├─ 验证 CRL: ctx->check_crl(ctx, crl)
    │   ├─ CRL 签名验证
    │   ├─ CRL 时间有效性
    │   └─ CRL 发行者验证
    │
    └─ 检查证书是否在 CRL 中: ctx->cert_crl(ctx, crl, x)
        └─ 查找序列号匹配的吊销条目
```

### CRL 评分机制 (选择最佳 CRL):
```c
#define CRL_SCORE_NOCRITICAL  0x100  // 无未处理 critical 扩展
#define CRL_SCORE_SCOPE       0x080  // 证书在 CRL 范围内
#define CRL_SCORE_TIME        0x040  // CRL 时间有效
#define CRL_SCORE_ISSUER_NAME 0x020  // 发行者名称匹配
#define CRL_SCORE_ISSUER_CERT 0x018  // CRL 发行者就是证书发行者
#define CRL_SCORE_SAME_PATH   0x008  // CRL 发行者在验证路径上
#define CRL_SCORE_AKID        0x004  // AKID 匹配
```

---

## 8. 信任评估: `check_trust()` (x509_vfy.c:812)

```
check_trust(ctx, num_untrusted)
│
├─ DANE-TA 检查 (如果启用)
│
├─ 遍历 chain[num_untrusted .. n-1] (trusted 部分):
│   trust = X509_check_trust(x, ctx->param->trust, 0)
│   ├─ TRUSTED → 确认信任
│   ├─ REJECTED → 拒绝
│   └─ 中立 → 继续
│
├─ 如果 X509_V_FLAG_PARTIAL_CHAIN:
│   允许不到根的部分链 (只要链中有 trusted cert)
│   甚至允许叶子证书直接在 trust store 中
│
└─ 无 trusted cert → X509_TRUST_UNTRUSTED
```

### Trust 对象的决策:
```c
// X509_check_trust 检查证书的 auxiliary trust 设置
// 这些设置通过 X509_STORE_add_cert() 或 trusted 证书文件加载
// 可以显式 TRUSTED / REJECTED 特定用途 (如 serverAuth, clientAuth)
```

---

## 9. 验证回调机制

```c
// 回调签名
typedef int (*X509_STORE_CTX_verify_cb)(int ok, X509_STORE_CTX *ctx);

// 调用模式 (CB_FAIL_IF 宏):
if (error_condition) {
    ctx->error = error_code;
    ctx->error_depth = depth;
    ctx->current_cert = cert;
    ok = ctx->verify_cb(0, ctx);  // ok==0 表示不可恢复
    if (!ok) return 0;            // 回调返回 0 → 验证失败
    // 回调返回 1 → 忽略此错误, 继续验证
}
```

**用途:**
- 实现自定义验证策略 (如 TLS 中的 `SSL_CTX_set_verify()`)
- 收集所有错误而不是遇到第一个就停止
- 允许应用选择性忽略某些错误 (如过期证书)

---

## 10. 完整验证流程图

```
SSL_connect/SSL_accept
  → ssl_verify_cert_chain(s, sk)
    → X509_STORE_CTX_init(ctx, store, leaf, untrusted_chain)
      (设置所有回调: get_issuer, check_issued, verify, check_revocation)
    → X509_verify_cert(ctx)
      │
      ├── [1] build_chain: 叶子 → 中间CA → 信任锚
      │     ├─ find_issuer(untrusted): peer 提供的证书链
      │     ├─ get1_trusted_issuer(store): 本地 trust store
      │     └─ alternate chain: 修剪后重试
      │
      ├── [2] check_extensions: CA/pathLen/keyUsage/critical
      │
      ├── [3] check_auth_level: 签名强度 ≥ security_level
      │
      ├── [4] check_id: hostname/email/IP vs SAN/CN
      │
      ├── [5] check_revocation: CRL 查找+验证+序列号匹配
      │
      ├── [6] Suite B 合规 (如果配置)
      │
      ├── [7] internal_verify: 逐层签名验证 + 有效期
      │     for (top → bottom):
      │       X509_verify(child, parent_pubkey)
      │       check notBefore/notAfter
      │
      ├── [8] check_name_constraints: permitted/excluded subtrees
      │
      └── [9] check_policy: Certificate Policies 树验证
```

---

## 11. 关键数据结构

### X509_STORE_CTX (验证上下文)
```c
struct x509_store_ctx_st {
    X509_STORE *store;           // Trust Store (CA证书集合)
    X509 *cert;                  // 待验证的叶子证书
    STACK_OF(X509) *untrusted;   // peer 提供的中间证书链
    STACK_OF(X509) *chain;       // 构建的完整验证链
    int num_untrusted;           // chain 中 untrusted 部分的长度
    int error;                   // 当前错误码
    int error_depth;             // 出错证书在链中的深度
    X509 *current_cert;          // 当前正在检查的证书
    X509_VERIFY_PARAM *param;    // 验证参数

    // 可定制的回调
    int (*verify)(X509_STORE_CTX *);             // 签名验证
    int (*verify_cb)(int, X509_STORE_CTX *);     // 错误通知
    int (*get_issuer)(X509 **, X509_STORE_CTX *, X509 *); // 发行者查找
    int (*check_issued)(X509_STORE_CTX *, X509 *, X509 *); // 发行关系判断
    int (*check_revocation)(X509_STORE_CTX *);   // 吊销检查
    int (*check_crl)(X509_STORE_CTX *, X509_CRL *); // CRL 验证
};
```

### X509_VERIFY_PARAM (验证参数)
```c
struct X509_VERIFY_PARAM_st {
    int depth;          // 最大链深度 (默认 100)
    int auth_level;     // 最低安全级别 (0-5)
    unsigned long flags; // 验证标志位
    int purpose;        // 证书用途 (serverAuth, clientAuth, etc.)
    int trust;          // 信任模型

    // 身份匹配
    char *hosts;        // 期望主机名
    char *email;        // 期望 email
    unsigned char *ip;  // 期望 IP
};
```

### 重要标志位
| 标志 | 含义 |
|------|------|
| `X509_V_FLAG_TRUSTED_FIRST` | 优先在 trust store 查找 (默认开) |
| `X509_V_FLAG_PARTIAL_CHAIN` | 允许部分链 (不必到根) |
| `X509_V_FLAG_CRL_CHECK` | 启用 CRL 检查 |
| `X509_V_FLAG_CRL_CHECK_ALL` | 检查链中所有证书的 CRL |
| `X509_V_FLAG_X509_STRICT` | 严格 RFC 5280 合规 |
| `X509_V_FLAG_NO_ALT_CHAINS` | 禁用 alternate chain 回退 |
| `X509_V_FLAG_CHECK_SS_SIGNATURE` | 验证自签名证书的签名 |

---

## 12. 常见错误码

| 错误码 | 含义 | 阶段 |
|--------|------|------|
| `X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY` | 找不到发行者 | build_chain |
| `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` | 叶子自签名 | build_chain |
| `X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN` | 链中自签名未受信 | build_chain |
| `X509_V_ERR_CERT_CHAIN_TOO_LONG` | 链超过 depth 限制 | build_chain |
| `X509_V_ERR_CERT_HAS_EXPIRED` | 证书过期 | internal_verify |
| `X509_V_ERR_CERT_NOT_YET_VALID` | 证书尚未生效 | internal_verify |
| `X509_V_ERR_CERT_SIGNATURE_FAILURE` | 签名验证失败 | internal_verify |
| `X509_V_ERR_INVALID_CA` | 非 CA 证书做发行者 | check_extensions |
| `X509_V_ERR_PATH_LENGTH_EXCEEDED` | pathLen 约束违反 | check_extensions |
| `X509_V_ERR_HOSTNAME_MISMATCH` | 主机名不匹配 | check_id |
| `X509_V_ERR_CERT_REVOKED` | 证书被吊销 | check_revocation |
| `X509_V_ERR_UNABLE_TO_GET_CRL` | 找不到 CRL | check_revocation |
| `X509_V_ERR_CERT_REJECTED` | 信任被显式拒绝 | check_trust |
| `X509_V_ERR_EE_KEY_TOO_SMALL` | 公钥太弱 | key_level |

---

## 13. TLS 中的调用链

```c
// ssl/ssl_cert.c
int ssl_verify_cert_chain(SSL *s, STACK_OF(X509) *sk) {
    X509_STORE_CTX_init(ctx, s->ctx->cert_store, leaf, sk);
    X509_STORE_CTX_set_ex_data(ctx, ...);  // SSL 对象关联

    // 设置验证参数
    X509_STORE_CTX_set0_param(ctx, s->param);

    // 设置验证回调 (用户通过 SSL_CTX_set_verify 配置)
    if (s->verify_callback)
        X509_STORE_CTX_set_verify_cb(ctx, s->verify_callback);

    // 执行验证
    ret = X509_verify_cert(ctx);

    // 保存验证结果
    s->verify_result = ctx->error;
    // chain 保存在 s->verified_chain
}
```

TLS 层还有额外检查:
- 证书用途匹配 (serverAuth / clientAuth)
- SCT (Signed Certificate Timestamps) 验证
- OCSP Stapling 响应验证
