# OpenSSL X.509 证书链路径构建算法深度分析

## 1. 概述

`build_chain()` 实现了 OpenSSL 的证书链路径构建，核心策略为：
- **Trusted-First** (默认): 优先查找信任锚，避免不必要的长链
- **Alternate Chains**: 找到不受信链后回溯，尝试不同的中间 CA
- **DANE (DNS-Based Auth)**: 可选的 TLSA 记录信任锚

源文件: `crypto/x509/x509_vfy.c:2987-3327`

## 2. 搜索策略标志

```c
#define S_DOUNTRUSTED  (1 << 0)  // 搜索 untrusted 栈 (peer 证书链)
#define S_DOTRUSTED    (1 << 1)  // 搜索 trust store
#define S_DOALTERNATE  (1 << 2)  // 回溯尝试替代链
```

### 初始策略选择:

```
有 untrusted 证书?
├── 是 + TRUSTED_FIRST (默认) → search = S_DOUNTRUSTED | S_DOTRUSTED
├── 是 + 非 TRUSTED_FIRST    → search = S_DOUNTRUSTED
│   └── 且允许替代链?        → may_alternate = 1
└── 否                        → search = S_DOTRUSTED
```

## 3. 发行者匹配 — ossl_x509_likely_issued()

判断 `issuer` 是否可能签发了 `subject` (不验证签名，仅检查逻辑一致性)：

```c
// crypto/x509/v3_purp.c:915-934
int ossl_x509_likely_issued(X509 *issuer, X509 *subject) {
    // 检查 1: issuer.Subject == subject.Issuer (名称匹配)
    if (X509_NAME_cmp(issuer->subject, subject->issuer) != 0)
        return X509_V_ERR_SUBJECT_ISSUER_MISMATCH;

    // 检查 2: AKID (Authority Key Identifier) 匹配
    ret = X509_check_akid(issuer, subject->akid);
    //   - akid.keyid == issuer.skid ?
    //   - akid.serial == issuer.serial ?
    //   - akid.issuer(DirName) == issuer.issuer ?

    // 检查 3: 签名算法与 issuer 公钥类型兼容
    return check_sig_alg_match(issuer->pubkey, subject);
}
```

## 4. 从 Untrusted 栈查找 — find_issuer()

```c
// crypto/x509/x509_vfy.c:323-341
static X509 *find_issuer(X509_STORE_CTX *ctx, STACK_OF(X509) *sk, X509 *x) {
    X509 *issuer, *rv = NULL;

    for (i = 0; i < sk_X509_num(sk); i++) {
        issuer = sk_X509_value(sk, i);

        // 条件 1: check_issued (即 ossl_x509_likely_issued == OK)
        // 条件 2: 不形成环 (issuer 不在当前 chain 中)
        //         例外: 自签名叶子且链长=1 时允许
        if (ctx->check_issued(ctx, x, issuer)
            && !sk_X509_contains(ctx->chain, issuer)) {

            // 优先返回未过期的
            if (ossl_x509_check_cert_time(ctx, issuer, -1))
                return issuer;

            // 所有候选都过期时，选最晚过期的
            if (rv == NULL || notAfter(issuer) > notAfter(rv))
                rv = issuer;
        }
    }
    return rv;  // 可能返回过期的候选（总比没有好）
}
```

**性能**: O(n) 线性扫描，n = untrusted 栈中证书数（通常 1-3 个）。

## 5. 从 Trust Store 查找 — get1_trusted_issuer()

```c
// crypto/x509/x509_lu.c:709-780
int X509_STORE_CTX_get1_issuer(X509 **issuer, X509_STORE_CTX *ctx, X509 *x) {
    xn = X509_get_issuer_name(x);

    // 步骤 1: 按 issuer name 查找（填充缓存）
    ok = X509_STORE_CTX_get_by_subject(ctx, X509_LU_X509, xn, obj);

    // 步骤 2: 第一个匹配 — 快速路径
    if (check_issued(ctx, x, obj->data.x509)
        && cert_time_ok(obj->data.x509))
        return 1;  // 完美匹配

    // 步骤 3: 遍历所有同名证书（store 按 subject 排序）
    X509_STORE_lock(store);
    idx = x509_object_idx_cnt(store->objs, X509_LU_X509, xn, &nmatch);

    for (i = idx; i < idx + nmatch; i++) {
        pobj = sk_X509_OBJECT_value(store->objs, i);
        if (check_issued(ctx, x, pobj->data.x509)) {
            if (cert_time_ok(pobj->data.x509))
                break;  // 找到有效的
            // 否则记录最晚过期的作为备选
        }
    }
    X509_STORE_unlock(store);
}
```

**Trust Store 内部结构**: `store->objs` 是 `STACK_OF(X509_OBJECT)`，按 subject name 排序，支持二分查找定位。

## 6. 主循环 — build_chain() 算法

```
输入: chain = [leaf], num_untrusted = 1
      sk_untrusted = [中间证书...] (来自 peer)
      trust_store = [信任锚...]

while (search != 0):
    ┌─────────────────────────────────────────────────────────────┐
    │ 阶段 A: Trust Store 搜索 (S_DOTRUSTED)                      │
    │                                                              │
    │ curr = chain[链顶]                                           │
    │ issuer = get1_trusted_issuer(curr)                           │
    │                                                              │
    │ 找到?                                                        │
    │ ├── 是 + 替代链模式 → 裁剪链 + 重新检查 trust               │
    │ ├── 是 + curr 自签名 → 替换为 trusted 版本                  │
    │ ├── 是 + curr 非自签 → push issuer, 检查 trust              │
    │ │   └── trust == TRUSTED → 成功结束                          │
    │ │   └── trust == UNTRUSTED + 非自签 → continue (继续向上)   │
    │ └── 否 → 尝试替代链? / 转向 untrusted 搜索                  │
    └─────────────────────────────────────────────────────────────┘

    ┌─────────────────────────────────────────────────────────────┐
    │ 阶段 B: Untrusted 栈搜索 (S_DOUNTRUSTED)                    │
    │                                                              │
    │ curr = chain[链顶]                                           │
    │ 跳过条件: curr 自签名 || 链长 > max_depth                    │
    │                                                              │
    │ issuer = find_issuer(sk_untrusted, curr)                     │
    │ ├── 找到 → 从 sk_untrusted 中删除 (避免重复使用)            │
    │ │         push issuer → chain                                │
    │ │         num_untrusted++                                    │
    │ │         check_dane_issuer() → 可能已经受信                 │
    │ │                                                            │
    │ └── 未找到 → 停止 untrusted 搜索                            │
    │              如果可能 → 开启 S_DOTRUSTED                     │
    └─────────────────────────────────────────────────────────────┘

结束条件:
  - trust == X509_TRUST_TRUSTED → 成功
  - trust == X509_TRUST_REJECTED → 失败 (已通过回调报错)
  - search == 0 → 未找到信任锚
```

## 7. Alternate Chains — 替代链回溯

当 Trusted-First 禁用且初次构建失败时：

```
初始链: [Leaf] → [IntCA_A] → [IntCA_B] → [SelfSigned_Root]
                                          (不在 trust store 中)

替代链搜索:
  alt_untrusted = num_untrusted - 1 = 3

  迭代 1: i=3, 检查 IntCA_B 的 trusted issuer → 未找到
           alt_untrusted-- = 2

  迭代 2: i=2, 检查 IntCA_A 的 trusted issuer → 找到 TrustedRoot!
           裁剪: chain = [Leaf] → [IntCA_A]
           push TrustedRoot
           check_trust → TRUSTED → 成功!
```

**效果**: 如果 peer 发送了完整链（含自签根），但真正的信任锚是不同的交叉签名 CA，alternate chains 可以发现更短的可信路径。

## 8. 自签名证书的特殊处理

```c
// 在 trust store 找到匹配 issuer 后:
if (!self_signed) {
    // 非自签 → push 到链中，继续向上查找
    sk_X509_push(ctx->chain, issuer);
} else {
    // 自签 → 需要精确匹配（防止 key substitution 攻击）
    if (X509_cmp(curr, issuer) != 0) {
        // 同名但不同证书 → 可能是冒充
        ok = 0;
    } else {
        // 完全相同 → 用 trusted 版本替换 untrusted 版本
        X509_free(curr);
        ctx->num_untrusted = --num;
        sk_X509_set(ctx->chain, num, issuer);
    }
}
```

**安全考虑**: 自签名证书必须 `X509_cmp()` 完全相等，否则攻击者可以用相同 subject name 但不同公钥的证书进行中间人攻击。

## 9. 深度限制

```c
max_depth = ctx->param->depth + 1;  // 允许比限制多一层（为了报错位置正确）

// 超深度时:
// - untrusted 搜索: 不查找新 issuer (issuer = NULL)
// - trusted 搜索: ok = 0 (不查 trust store)
// - 最终错误: X509_V_ERR_CERT_CHAIN_TOO_LONG

// 默认 depth = 100 (X509_VERIFY_PARAM 默认值)
```

## 10. Trust Store 索引结构

```
X509_STORE.objs: STACK_OF(X509_OBJECT), 按 subject name 排序

查找流程:
  X509_STORE_CTX_get_by_subject(ctx, X509_LU_X509, issuer_name, obj)
    │
    ├── 先查内部缓存 (ctx->store->objs)
    │   └── x509_object_idx_cnt() — 二分查找 + 计数同名证书
    │
    └── 未命中 → 调用 lookup 方法 (store->get_cert_by_subject)
        └── 可能从文件系统/LDAP/网络加载
            └── 加载后缓存到 store->objs
```

## 11. check_trust — 信任评估

```c
static int check_trust(X509_STORE_CTX *ctx, int num) {
    // 从链顶向下查找第一个 trusted 证书
    // 检查其 trust 标志是否匹配 ctx->param->trust

    // Trust 类型:
    // X509_TRUST_SSL_CLIENT  — TLS 客户端
    // X509_TRUST_SSL_SERVER  — TLS 服务端
    // X509_TRUST_EMAIL       — S/MIME
    // X509_TRUST_OBJECT_SIGN — 代码签名

    // 返回值:
    // X509_TRUST_TRUSTED   — 信任（链构建成功）
    // X509_TRUST_REJECTED  — 明确拒绝
    // X509_TRUST_UNTRUSTED — 需要继续构建
}
```

## 12. 完整路径构建决策树

```
build_chain():
  │
  ├── 有 untrusted 证书且 TRUSTED_FIRST?
  │   └── search = S_DOUNTRUSTED | S_DOTRUSTED
  │       │
  │       │ 主循环:
  │       ├── [DOTRUSTED] get1_trusted_issuer(chain_top)
  │       │   ├── 命中 → check_trust → TRUSTED? → 返回成功
  │       │   └── 未命中 → 继续
  │       │
  │       ├── [DOUNTRUSTED] find_issuer(sk_untrusted, chain_top)
  │       │   ├── 命中 → push chain, 删除候选, num_untrusted++
  │       │   │          check_dane → 回到循环顶部
  │       │   └── 未命中 (自签/无候选) → 清除 S_DOUNTRUSTED
  │       │                              设 S_DOTRUSTED → 最后一轮
  │       │
  │       └── 循环结束: trust store 也未找到
  │           └── 错误: UNABLE_TO_GET_ISSUER_CERT_LOCALLY
  │
  ├── 有 untrusted 且非 TRUSTED_FIRST?
  │   └── search = S_DOUNTRUSTED
  │       ├── 先只搜索 untrusted，构建尽可能长的链
  │       ├── 到头后开启 S_DOTRUSTED
  │       └── 失败 → 如果 may_alternate:
  │                   开启 S_DOALTERNATE
  │                   逐层剪枝 untrusted 链
  │                   尝试为每层找 trusted issuer
  │
  └── 无 untrusted → search = S_DOTRUSTED
      └── 直接在 trust store 中查找 leaf 的 issuer
```

## 13. 性能分析

| 操作 | 复杂度 | 说明 |
|------|--------|------|
| find_issuer (untrusted) | O(n) | n = peer 发送的中间证书数 (通常 1-3) |
| get1_trusted_issuer | O(log m + k) | m = store 总证书, k = 同名证书数 |
| build_chain 总体 | O(d × (n + log m)) | d = 链深度 (通常 2-4) |
| Alternate chains | O(d² × (n + log m)) | 最坏情况: 每层都尝试 |

## 14. 与 RFC 5280 路径验证的对应

| RFC 5280 步骤 | OpenSSL 实现 |
|---------------|-------------|
| 路径构建 (非标准化) | `build_chain()` — 本文分析的核心 |
| Basic Processing | `internal_verify()` — 签名验证 |
| Validity Period | `ossl_x509_check_cert_time()` |
| Name Chaining | `ossl_x509_likely_issued()` |
| Constraints | `check_name_constraints()` |
| Policy Processing | `check_policy()` |
| Key Usage | `check_extensions()` |

**注**: RFC 5280 不规定路径构建算法，只规定验证规则。OpenSSL 的 Trusted-First + Alternate 是实现选择。

## 15. 关键标志对行为的影响

| 标志 | 效果 |
|------|------|
| `X509_V_FLAG_TRUSTED_FIRST` (默认开) | 同时搜索 trust store + untrusted |
| `X509_V_FLAG_NO_ALT_CHAINS` | 禁用替代链回溯 |
| `X509_V_FLAG_PARTIAL_CHAIN` | 允许中间 CA 作为信任锚 (不需要到根) |
| `X509_V_FLAG_X509_STRICT` | 严格检查各种扩展 |
