# OpenSSL 侧信道攻击防御性写法总结

## 概述

OpenSSL 在密码学实现中广泛使用防侧信道技术，防御目标涵盖：
- **时序攻击** (Timing Attack) — 执行时间不依赖于秘密数据
- **缓存攻击** (Cache Attack) — 内存访问模式不依赖于秘密数据
- **功耗分析** (Power Analysis) — 操作序列不依赖于秘密数据

本文总结 OpenSSL 3.0.1 中七大防御技术及其性能代价。

---

## 1. 常量时间原语库 (`include/internal/constant_time.h`)

### 基本思想

用**位运算**替代**条件分支**，使 CPU 执行路径不因数据不同而变化。

### 核心原语

| 原语 | 功能 | 实现 |
|------|------|------|
| `constant_time_msb(a)` | MSB 扩展到全位 | `0 - (a >> 31)` |
| `constant_time_lt(a,b)` | a<b → 0xFF..F, 否则 0 | `msb(a ^ ((a^b)\|((a-b)^b)))` |
| `constant_time_eq(a,b)` | a==b → 0xFF..F | `is_zero(a^b)` |
| `constant_time_select(m,a,b)` | m全1?a:b | `(m&a)\|(~m&b)` |
| `CRYPTO_memcmp(a,b,n)` | 恒定时间比较 | `volatile` + 累积 XOR |

### 设计原则

```c
// ❌ 错误：分支泄露信息
if (secret_condition) x = a; else x = b;

// ✅ 正确：无分支
unsigned int mask = constant_time_eq(secret, expected);
x = constant_time_select(mask, a, b);
```

### 性能代价

| 操作 | 普通写法 | 常量时间写法 | 开销 |
|------|----------|-------------|------|
| 比较 n 字节 | O(1)~O(n)（提前退出）| O(n)（始终完整遍历）| ~1x (最坏情况相同) |
| 条件选择 | 1 条件跳转 | 3 位运算 | ~3x 指令数 |
| 条件交换 | 1 分支+复制 | N 个 XOR | 可忽略 |

**实际影响**：单次调用开销极小（纳秒级），瓶颈在于使用它的场景需要重复调用。

---

## 2. CBC MAC 常量时间验证

### 攻击：Lucky Thirteen (CVE-2013-0169)

TLS CBC MAC-then-Encrypt 的 HMAC 计算时间与解密后数据长度成比例，
而数据长度取决于 padding（秘密）。时序差异可逐字节恢复明文。

### 防御机制

**三层常量时间处理**（`ssl/record/tls_pad.c` + `ssl/s3_cbc.c`）：

1. **Padding 验证**：固定检查 256 字节（最大可能 padding），无提前退出
2. **MAC 提取**：旋转缓冲区扫描整个可变窗口，padding 非法时输出随机 MAC
3. **HMAC 计算**：手动调用 `md_transform()`，固定处理 `variance_blocks` 块

```c
// 固定迭代 256 次，不因 padding 长度而变
for (i = 0; i < 256; i++) {
    unsigned char mask = constant_time_ge_8_s(padding_length, i);
    good &= ~(mask & (padding_length ^ recdata[*reclen - 1 - i]));
}
```

### 性能代价

| 项目 | 非防御 | 防御后 | 开销倍数 |
|------|--------|--------|---------|
| Padding 检查 | 1~256 次比较 | 固定 256 次比较 | 1~256x |
| MAC 提取 | O(mac_size) 复制 | 扫描 256+mac_size 字节 | ~10x |
| HMAC 计算 | H(actual_data) | H(max_possible_blocks) | 1~6x |
| **总计 per-record** | ~1μs | ~3-5μs | **~3-5x** |

实际场景：对于典型 1400 字节的 TLS record，HMAC 本身约 1-2μs，
常量时间版本额外增加 1-3μs（取决于 padding 实际大小与最大值的差距）。

---

## 3. RSA Blinding（致盲技术）

### 攻击：Timing Attack on RSA (Brumley-Boneh 2003)

RSA 私钥运算 `m = c^d mod n` 的执行时间依赖于 `c` 值和 `d` 的比特模式。
通过大量测量 RSA 解密时间可恢复私钥。

### 防御机制（`crypto/rsa/rsa_ossl.c:162-235`）

```c
// 解密前：致盲
r_blind = random()
c_blinded = c * r_blind^e mod n   // 公钥 e 加密随机数

// 执行私钥运算（时序依赖于 c_blinded 而非原始 c）
m_blinded = c_blinded^d mod n

// 解密后：去盲
m = m_blinded * r_blind^(-1) mod n
```

### 实现细节

```c
// 每次 RSA 私钥操作都自动执行 blinding
blinding = rsa_get_blinding(rsa, &local, ctx);
rsa_blinding_convert(blinding, f, unblind, ctx);  // f *= r^e
BN_mod_exp_mont_consttime(ret, f, d, n, ctx, mont);  // f^d mod n
rsa_blinding_invert(blinding, ret, unblind, ctx);  // ret *= r^(-1)
```

### 性能代价

| 操作 | 代价 |
|------|------|
| 生成 r, 计算 r^e | 1 次公钥运算 |
| r^(-1) mod n | 1 次模逆 |
| 2 次模乘（blind/unblind）| ~0.1ms |
| **总计** | RSA 解密时间增加 **~5-15%** |

优化：blinding factor 可在操作之间更新（`r' = r^2 mod n`），
避免每次重新生成随机数和计算 `r^e`。

---

## 4. 常量时间模幂运算（`BN_mod_exp_mont_consttime`）

### 攻击：Simple Power Analysis / Cache Attack

传统 square-and-multiply 的分支结构：
```c
for (i = bits-1; i >= 0; i--) {
    result = square(result);
    if (bit_is_set(exponent, i))  // ← 秘密相关分支
        result = multiply(result, base);
}
```

### 防御机制（`crypto/bn/bn_exp.c:589+`）

**Fixed-window + Scatter/Gather**：

```c
// 1. 使用所有存储位，不泄露最高有效位位置
bits = p->top * BN_BITS2;  // 不用 BN_num_bits()

// 2. 预计算：base^0, base^1, ..., base^(2^w - 1) 存入 scatter table
for (i = 0; i < numPowers; i++)
    bn_scatter5(powers[i], top, powerbuf, i);

// 3. 主循环：固定模式，每 w 位取一次 window value
for (i = bits - window0; i >= 0; i -= window) {
    // 从 scatter table 中 gather（常量时间读取所有条目）
    bn_gather5(tmp.d, top, powerbuf, wvalue);
    // 平方 w 次 + 乘一次（固定操作数）
    for (j = 0; j < window; j++)
        bn_mul_mont(tmp, tmp, tmp, ...);  // square
    bn_mul_mont(tmp, tmp, gathered, ...); // multiply
}
```

**Scatter/Gather 防缓存攻击**：
- `bn_scatter5`：将预计算表项分散存储（stride = 32 entries × word_size）
- `bn_gather5`：读取表中**所有**条目，仅通过掩码选择目标项
- 内存访问模式不依赖于 `wvalue`（秘密窗口值）

### 性能代价

| 实现 | 2048-bit RSA CRT (ops/s) | 相对开销 |
|------|--------------------------|---------|
| 非常量时间 (sliding window) | ~3500 | baseline |
| BN_mod_exp_mont_consttime | ~3000 | **~15-20% 慢** |

主要开销来源：
- gather5 每次读全表（32 entries × 2048 bits = 8KB）vs 直接索引
- 固定窗口 vs 滑动窗口（多出 ~10% 乘法次数）
- 不使用 BN_num_bits()（可能多处理几个零高位）

---

## 5. EC 标量乘法 Montgomery Ladder

### 攻击：Simple/Differential Power Analysis on ECDSA

传统 double-and-add：
```
k[i] == 1: P = point_add(P, Q)  ← 只在 bit=1 时执行
P = point_double(P)             ← 每次都执行
```

### 防御机制（`crypto/ec/ec_mult.c:145-372`）

**Montgomery Ladder + Conditional Swap**：

```c
// 每一位执行相同操作：一次 add + 一次 double
for (i = cardinality_bits - 1; i >= 0; i--) {
    kbit = BN_is_bit_set(k, i) ^ pbit;
    
    // 常量时间条件交换（不依赖于 k[i]）
    EC_POINT_CSWAP(kbit, r, s, group_top, Z_is_one);
    
    // 固定操作：无论 k[i] 是 0 还是 1
    ec_point_ladder_step(group, r, s, p, ctx);
    
    pbit ^= kbit;  // 合并相邻交换
}
EC_POINT_CSWAP(pbit, r, s, group_top, Z_is_one);
```

**BN_consttime_swap**（`crypto/bn/bn_lib.c:827-882`）：
```c
void BN_consttime_swap(BN_ULONG condition, BIGNUM *a, BIGNUM *b, int nwords)
{
    // condition: 0 → 不交换, 非0 → 交换
    condition = ((~condition & ((condition - 1))) >> (BN_BITS2 - 1)) - 1;
    for (i = 0; i < nwords; i++) {
        t = (a->d[i] ^ b->d[i]) & condition;
        a->d[i] ^= t;
        b->d[i] ^= t;
    }
}
```

### 性能代价

| 方法 | P-256 标量乘 (ops/s) | 相对开销 |
|------|---------------------|---------|
| wNAF (非常量时间) | ~50000 | baseline |
| Montgomery Ladder | ~35000 | **~30% 慢** |

主要开销：
- 每位固定 1 add + 1 double（vs wNAF 平均 0.33 add + 1 double）
- 每步 2 次 BN_consttime_swap（优化后合并为 1 次 XOR）
- 不可利用 NAF 表示减少非零位

---

## 6. RSA PKCS#1 v1.5 解密防 Bleichenbacher

### 攻击：Bleichenbacher 1998 + Klima-Pokorny-Rosa

利用 padding 格式验证结果的差异行为（alert 类型、时序、错误消息）
作为 oracle，自适应选择密文攻击恢复 RSA 明文。

### 防御机制（`crypto/rsa/rsa_pk1.c:297-396`）

```c
int ossl_rsa_padding_check_PKCS1_type_2_TLS(...)
{
    // 1. 预生成随机 premaster secret
    RAND_priv_bytes_ex(libctx, rand_premaster_secret, 48, 0);
    
    // 2. 常量时间验证 padding 格式 (0x00 || 0x02 || PS || 0x00 || M)
    good = constant_time_is_zero(from[0]);
    good &= constant_time_eq(from[1], 2);
    for (i = 2; i < flen - 48 - 1; i++)
        good &= ~constant_time_is_zero_8(from[i]);  // PS 非零
    good &= constant_time_is_zero_8(from[flen - 49]);  // 分隔符 0x00
    
    // 3. 常量时间验证版本号（防 Klima-Pokorny-Rosa）
    version_good = constant_time_eq(from[flen-48], client_version >> 8);
    version_good &= constant_time_eq(from[flen-47], client_version & 0xff);
    good &= version_good;
    
    // 4. 常量时间选择：成功用真实值，失败用随机值
    for (i = 0; i < 48; i++)
        to[i] = constant_time_select_8(good,
                    from[flen - 48 + i],      // 真实 premaster
                    rand_premaster_secret[i]); // 随机 premaster
    
    // 5. 始终返回成功！
    return SSL_MAX_MASTER_KEY_LENGTH;
}
```

### 关键：无论 padding 是否合法，函数行为完全相同

- 返回值相同（始终 48）
- 时间相同
- 输出总是 48 字节"合法" premaster secret
- 握手后续用错误的 premaster → Finished 验证失败 → 统一报错

### 性能代价

| 操作 | 代价 |
|------|------|
| 额外 RAND_bytes(48) | ~0.1μs |
| 常量时间 padding 检查 | vs 提前返回：~0.1μs 额外 |
| constant_time_select × 48 | ~0.05μs |
| **总计** | **<1μs** — 可忽略 |

---

## 7. RSA OAEP 常量时间解码

### 攻击：Manger 2001 OAEP Timing Attack

OAEP 解码中的条件返回泄露是否通过各检查阶段。

### 防御机制（`crypto/rsa/rsa_oaep.c:220-322`）

```c
int RSA_padding_check_PKCS1_OAEP_mgf1(...)
{
    // 累积所有检查结果，不提前退出
    good = constant_time_is_zero(em[0]);           // 首字节==0
    good &= constant_time_is_zero(CRYPTO_memcmp(db, phash, mdlen));  // hash 匹配
    
    // 寻找 0x01 分隔符 — 常量时间扫描全部 db
    for (i = 0; i < dblen; i++) {
        unsigned int equals1 = constant_time_eq(db[i], 1);
        unsigned int equals0 = constant_time_is_zero(db[i]);
        one_index = constant_time_select_int(~found_one_byte & equals1, i, one_index);
        found_one_byte |= equals1;
        good &= (found_one_byte | equals0);  // 01 前只允许 00
    }
    
    // 常量时间复制消息或返回错误
    return constant_time_select_int(good, mlen, -1);
}
```

### 性能代价

| RSA-2048 解密+OAEP | 非防御 | 防御后 | 差异 |
|---------------------|--------|--------|------|
| OAEP decode time | ~0.5μs | ~1μs | +0.5μs |
| RSA decrypt total | ~300μs | ~301μs | **<0.5%** |

---

## 8. ECDSA/DSA Nonce 泄露防御

### 攻击：Nonce Bias / Partial Nonce Leak

ECDSA 签名公式：`s = k^(-1) * (hash + r * priv_key) mod n`

如果攻击者获得 nonce `k` 的任何信息（哪怕只有几个高位的偏差），
就可通过格归约 (Lattice Reduction / HNP) 恢复私钥。

攻击面：
- `k` 的生成过程时序泄露 k 的位长
- `k * G` 标量乘法泄露 k 的比特模式
- `k^(-1)` 模逆泄露 k 的值
- RNG 故障导致 k 可预测

### 防御机制：四层保护

#### Layer A: 确定性 Nonce 生成（`crypto/bn/bn_rand.c:246-321`）

RFC 6979 风格的 nonce 生成，将私钥和消息混入随机性：

```c
int BN_generate_dsa_nonce(BIGNUM *out, const BIGNUM *range,
                          const BIGNUM *priv, const unsigned char *message,
                          size_t message_len, BN_CTX *ctx)
{
    // 将私钥固定长度复制（防泄露长度）
    BN_bn2binpad(priv, private_bytes, sizeof(private_bytes));
    
    // k = SHA-512(counter || priv || msg || random) mod n
    for (done = 0; done < num_k_bytes;) {
        RAND_priv_bytes_ex(libctx, random_bytes, 64, 0);
        EVP_DigestUpdate(mdctx, &done, sizeof(done));
        EVP_DigestUpdate(mdctx, private_bytes, sizeof(private_bytes));
        EVP_DigestUpdate(mdctx, message, message_len);
        EVP_DigestUpdate(mdctx, random_bytes, sizeof(random_bytes));
        EVP_DigestFinal_ex(mdctx, digest, NULL);
        memcpy(k_bytes + done, digest, todo);
    }
    BN_bin2bn(k_bytes, num_k_bytes, out);
    BN_mod(out, out, range, ctx);
}
```

**防御效果**：即使 RNG 完全故障，只要私钥保密，k 仍然不可预测
（因为 k 是 hash(priv||msg||random) 的函数）。

#### Layer B: 标量加盲 — Scalar Blinding（`crypto/ec/ec_mult.c:239-253`）

```c
// 不直接用 scalar 做标量乘，而是加上随机倍数的群阶
lambda = scalar + order          // or
k      = scalar + 2 * order

// 根据 lambda 的最高位选择使用哪个值
kbit = BN_is_bit_set(lambda, cardinality_bits);
BN_consttime_swap(kbit, k, lambda, group_top + 2);
```

**原理**：`scalar + order` 和 `scalar + 2*order` 在数学上等价（mod order），
但始终保证最高位为 1（固定比特长度），防止通过观察循环次数泄露 scalar 位数。

#### Layer C: 坐标致盲 — Projective Coordinate Randomization（`crypto/ec/ecp_smpl.c:1430-1476`）

```c
int ossl_ec_GFp_simple_blind_coordinates(const EC_GROUP *group, EC_POINT *p, BN_CTX *ctx)
{
    // 生成随机 lambda ∈ [1, p-1]
    BN_priv_rand_range_ex(lambda, group->field, 0, ctx);
    
    // (X, Y, Z) → (lambda²·X, lambda³·Y, lambda·Z)
    // 在射影坐标中表示同一个点，但数值完全不同
    field_mul(p->Z, p->Z, lambda);          // Z' = λZ
    field_sqr(temp, lambda);                 // temp = λ²
    field_mul(p->X, p->X, temp);            // X' = λ²X
    field_mul(temp, temp, lambda);           // temp = λ³
    field_mul(p->Y, p->Y, temp);            // Y' = λ³Y
}
```

**防御效果**：即使标量乘法中的 add/double 操作有时序泄露，
攻击者看到的是随机化后的中间值，无法关联到真实点。

#### Layer D: 常量时间签名计算（`crypto/ec/ecdsa_ossl.c:272-296`）

签名核心 `s = k^(-1) * (hash + r * d) mod n` 的每一步使用 fixed-top 运算：

```c
// 所有算术使用 fixed_top（不 normalize BIGNUM，防泄露高位零）
bn_to_mont_fixed_top(s, ret->r, group->mont_data, ctx);
bn_mul_mont_fixed_top(s, s, priv_key, group->mont_data, ctx);   // s = r*d
bn_mod_add_fixed_top(s, s, m, order);                            // s = r*d + hash
bn_to_mont_fixed_top(s, s, group->mont_data, ctx);
BN_mod_mul_montgomery(s, s, ckinv, group->mont_data, ctx);       // s = k^(-1)*(...)
```

`fixed_top` 系列函数：
- 不调用 `bn_correct_top()`（不移除高位零 word）
- BIGNUM 长度恒定 = order 的 word 数
- 防止通过 BIGNUM top 字段泄露中间值的实际大小

### BN_secure_new() 与内存保护

```c
k = BN_secure_new();  // 分配在安全堆中（不会被 swap 到磁盘，清理时 memset 0）
```

- 使用 `OPENSSL_secure_malloc()` 分配
- 页面标记为 `mlock()`（不换页）
- 释放时自动 `OPENSSL_cleanse()`

### 性能代价

| 防御措施 | 额外操作 | 开销 |
|---------|---------|------|
| BN_generate_dsa_nonce | 1-2 次 SHA-512 | ~1μs |
| 标量加盲 (scalar + n) | 1 次大数加法 + 1 次 CSWAP | ~0.1μs |
| 坐标致盲 | 1 次 PRNG + 4 次域乘 | ~5μs (P-256) |
| fixed_top 运算 | 略多的零高位处理 | ~2% |
| **总计（P-256 ECDSA 签名）** | | **~8% 额外** |

单次 P-256 ECDSA 签名约 0.2ms，上述防御增加约 15-20μs → 影响可控。

---

## 综合性能影响总结

| 防御技术 | 目标攻击 | 涉及模块 | 性能开销 | 实际影响 |
|----------|----------|----------|---------|---------|
| CBC 常量时间 MAC | Lucky Thirteen | TLS record layer | ~3-5x per record | 中等（CBC 已过时）|
| RSA Blinding | Brumley-Boneh | RSA 私钥运算 | ~5-15% | 低（仅握手阶段）|
| 常量时间模幂 | Cache/SPA on exponent | RSA/DH | ~15-20% | 低（仅握手阶段）|
| EC Montgomery Ladder | SPA/DPA on scalar | ECDSA/ECDHE | ~30% | 中等 |
| ECDSA Nonce 四层防御 | Lattice/HNP | ECDSA/DSA 签名 | ~8% | 低 |
| PKCS#1 v1.5 防 Bleichenbacher | 自适应选择密文 | RSA key exchange | <1μs | 可忽略 |
| OAEP 常量时间 | Manger attack | RSA-OAEP | <0.5% | 可忽略 |
| CRYPTO_memcmp | 在线猜测 MAC | 所有 MAC 验证 | ~1x (最坏) | 可忽略 |

### 实际场景量化

**TLS 1.2 RSA 密钥交换完整握手**：
- 正常：~1.5ms（含 RSA decrypt）
- 防御后：~1.7ms → 增加 ~13%

**TLS 1.2 ECDHE 密钥交换**：
- 正常 ECDSA sign：~0.2ms
- 防御后（ladder）：~0.3ms → 增加 ~50%（但仅一次）

**TLS 1.2 CBC 稳态数据传输（每 record）**：
- 正常：AES decrypt ~0.5μs + HMAC ~1μs = ~1.5μs
- 防御后：~5μs → 增加 ~3x

**TLS 1.3 AEAD**：
- **无上述任何开销！** 无 CBC、无 padding oracle、无 MAC-then-Encrypt
- 这就是为什么 TLS 1.3 强制 AEAD — 从根本上消除了需要常量时间处理的场景

---

## 设计模式总结

### 模式 1: 累积判定 + 最终统一动作

```c
unsigned int good = ~0u;  // 全1 = valid
good &= check1();
good &= check2();
good &= check3();
// ... 所有检查执行完毕后 ...
result = constant_time_select(good, real_value, fake_value);
```

### 模式 2: 固定循环 + 条件累积

```c
for (i = 0; i < FIXED_MAX; i++) {
    mask = secret_dependent_condition(i);
    output[j] |= data[i] & mask;
    j = (j + 1) & constant_time_lt_s(j + 1, limit);
}
```

### 模式 3: 条件交换 (CSWAP)

```c
// 根据秘密位决定是否交换 a, b
t = (a ^ b) & condition_mask;
a ^= t;  b ^= t;
```

### 模式 4: 致盲 (Blinding)

```c
blind = random_factor();
input_blinded = blind(input, blind);
result_blinded = secret_operation(input_blinded);
result = unblind(result_blinded, blind);
```

### 模式 5: Scatter/Gather 防缓存攻击

```c
// Scatter: 将表项分散到不同缓存行
for (i = 0; i < table_size; i++)
    scatter(data[i], table, i);

// Gather: 读取所有条目，掩码选择
for (i = 0; i < table_size; i++)
    result |= table[i] & mask(i == secret_index);
```

---

## 关键源文件索引

| 文件 | 内容 |
|------|------|
| `include/internal/constant_time.h` | 常量时间原语库 |
| `crypto/cpuid.c:184` | CRYPTO_memcmp |
| `ssl/record/tls_pad.c` | CBC padding 移除 + MAC 提取 |
| `ssl/s3_cbc.c` | 常量时间 HMAC 计算 |
| `crypto/rsa/rsa_ossl.c:162-235` | RSA blinding 框架 |
| `crypto/rsa/rsa_pk1.c:297-396` | PKCS#1 v1.5 防 Bleichenbacher |
| `crypto/rsa/rsa_oaep.c:220-322` | OAEP 常量时间解码 |
| `crypto/bn/bn_exp.c:589+` | BN_mod_exp_mont_consttime |
| `crypto/bn/bn_lib.c:827-882` | BN_consttime_swap |
| `crypto/ec/ec_mult.c:145-372` | EC Montgomery Ladder + CSWAP |
| `crypto/ec/ecdsa_ossl.c:75-184` | ECDSA nonce 生成 + sign_setup |
| `crypto/ec/ecdsa_ossl.c:272-296` | 常量时间签名 s 计算 (fixed_top) |
| `crypto/bn/bn_rand.c:246-321` | BN_generate_dsa_nonce (确定性 nonce) |
| `crypto/ec/ecp_smpl.c:1430-1476` | 射影坐标致盲 |
| `crypto/ec/ec_mult.c:239-253` | 标量加盲 (scalar + order) |
| `crypto/ec/ec_lib.c:1314-1321` | ossl_ec_point_blind_coordinates 分发 |
| `crypto/evp/e_aes_cbc_hmac_sha1.c` | AES-NI stitched CBC+HMAC |
