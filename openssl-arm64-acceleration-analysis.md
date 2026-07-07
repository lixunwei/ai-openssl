# OpenSSL ARM64 硬件加速分析

## 1. CPU 能力检测系统

### 核心文件
- `crypto/armcap.c` — 运行时能力检测
- `crypto/arm_arch.h` — 标志位定义

### 全局变量
```c
unsigned int OPENSSL_armcap_P;   // 运行时能力位掩码
unsigned int OPENSSL_armv8_rsa_neonized;  // 特定 CPU 的 RSA NEON 优化
```

### 能力标志位 (arm_arch.h)
```c
ARMV7_NEON      (1<<0)  // NEON/ASIMD 向量指令
ARMV7_TICK      (1<<1)  // 性能计数器
ARMV8_AES       (1<<2)  // AES 加密扩展 (AESE/AESD/AESMC/AESIMC)
ARMV8_SHA1      (1<<3)  // SHA-1 加密扩展
ARMV8_SHA256    (1<<4)  // SHA-256 加密扩展
ARMV8_PMULL     (1<<5)  // 多项式乘法 (PMULL/PMULL2, 用于 GCM)
ARMV8_SHA512    (1<<6)  // SHA-512 加密扩展 (ARMv8.2, AArch64 only)
ARMV8_CPUID     (1<<7)  // CPUID 系统寄存器可访问
```

### 检测优先级
1. **环境变量覆盖**: `OPENSSL_armcap` 可强制设置能力位（用于测试/调试）
2. **getauxval(AT_HWCAP)**: Linux/Android/FreeBSD (glibc ≥ 2.16)
   - 检查 `HWCAP_NEON`, `HWCAP_CE_AES`, `HWCAP_CE_SHA1`, `HWCAP_CE_SHA256`, `HWCAP_CE_PMULL`, `HWCAP_CE_SHA512`
3. **SIGILL 探测 (fallback)**: 执行指令，捕获非法指令信号
   - `_armv8_aes_probe()`, `_armv8_sha1_probe()`, `_armv8_sha256_probe()`, `_armv8_sha512_probe()`, `_armv8_pmull_probe()`, `_armv7_neon_probe()`

### 特殊 CPU 检测
通过 `MIDR_EL1` 寄存器解析 CPU 型号：
- **Cortex-A72 / Neoverse-N1**: 启用 `OPENSSL_armv8_rsa_neonized=1`（RSA NEON 加速）

---

## 2. AES 加速

### 2.1 ARMv8 Crypto Extension (aesv8-armx.pl)
- **文件**: `crypto/aes/asm/aesv8-armx.pl` (3,674 行)
- **条件**: `ARMV8_AES` 标志位
- **关键指令**: `AESE`, `AESD`, `AESMC`, `AESIMC`
- **支持模式**: CBC、CTR、ECB、XTS
- **优化**: 多轮交错流水线 (3-5x unroll)
- **性能**: 1.20–2.39 cycles/byte (CBC encrypt)

### 平台宏映射 (aes_platform.h)
```c
#define HWAES_CAPABLE      (OPENSSL_armcap_P & ARMV8_AES)
#define HWAES_set_encrypt_key  aes_v8_set_encrypt_key
#define HWAES_encrypt          aes_v8_encrypt
#define HWAES_decrypt          aes_v8_decrypt
#define HWAES_cbc_encrypt      aes_v8_cbc_encrypt
#define HWAES_ecb_encrypt      aes_v8_ecb_encrypt
#define HWAES_ctr32_encrypt_blocks  aes_v8_ctr32_encrypt_blocks
#define HWAES_xts_encrypt      aes_v8_xts_encrypt
#define HWAES_xts_decrypt      aes_v8_xts_decrypt
```

### 2.2 NEON Bit-Slice AES (vpaes-armv8.pl)
- **文件**: `crypto/aes/asm/vpaes-armv8.pl`
- **条件**: `ARMV7_NEON` 标志位 (无需 crypto extension)
- **用途**: 没有 AES crypto extension 的 CPU (如某些 Cortex-A53 变体)
- **方法**: 向量置换表 (Vector Permutation) 实现常量时间 AES
- **性能**: 17.5–45.9 cycles/byte (远慢于硬件指令)

### 选择逻辑
```
if (HWAES_CAPABLE)      → aes_v8_*   (最快, crypto extension)
else if (BSAES_CAPABLE) → bsaes_*    (NEON bit-slice)
else if (VPAES_CAPABLE) → vpaes_*    (NEON vector permutation)
else                    → 纯 C 实现
```

---

## 3. SHA 哈希加速

### 3.1 SHA-1 (sha1-armv8.pl)
- **文件**: `crypto/sha/asm/sha1-armv8.pl` (358 行)
- **条件**: `ARMV8_SHA1`
- **关键指令**:
  - `SHA1C` — Choose 运算
  - `SHA1P` — Parity 运算
  - `SHA1M` — Majority 运算
  - `SHA1H` — Hash 状态更新
  - `SHA1SU0`/`SHA1SU1` — 消息调度
- **性能**: 2.05–2.64 cycles/byte (hardware) vs 3.97–8.80 cycles/byte (software)

### 3.2 SHA-256 (sha512-armv8.pl)
- **文件**: `crypto/sha/asm/sha512-armv8.pl` (889 行，同时处理 SHA-256 和 SHA-512)
- **条件**: `ARMV8_SHA256`
- **关键指令**:
  - `SHA256H`/`SHA256H2` — 哈希更新
  - `SHA256SU0`/`SHA256SU1` — 消息调度
- **性能**: 1.92–2.38 cycles/byte (hardware)

### 3.3 SHA-512 (sha512-armv8.pl)
- **条件**: `ARMV8_SHA512` (需要 ARMv8.2, **仅 AArch64**)
- **关键指令**:
  - `SHA512H`/`SHA512H2` — 512-bit 哈希更新
  - `SHA512SU0`/`SHA512SU1` — 消息调度
- **性能**: 6.70–12.8 cycles/byte

### 3.4 SHA-3/Keccak (keccak1600-armv8.pl)
- **文件**: `crypto/sha/asm/keccak1600-armv8.pl`
- **条件**: 无特殊标志 (使用通用 AArch64 标量 + 可选 NEON)
- **优化**: 状态交织到 64-bit 寄存器中

---

## 4. GCM (GHASH + AES-CTR) 加速

### 4.1 GHASH — PMULL (ghashv8-armx.pl)
- **文件**: `crypto/modes/asm/ghashv8-armx.pl`
- **条件**: `ARMV8_PMULL`
- **关键指令**: `PMULL`/`PMULL2` — GF(2^128) 多项式乘法
- **性能**: 0.51–1.05 cycles/byte (64-bit PMULL)
- **导出函数**: `gcm_gmult_v8()`, `gcm_ghash_v8()`

### gcm128.c 中的分发逻辑 (L770-773):
```c
if (OPENSSL_armcap_P & ARMV8_PMULL) {
    ctx->gmult = gcm_gmult_v8;
    ctx->ghash = gcm_ghash_v8;
}
```

### 4.2 AES-GCM 融合实现 (aes-gcm-armv8_64.pl)
- **文件**: `crypto/modes/asm/aes-gcm-armv8_64.pl` (5,722 行)
- **条件**: `ARMV8_AES` + `ARMV8_PMULL` (两者都需要)
- **核心优化**: AES-CTR 和 GHASH 在同一流水线中交错执行
- **实现**: 4-block 并行处理 + 模归约
- **检测宏**:
```c
#define AES_GCM_ASM(gctx)  ((gctx)->ctr==aes_v8_ctr32_encrypt_blocks && \
                             (gctx)->gcm.ghash==gcm_ghash_v8)
```

---

## 5. 流密码与 MAC

### 5.1 ChaCha20 (chacha-armv8.pl)
- **文件**: `crypto/chacha/asm/chacha-armv8.pl`
- **条件**: `ARMV7_NEON` (仅需 NEON, 无专用指令)
- **优化策略**:
  - 通用: 4x NEON + 1x IALU 并行
  - ThunderX2: 6x NEON + 2x IALU (+37%)
- **性能**: 1.60–8.90 cycles/byte

### 5.2 Poly1305 (poly1305-armv8.pl)
- **文件**: `crypto/poly1305/asm/poly1305-armv8.pl`
- **条件**: `ARMV7_NEON`
- **优化**: NEON 向量化乘法累加
- **性能**: 0.72–2.27 cycles/byte (NEON vs IALU)

---

## 6. 椭圆曲线与 RSA

### 6.1 P-256 (ecp_nistz256-armv8.pl)
- **文件**: `crypto/ec/asm/ecp_nistz256-armv8.pl` (~46KB)
- **优化**: AArch64 64-bit 标量运算 (利用宽寄存器)
- **性能**: 相比 C 实现 +190–400% (ECDSA sign 可达 5x)
- **操作**: 点乘、模加减乘、蒙哥马利归约

### 6.2 Montgomery 乘法 (armv8-mont.pl)
- **文件**: `crypto/bn/asm/armv8-mont.pl`
- **优化**: AArch64 64-bit 乘累加
- **性能**: RSA sign +20–30%
- **特殊**: 专用 squaring 程序；特定 CPU 启用 NEON 辅助 (`OPENSSL_armv8_rsa_neonized`)

---

## 7. 未实现的 ARM 加速

| 功能 | 状态 | 原因 |
|------|------|------|
| **CRC32 (ARMv8)** | ❌ 未使用 | OpenSSL 不需要 CRC32 (非密码学操作) |
| **SM3/SM4 (ARMv8.4)** | ❌ 未使用 | 通过 C/通用汇编实现 |
| **SVE/SVE2** | ❌ 未使用 | 尚未有 SVE 优化的密码学实现 |
| **RNG (RNDR)** | 部分 | 通过 `crypto/rand/rand_cpu_x86.c` 风格的代码 (如有) |

---

## 8. 总结表

| 算法 | 汇编文件 | 加速类型 | Crypto Ext | NEON | 条件标志 |
|------|----------|----------|:----------:|:----:|----------|
| AES (ECB/CBC/CTR/XTS) | aesv8-armx.pl | 硬件 AES | ✓ | - | ARMV8_AES |
| AES (fallback) | vpaes-armv8.pl | 向量置换 | - | ✓ | ARMV7_NEON |
| SHA-1 | sha1-armv8.pl | 硬件 SHA | ✓ | - | ARMV8_SHA1 |
| SHA-256 | sha512-armv8.pl | 硬件 SHA | ✓ | - | ARMV8_SHA256 |
| SHA-512 | sha512-armv8.pl | 硬件 SHA | ✓ | - | ARMV8_SHA512 |
| GHASH | ghashv8-armx.pl | PMULL | ✓ | fallback | ARMV8_PMULL |
| AES-GCM (融合) | aes-gcm-armv8_64.pl | AES+PMULL | ✓ | - | ARMV8_AES+PMULL |
| ChaCha20 | chacha-armv8.pl | NEON 向量 | - | ✓ | ARMV7_NEON |
| Poly1305 | poly1305-armv8.pl | NEON 向量 | - | ✓ | ARMV7_NEON |
| P-256 ECC | ecp_nistz256-armv8.pl | 64-bit 标量 | - | - | (always) |
| Montgomery Mul | armv8-mont.pl | 64-bit 标量 | - | opt | (always) |
| Keccak/SHA-3 | keccak1600-armv8.pl | 标量/NEON | - | opt | (always) |

---

## 9. 代码路径选择流程

```
应用调用 EVP_EncryptInit(ctx, EVP_aes_256_gcm(), ...)
  → EVP_CIPHER_fetch("AES-256-GCM")
    → 从 default provider 获取实现
      → cipher_aes_gcm.c: 初始化 GCM 上下文
        → CRYPTO_gcm128_init(): 检测 GHASH 加速
          → if (ARMV8_PMULL) → gcm_ghash_v8 / gcm_gmult_v8
        → key setup: if (HWAES_CAPABLE) → aes_v8_set_encrypt_key
  → EVP_EncryptUpdate(ctx, out, &outl, in, inl)
    → cipher_generic_stream_update
      → if AES_GCM_ASM(gctx)  [ARMV8_AES + ARMV8_PMULL]
        → aes_v8_ctr32_encrypt_blocks (融合 AES-CTR)
        → gcm_ghash_v8 (融合 GHASH)
      → else: 逐块 AES + GHASH 分离计算
```
