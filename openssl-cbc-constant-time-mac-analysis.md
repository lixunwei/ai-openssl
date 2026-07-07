# CBC 常量时间 MAC 验证实现细节

## 背景：Lucky Thirteen 攻击

TLS CBC 模式使用 MAC-then-Encrypt (MtE) 结构：
```
plaintext → HMAC(plaintext) → Pad → AES-CBC encrypt
```

接收端解密后必须：
1. 移除 padding
2. 提取 MAC
3. 重新计算 MAC 并比较

**问题**：padding 长度隐藏在密文中，不同 padding 长度导致不同数量的 hash 块需要
计算，产生时序差异 → Lucky Thirteen (CVE-2013-0169) 利用此时序差异逐字节恢复明文。

**防御目标**：无论 padding 是否合法、MAC 是否匹配，处理时间必须恒定。

## 三层防御架构

```
┌─────────────────────────────────────────────────────┐
│ Layer 1: tls1_cbc_remove_padding_and_mac()         │ ← padding 验证 + MAC 提取
│          (ssl/record/tls_pad.c)                     │    常量时间
├─────────────────────────────────────────────────────┤
│ Layer 2: ssl3_cbc_digest_record()                  │ ← HMAC 计算
│          (ssl/s3_cbc.c)                            │    常量时间
├─────────────────────────────────────────────────────┤
│ Layer 3: CRYPTO_memcmp()                           │ ← MAC 比较
│          (crypto/cpuid.c)                          │    常量时间
└─────────────────────────────────────────────────────┘
```

## Layer 1: Padding 移除与 MAC 提取

### TLS Padding 格式

```
[data] [MAC] [padding_byte × (padding_length+1)]
                     └── 每个字节的值 = padding_length
例：padding_length=3 → [data][MAC][03][03][03][03]
```

### 常量时间 Padding 验证（`tls_pad.c:113-178`）

```c
int tls1_cbc_remove_padding_and_mac(size_t *reclen, ...)
{
    size_t good = -1;  // 全1 = valid
    
    padding_length = recdata[*reclen - 1];  // 最后一字节
    
    // 检查记录是否足够长（常量时间）
    good = constant_time_ge_s(*reclen, overhead + padding_length);
    
    // 验证所有 padding 字节 — 固定检查 256 字节（最大可能）
    to_check = 256;
    if (to_check > *reclen)
        to_check = *reclen;
    
    for (i = 0; i < to_check; i++) {
        unsigned char mask = constant_time_ge_8_s(padding_length, i);
        unsigned char b = recdata[*reclen - 1 - i];
        // 如果 i < padding_length+1，则 b 应等于 padding_length
        good &= ~(mask & (padding_length ^ b));
    }
    
    good = constant_time_eq_s(0xff, good & 0xff);
    *reclen -= good & (padding_length + 1);  // 合法时移除 padding，否则不动
}
```

**关键设计**：
- **固定循环次数**：始终检查 256 字节，不提前退出
- **条件用位运算表达**：`mask & (padding_length ^ b)` 当 b≠padding_length 时清零 good
- **条件长度调整**：`good & (padding_length + 1)` → 合法时扣除，非法时减 0

### 常量时间 MAC 提取（`tls_pad.c:197-317`）

MAC 的位置取决于 padding 是否合法：
- 合法：MAC 在 `data[reclen - mac_size]` 到 `data[reclen-1]`
- 非法：MAC 位置不确定（因为 reclen 不变）

```c
static int ssl3_cbc_copy_mac(size_t *reclen, size_t origreclen,
                             unsigned char *recdata, unsigned char **mac,
                             int *alloced, size_t block_size,
                             size_t mac_size, size_t good, ...)
{
    // MAC 在 256 字节窗口内的某处
    if (origreclen > mac_size + 255 + 1)
        scan_start = origreclen - (mac_size + 255 + 1);
    
    // 常量时间扫描：收集 MAC 字节到旋转缓冲区
    for (i = scan_start, j = 0; i < origreclen; i++) {
        size_t mac_started = constant_time_eq_s(i, mac_start);
        size_t mac_ended = constant_time_lt_s(i, mac_end);
        unsigned char b = recdata[i];
        
        in_mac |= mac_started;
        in_mac &= mac_ended;
        rotate_offset |= j & mac_started;
        rotated_mac[j++] |= b & in_mac;  // 只有 MAC 区间内的字节被收集
        j &= constant_time_lt_s(j, mac_size);  // j mod mac_size
    }
    
    // 旋转还原正确顺序
    for (i = 0; i < mac_size; i++) {
        // 如果 padding 非法 → 输出随机 MAC
        out[j++] = constant_time_select_8((unsigned char)(good & 0xff),
                                          rotated_mac[rotate_offset++],
                                          randmac[i]);
        rotate_offset &= constant_time_lt_s(rotate_offset, mac_size);
    }
}
```

**如果 padding 非法**：`good == 0` → 输出随机 MAC → 后续 MAC 比较必然失败
→ 但攻击者无法区分"padding 错误"还是"MAC 错误"（统一报 BAD_RECORD_MAC）。

## Layer 2: 常量时间 HMAC 计算

### 问题

HMAC(msg) = H(opad || H(ipad || msg))

内层 hash 的块数取决于 `msg` 长度，而合法 `msg` 长度是秘密的（被 padding 隐藏）。
不同长度 → 不同 hash 块数 → 时序泄露。

### ssl3_cbc_digest_record() 设计（`s3_cbc.c:158-513`）

核心思路：**始终处理最大可能的块数**，使用条件选择决定每块的内容。

```c
int ssl3_cbc_digest_record(const EVP_MD *md, ...)
{
    // 计算变化范围：最后多少块可能受 padding 影响
    variance_blocks = ((255 + 1 + md_size + md_block_size - 1) / md_block_size) + 1;
    // SHA-256: ((255 + 1 + 32 + 64 - 1) / 64) + 1 = 6 blocks
    
    // 确定性部分：前 N 块不受 padding 影响，直接 hash
    num_starting_blocks = num_blocks - variance_blocks;
    for (i = 1; i < num_starting_blocks; i++)
        md_transform(md_state.c, data + md_block_size * i - 13);
    
    // 变化部分：逐块构造，使用常量时间选择
    for (i = num_starting_blocks; i <= num_starting_blocks + variance_blocks; i++) {
        unsigned char block[MAX_HASH_BLOCK_SIZE];
        unsigned char is_block_a = constant_time_eq_8_s(i, index_a);  // 含 0x80 的块
        unsigned char is_block_b = constant_time_eq_8_s(i, index_b);  // 含长度的块
        
        for (j = 0; j < md_block_size; j++) {
            unsigned char b = ...; // 真实数据
            
            // 在 MAC 结束位置放 0x80（hash padding 起始标记）
            is_past_c = is_block_a & constant_time_ge_8_s(j, c);
            b = constant_time_select_8(is_past_c, 0x80, b);
            
            // 0x80 之后全零
            is_past_cp1 = is_block_a & constant_time_ge_8_s(j, c + 1);
            b = b & ~is_past_cp1;
            
            // index_b 的最后几字节是长度
            if (j >= md_block_size - md_length_size) {
                b = constant_time_select_8(is_block_b,
                    length_bytes[j - (md_block_size - md_length_size)], b);
            }
            block[j] = b;
        }
        
        md_transform(md_state.c, block);  // 每个变化块都执行 hash
        md_final_raw(md_state.c, block);  // 提取中间状态
        
        // 只在 index_b 时收集最终结果
        for (j = 0; j < md_size; j++)
            mac_out[j] |= block[j] & is_block_b;
    }
    
    // 外层 HMAC：H(opad || inner_hash) — 这是固定长度，无需特殊处理
    EVP_DigestUpdate(md_ctx, hmac_pad, md_block_size);  // opad key
    EVP_DigestUpdate(md_ctx, mac_out, md_size);         // inner hash
    EVP_DigestFinal(md_ctx, md_out, ...);
}
```

**关键保证**：
- 循环次数只取决于记录最大长度（公开信息），不取决于实际数据长度
- 每次迭代处理一个完整块，无论该块是否"有意义"
- `md_transform` 调用次数恒定（= `variance_blocks + 1`）

### 支持的 Hash 算法

```c
char ssl3_cbc_record_digest_supported(const EVP_MD_CTX *ctx) {
    switch (EVP_MD_CTX_get_type(ctx)) {
    case NID_md5:    // 16 bytes, block 64
    case NID_sha1:   // 20 bytes, block 64
    case NID_sha224: // 28 bytes, block 64
    case NID_sha256: // 32 bytes, block 64
    case NID_sha384: // 48 bytes, block 128
    case NID_sha512: // 64 bytes, block 128
        return 1;
    }
}
```

为何需要手动实现而不用 EVP：
- EVP_DigestUpdate/Final 内部有 padding/length 逻辑，会提前结束
- 需要直接调用底层 `SHA256_Transform` 等函数控制块处理
- 需要在任意位置提取中间状态（`md_final_raw`）

## Layer 3: 常量时间 MAC 比较

### CRYPTO_memcmp（`crypto/cpuid.c:184-195`）

```c
int CRYPTO_memcmp(const void *in_a, const void *in_b, size_t len)
{
    const volatile unsigned char *a = in_a;  // volatile 防止编译器优化
    const volatile unsigned char *b = in_b;
    unsigned char x = 0;
    
    for (size_t i = 0; i < len; i++)
        x |= a[i] ^ b[i];  // 累积差异，不提前退出
    
    return x;  // 0 = 相等，非0 = 不等
}
```

- `volatile` 确保编译器不会将循环优化为提前返回
- 始终遍历全部 `len` 字节

## 整体调用流程

```
ssl3_get_record()
  │
  ├─ [ETM 模式]: MAC 在密文外 → 先验 MAC → 再解密 → 无 padding oracle
  │
  └─ [MtE 模式]:
      │
      ├─ tls1_enc() 解密 + tls1_cbc_remove_padding_and_mac()
      │   ├─ 常量时间验证 padding
      │   ├─ 常量时间提取 MAC (或随机 MAC)
      │   └─ 返回 1 (不报错，无论 padding 是否合法)
      │
      ├─ tls1_mac() — 两条路径:
      │   ├─ [CBC + 非ETM]: ssl3_cbc_digest_record() 常量时间 HMAC
      │   └─ [其他]:        EVP_DigestSignUpdate() 标准路径
      │
      └─ CRYPTO_memcmp(computed_mac, extracted_mac)
          └─ 非0 → enc_err = 0 → SSLfatal(BAD_RECORD_MAC)
```

**关键**：即使 padding 非法，也不提前报错。而是：
1. 提取一个随机 MAC
2. 正常计算 expected MAC（常量时间）
3. 比较（必然失败）
4. 统一报 `BAD_RECORD_MAC`

攻击者看到的响应完全相同：时间相同、alert 相同。

## constant_time.h 原语库

| 函数 | 语义 | 实现 |
|------|------|------|
| `constant_time_msb(a)` | MSB→全位 | `0 - (a >> 31)` |
| `constant_time_lt(a,b)` | a<b ? 0xFF...F : 0 | `msb(a ^ ((a^b) | ((a-b)^b)))` |
| `constant_time_ge(a,b)` | a≥b ? 0xFF...F : 0 | `~lt(a,b)` |
| `constant_time_eq(a,b)` | a==b ? 0xFF...F : 0 | `is_zero(a^b)` |
| `constant_time_is_zero(a)` | a==0 ? 0xFF...F : 0 | `msb(~a & (a-1))` |
| `constant_time_select(m,a,b)` | m?a:b | `(m&a) | (~m&b)` |

所有操作仅使用算术和位运算，无分支、无数据依赖的内存访问。

## ETM (Encrypt-then-MAC) 对比

TLS 扩展 RFC 7366 提供 Encrypt-then-MAC 模式：

```
plaintext → Pad → AES-CBC encrypt → HMAC(ciphertext)
```

**优势**：
- MAC 在密文之外，位置固定 → 无需常量时间 MAC 提取
- MAC 验证在解密之前 → padding 从不暴露给远程攻击者
- 代码路径（`ssl3_record.c:541-564`）简单且直接

```c
if (SSL_READ_ETM(s) && s->read_hash) {
    // MAC 在记录末尾固定位置
    thisrr->length -= mac_size;
    mac = thisrr->data + thisrr->length;
    // 标准 MAC 计算（不需要常量时间，因为是对公开的密文做 MAC）
    i = s->method->ssl3_enc->mac(s, thisrr, md, 0);
    if (i == 0 || CRYPTO_memcmp(md, mac, mac_size) != 0) {
        SSLfatal(s, SSL_AD_BAD_RECORD_MAC, ...);
        return -1;  // 直接失败，不进入解密
    }
}
```

## 硬件加速变体：AES-CBC-HMAC-SHA1/SHA256

`crypto/evp/e_aes_cbc_hmac_sha1.c` 和 `e_aes_cbc_hmac_sha256.c` 提供
stitched（缝合）实现：

- 将 AES-CBC 解密和 HMAC 计算合并在一个函数中
- 利用 AES-NI + PCLMULQDQ 指令
- 在汇编层面保证常量时间
- 一次遍历数据完成解密+MAC，减少 cache miss

## 关键源文件

| 文件 | 行 | 内容 |
|------|-----|------|
| `ssl/record/tls_pad.c` | 68-94 | ssl3_cbc_remove_padding_and_mac (SSLv3) |
| `ssl/record/tls_pad.c` | 113-178 | tls1_cbc_remove_padding_and_mac (TLS 1.0-1.2) |
| `ssl/record/tls_pad.c` | 197-317 | ssl3_cbc_copy_mac (常量时间 MAC 提取+旋转) |
| `ssl/s3_cbc.c` | 158-513 | ssl3_cbc_digest_record (常量时间 HMAC) |
| `ssl/s3_cbc.c` | 96-134 | md_final_raw 系列 (提取 hash 中间状态) |
| `ssl/record/ssl3_record.c` | 1244 | 调用 tls1_cbc_remove_padding_and_mac |
| `ssl/record/ssl3_record.c` | 1382-1485 | tls1_mac (选择常量时间/标准路径) |
| `ssl/record/ssl3_record.c` | 624-651 | MAC 比较 + 统一报错逻辑 |
| `include/internal/constant_time.h` | 全文 | 常量时间原语库 |
| `crypto/cpuid.c` | 184-195 | CRYPTO_memcmp 实现 |
| `crypto/evp/e_aes_cbc_hmac_sha1.c` | - | Stitched AES-CBC+HMAC 硬件加速 |
