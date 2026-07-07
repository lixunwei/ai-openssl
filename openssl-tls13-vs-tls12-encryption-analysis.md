# TLS 1.3 vs TLS 1.2 加密路径深入对比

## 总览对比

| 特性 | TLS 1.2 (`tls1_enc`) | TLS 1.3 (`tls13_enc`) |
|------|----------------------|----------------------|
| 加密模式 | CBC / GCM / CCM / ChaCha20 | **仅** AEAD (GCM/CCM/ChaCha20) |
| MAC 位置 | MAC-then-Encrypt 或 Encrypt-then-MAC | 内嵌于 AEAD tag |
| 独立 MAC 计算 | `tls1_mac()` (HMAC) | 无（AEAD 完成） |
| IV 构造 | 显式 IV (CBC) / nonce (GCM) | `staticiv XOR seq_number` |
| 序号处理 | AEAD: 通过 EVP ctrl 传递 | 直接 XOR 到 IV |
| 内容类型 | 明文 record header 中 | **隐藏**: 追加到 payload 末尾 |
| Padding | CBC: (blocksize - len%bs) | 可选：零字节填充到指定长度 |
| record header type | 实际类型 (23/22/21/20) | 始终为 23 (APPLICATION_DATA) |
| Pipeline 支持 | ✅ 多记录批量加密 | ❌ 只处理 1 条记录 |
| 重协商 | 支持 (ChangeCipherSpec) | 不存在 |
| 密钥更新 | 重协商 | KeyUpdate 消息 |

## 详细加密流程对比

### TLS 1.2 加密路径 — `tls1_enc()`

```
ssl3_record.c:946 — tls1_enc(s, recs[], n_recs, sending, macs, macsize)
│
├─ 确定方向: ds = s->enc_write_ctx / s->enc_read_ctx
│
├─ [CBC 模式 发送] 生成随机 Explicit IV
│   └─ RAND_bytes(recs[ctr].input, ivlen) — 每条记录独立随机IV
│
├─ [AEAD 模式] 构造 13 字节 AAD:
│   ┌─────────────────────────────────────────┐
│   │ seq_num(8) | type(1) | version(2) | len(2) │
│   └─────────────────────────────────────────┘
│   └─ EVP_CTRL_AEAD_TLS1_AAD 传递给 cipher
│       返回值 pad = tag_size（发送时追加到 length）
│
├─ [CBC 模式 发送] 计算 PKCS#7 padding
│   └─ padval = (bs - reclen%bs) - 1
│       填充 padnum 字节的 padval
│
├─ [Pipeline] 设置多缓冲区 input/output
│   └─ EVP_CTRL_SET_PIPELINE_OUTPUT_BUFS / INPUT_BUFS / INPUT_LENS
│
├─ [Provided cipher] EVP_CipherUpdate(ds, data, &outlen, input, reclen)
│
├─ [Legacy cipher] EVP_Cipher(ds, data, input, reclen)
│
└─ [解密后处理]
    ├─ GCM/CCM: 跳过 Explicit IV (8字节)
    ├─ CBC: 跳过 Explicit IV (1 block)
    └─ CBC: tls1_cbc_remove_padding_and_mac() — 常量时间
```

### TLS 1.3 加密路径 — `tls13_enc()`

```
ssl3_record_tls13.c:23 — tls13_enc(s, recs, 1, sending, ...)
│
├─ 确定方向: ctx/staticiv/seq
│
├─ [明文直通] if ctx == NULL || rec->type == ALERT
│   └─ memmove(data, input, length); return 1;
│
├─ 确定 tag 长度:
│   ├─ GCM → 16 bytes
│   ├─ CCM8 → 8 bytes, CCM → 16 bytes
│   └─ ChaCha20-Poly1305 → 16 bytes
│
├─ [解密] 减去 tag 长度: rec->length -= taglen
│
├─ 构造 per-record nonce (IV):
│   ┌─────────────────────────────────────────────────────────┐
│   │ iv[0..3] = staticiv[0..3]  (不参与 XOR)                │
│   │ iv[4..11] = staticiv[4..11] XOR seq[0..7]              │
│   └─────────────────────────────────────────────────────────┘
│
├─ 递增序号 (big-endian)
│   └─ for (i=7; i>=0; i--) { ++seq[i]; if(!=0) break; }
│       序号溢出 → return 0 (连接必须关闭)
│
├─ EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, sending)
│   └─ 仅设置 IV，不重新初始化 cipher
│
├─ [解密] 设置 tag: EVP_CTRL_AEAD_SET_TAG(taglen, data+length)
│
├─ 构造 AAD (5字节 record header):
│   ┌────────────────────────────────────────┐
│   │ type(1) | version(2) | length+tag(2)   │
│   └────────────────────────────────────────┘
│   注意: type 始终是 APPLICATION_DATA(0x17)
│         version 始终是 0x0303 (TLS 1.2)
│
├─ [CCM 特殊] EVP_CipherUpdate(ctx, NULL, &lenu, NULL, length)
│
├─ EVP_CipherUpdate(ctx, NULL, &lenu, recheader, 5)  — AAD
│
├─ EVP_CipherUpdate(ctx, data, &lenu, input, length) — 数据
│
├─ EVP_CipherFinal_ex(ctx, data+lenu, &lenf)
│   └─ [解密时] 验证 AEAD tag（失败则 return 0）
│
└─ [加密] EVP_CTRL_AEAD_GET_TAG → 追加 tag 到 data+length
    rec->length += taglen
```

## 关键差异详解

### 1. 内容类型隐藏

**TLS 1.2**：Record header 中 type 字段是明文，观察者可区分握手/应用数据/警报。

**TLS 1.3**（`rec_layer_s3.c:935-983`）：
```
Wire format:
┌─────────────────────────────────────────────────────┐
│ Header: type=0x17 | ver=0x0303 | length             │
├─────────────────────────────────────────────────────┤
│ Encrypted:                                           │
│   [plaintext] [real_content_type(1)] [padding(0+)] [tag] │
└─────────────────────────────────────────────────────┘
```

代码实现：
```c
// 发送时追加真实 content_type
WPACKET_put_bytes_u8(thispkt, type);  // 如 HANDSHAKE=22
SSL3_RECORD_add_length(thiswr, 1);

// 可选：追加零字节 padding
if (s->record_padding_cb || s->block_padding > 0) {
    WPACKET_memset(thispkt, 0, padding);
}
```

解密后恢复（`ssl3_record.c` 后处理）：
```c
// 从尾部向前扫描跳过 0x00 padding，找到真实 content_type
while (rec->length > 0 && rec->data[rec->length - 1] == 0)
    rec->length--;
rec->type = rec->data[rec->length - 1];  // 恢复真实类型
rec->length--;
```

### 2. IV/Nonce 机制

**TLS 1.2 CBC**：
```
┌──────────────┬──────────────┬───────────┬─────────┐
│ Record Hdr   │ Explicit IV  │ Ciphertext│ MAC     │
│ (5 bytes)    │ (16 bytes)   │           │(20-32B) │
└──────────────┴──────────────┴───────────┴─────────┘
IV = RAND_bytes(16)  — 每条记录随机生成，发送在密文前
```

**TLS 1.2 GCM**：
```
┌──────────────┬──────────────┬───────────┬─────────┐
│ Record Hdr   │ Explicit IV  │ Ciphertext│ Tag     │
│ (5 bytes)    │ (8 bytes)    │           │(16B)    │
└──────────────┴──────────────┴───────────┴─────────┘
Nonce = implicit_iv(4) || explicit_iv(8)
explicit_iv 通常 = sequence_number（但传统实现通过 EVP_CTRL_AEAD_TLS1_AAD 自动管理）
```

**TLS 1.3 AEAD**：
```
┌──────────────┬─────────────────────────┬─────────┐
│ Record Hdr   │ Ciphertext              │ Tag     │
│ (5 bytes)    │ (includes hidden type)  │(16B)    │
└──────────────┴─────────────────────────┴─────────┘
Nonce = staticiv[0:4] || (staticiv[4:12] XOR seq_number[0:8])
无 Explicit IV 传输 — 节省 8 字节每记录
```

### 3. AAD (Additional Authenticated Data)

**TLS 1.2 AEAD** (13 字节)：
```
seq_num(8) || type(1) || version(2) || plaintext_length(2)
```
- `seq_num` 不在 wire 上传输，双方隐式维护
- `type` 是实际内容类型
- `plaintext_length` 是明文长度

**TLS 1.3 AEAD** (5 字节 — 就是 record header)：
```
content_type(1) || legacy_version(2) || ciphertext_length(2)
```
- `content_type` 始终 = 0x17 (APPLICATION_DATA)
- `legacy_version` 始终 = 0x0303
- `ciphertext_length` = plaintext + content_type_byte + padding + tag
- 注意：**seq_number 不在 AAD 中**（已通过 XOR 进 nonce 绑定）

### 4. MAC 处理

**TLS 1.2 非 AEAD（CBC 模式）**：

MAC-then-Encrypt (默认):
```
MAC = HMAC(mac_key, seq || type || version || length || plaintext)
encrypted = AES_CBC(key, iv, plaintext || MAC || padding)
```

Encrypt-then-MAC (扩展，更安全):
```
encrypted = AES_CBC(key, iv, plaintext || padding)
MAC = HMAC(mac_key, seq || type || version || length || encrypted)
```

独立 MAC 函数 `tls1_mac()`（`ssl3_record.c:1382`）计算 HMAC。

**TLS 1.3**：没有独立 MAC — AEAD tag 同时提供完整性和认证。

### 5. Padding 处理

**TLS 1.2 CBC** — PKCS#7 padding（`tls1_enc` L1087-1100）：
```
padnum = blocksize - (reclen % blocksize)
padval = padnum - 1
填充 padnum 字节的 padval
例: blocksize=16, 数据13字节 → pad=3, 填充 [0x02, 0x02, 0x02]
```
解密后验证：`tls1_cbc_remove_padding_and_mac()` — 常量时间实现防 timing attack。

**TLS 1.3** — 可选零字节 padding（`rec_layer_s3.c:948-982`）：
```
// 目的: 隐藏真实消息长度（traffic analysis 防护）
// 结构: [plaintext][content_type][0x00 0x00 ... 0x00]
// 通过 record_padding_cb 或 block_padding 配置
padding = block_padding - (rlen % block_padding)
```
- 默认无 padding
- 应用可通过 `SSL_set_record_padding_callback()` 自定义
- 解密时从尾部扫描跳过 0x00

### 6. 序号管理

**TLS 1.2**：
- AEAD: 通过 `EVP_CTRL_AEAD_TLS1_AAD` 传递 seq（cipher 内部管理 nonce）
- CBC: seq 仅用于 MAC 计算，不影响加密
- 序号递增在 AEAD AAD 设置时进行（`tls1_enc` L1058-1062）
- 重协商时序号不重置

**TLS 1.3**：
- seq 直接 XOR 到 IV（`tls13_enc` L127-128）
- 序号递增紧接 IV 构造后（L131-135）
- Key Update 时重置为 0（`RECORD_LAYER_reset_write_sequence`）
- 序号溢出（wrap 到 0）→ 连接必须关闭

### 7. 版本伪装

**TLS 1.3** 的 record header 始终声称版本为 0x0303（TLS 1.2），
实际版本协商在 ClientHello/ServerHello 的 supported_versions 扩展中完成。
这是为了兼容不正确实现的中间盒（middlebox）。

## 安全性对比

| 攻击 | TLS 1.2 防护 | TLS 1.3 防护 |
|------|-------------|-------------|
| BEAST (CBC IV 可预测) | 空片段 / 1/(n-1) split | N/A (无 CBC) |
| Lucky Thirteen (CBC timing) | 常量时间 MAC 验证 | N/A (无 CBC) |
| POODLE (SSLv3 padding) | TLS 不受影响 | N/A |
| Padding Oracle | 常量时间 + ETM | N/A (无 CBC padding) |
| Traffic Analysis | 无防护 | 可选 record padding |
| Content Type 泄露 | header 明文 | 加密隐藏 |
| Renegotiation 攻击 | RI 扩展 | 不存在重协商 |

## 代码对比

### 发送一条记录的完整路径

**TLS 1.2 GCM**:
```
SSL_write(buf, len)
 → ssl3_write_bytes()
   → do_ssl3_write()
     → 构造 record header (type=23, ver=0x0303, len)
     → 分配 explicit_iv 空间
     → tls1_enc(sending=1):
         构造 13 字节 AAD (seq|type|ver|len)
         EVP_CTRL_AEAD_TLS1_AAD → 设置 AAD + 获取 tag 大小
         EVP_Cipher(ds, data, input, reclen) → 加密 + 生成 tag
         seq++ (已在 AEAD_TLS1_AAD 内部完成)
     → 更新 record header 中的 length (+8 explicit_iv +16 tag)
     → BIO_write(wbio, header||explicit_iv||ciphertext||tag)
```

**TLS 1.3 GCM**:
```
SSL_write(buf, len)
 → ssl3_write_bytes()
   → do_ssl3_write()
     → 构造 record header (type=0x17, ver=0x0303, len_placeholder)
     → 追加 content_type byte + optional padding
     → tls13_enc(sending=1):
         IV = staticiv XOR seq
         seq++
         EVP_CipherInit_ex(ctx, iv)
         AAD = record_header(5 bytes: 0x17|0x0303|ciphertext_len)
         EVP_CipherUpdate(ctx, AAD)
         EVP_CipherUpdate(ctx, data, input, length) → 加密
         EVP_CipherFinal_ex(ctx)
         EVP_CTRL_AEAD_GET_TAG → 追加 16 字节 tag
     → 更新 record header length (= encrypted_len + tag)
     → BIO_write(wbio, header||ciphertext||tag)
```

## 关键源文件

| 文件 | 行范围 | 内容 |
|------|--------|------|
| `ssl/record/ssl3_record.c` | 946-1261 | `tls1_enc()` — TLS 1.2 加密/解密 |
| `ssl/record/ssl3_record_tls13.c` | 23-188 | `tls13_enc()` — TLS 1.3 AEAD |
| `ssl/record/rec_layer_s3.c` | 935-983 | 内容类型隐藏 + padding |
| `ssl/record/rec_layer_s3.c` | 991-999 | MAC 计算 (TLS 1.2) |
| `ssl/record/ssl3_record.c` | 1382+ | `tls1_mac()` — HMAC 实现 |
| `ssl/record/tls_pad.c` | 全文 | CBC padding 常量时间处理 |
| `ssl/t1_lib.c` | 84-99 | `TLSv1_3_enc_data` 虚表 |
