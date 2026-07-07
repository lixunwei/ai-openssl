# OpenSSL 3.0.1 Record Layer 架构分析

## 概述

OpenSSL 3.0.1 的 Record Layer 是一个紧耦合的单体实现，嵌入在 `ssl/record/` 目录中。
它负责 TLS/DTLS 记录的读取、解析、加密/解密、MAC 验证、压缩/解压缩和写入。
与 3.2+ 的可插拔架构不同，3.0.x 使用 `SSL3_ENC_METHOD` 虚表实现版本分发。

## 核心数据结构

### RECORD_LAYER（`record.h:129-172`）

```c
typedef struct record_layer_st {
    SSL *s;                          // 反向指针到 SSL 连接
    int read_ahead;                  // 是否预读
    int rstate;                      // 读状态机: SSL_ST_READ_HEADER / SSL_ST_READ_BODY
    size_t numrpipes;                // 读管道数（pipeline）
    size_t numwpipes;                // 写管道数
    SSL3_BUFFER rbuf;                // 读缓冲区（从 socket 读入）
    SSL3_BUFFER wbuf[SSL_MAX_PIPELINES]; // 写缓冲区数组
    SSL3_RECORD rrec[SSL_MAX_PIPELINES]; // 解码后的记录数组
    unsigned char *packet;           // 指向原始数据包
    size_t packet_length;
    size_t wnum;                     // 已写字节数
    unsigned char handshake_fragment[4]; // 握手消息片段缓存
    size_t wpend_tot;                // 待写总字节
    int wpend_type;                  // 待写记录类型
    const unsigned char *wpend_buf;  // 待写缓冲区指针
    unsigned char read_sequence[8];  // 读序号（8字节大端）
    unsigned char write_sequence[8]; // 写序号（8字节大端）
    unsigned int is_first_record;    // 首条记录标记
    unsigned int alert_count;        // 连续警告计数
    DTLS_RECORD_LAYER *d;            // DTLS 扩展（非 DTLS 时为 NULL）
} RECORD_LAYER;
```

### SSL3_BUFFER（`record.h:17-30`）

```c
typedef struct ssl3_buffer_st {
    unsigned char *buf;    // 缓冲区内存
    size_t default_len;    // 默认长度
    size_t len;            // 缓冲区总大小
    size_t offset;         // 当前读/写偏移
    size_t left;           // 剩余未处理字节
    int app_buffer;        // 1 = 来自应用的缓冲区（kTLS 零拷贝）
} SSL3_BUFFER;
```

### SSL3_RECORD（`record.h:34-71`）

```c
typedef struct ssl3_record_st {
    int rec_version;       // 记录版本
    int type;              // 记录类型 (APPLICATION_DATA=23, HANDSHAKE=22, etc.)
    size_t length;         // 载荷长度
    size_t orig_len;       // 原始长度（CBC 常量时间检查）
    size_t off;            // 数据偏移
    unsigned char *data;   // 解密后的 payload 指针
    unsigned char *input;  // 原始/加密数据指针
    unsigned char *comp;   // 解压缩缓冲区
    unsigned int read;     // 是否已被上层读取
    unsigned long epoch;   // DTLS epoch
    unsigned char seq_num[8]; // DTLS 序号
} SSL3_RECORD;
```

## 版本分发：SSL3_ENC_METHOD（`ssl_local.h:2071-2096`）

Record Layer 的加密操作通过 `SSL_METHOD->ssl3_enc` 虚表分发到不同版本实现：

```c
typedef struct ssl3_enc_method {
    int (*enc)(SSL *, SSL3_RECORD *, size_t, int, SSL_MAC_BUF *, size_t);
    int (*mac)(SSL *, SSL3_RECORD *, unsigned char *, int);
    int (*setup_key_block)(SSL *);
    int (*generate_master_secret)(SSL *, unsigned char *, unsigned char *, size_t, size_t *);
    int (*change_cipher_state)(SSL *, int);
    size_t (*final_finish_mac)(SSL *, const char *, size_t, unsigned char *);
    // ... labels, alert_code, export_keying_material, flags ...
} SSL3_ENC_METHOD;
```

| 版本 | enc 函数 | 源文件 |
|------|----------|--------|
| SSLv3 | `ssl3_enc` | `ssl/record/ssl3_record.c` |
| TLS 1.0/1.1 | `tls1_enc` | `ssl/record/ssl3_record.c` |
| TLS 1.2 | `tls1_enc` | `ssl/record/ssl3_record.c` |
| TLS 1.3 | `tls13_enc` | `ssl/record/ssl3_record_tls13.c` |

全局实例定义（`t1_lib.c:84-99`）：
```c
SSL3_ENC_METHOD const TLSv1_3_enc_data = {
    tls13_enc,                      // enc — AEAD 加解密
    tls1_mac,                       // mac (TLS 1.3 不使用)
    tls13_setup_key_block,          // setup_key_block
    tls13_generate_master_secret,   // generate_master_secret
    tls13_change_cipher_state,      // change_cipher_state
    tls13_final_finish_mac,         // final_finish_mac
    ...
};
```

## 写路径详细流程

### 入口：`ssl3_write_bytes()`（`rec_layer_s3.c:349-580`）

```
SSL_write(s, buf, len)
  └─ ssl3_write_bytes(s, SSL3_RT_APPLICATION_DATA, buf, len, &written)
      ├─ 检查 key_update / extra_tickets_expected → 触发 init
      ├─ 处理写挂起 (wb->left != 0)
      ├─ Multi-block 优化路径（x86_64 AES-NI, 仅 TLS 1.1+）
      └─ 循环: 按 max_send_fragment 分片
          └─ do_ssl3_write(s, type, buf+tot, pipelens, numpipes, ...)
```

### 核心：`do_ssl3_write()`（`rec_layer_s3.c:627-1180`）

```
do_ssl3_write(s, type, buf, pipelens, numpipes, create_empty_fragment, written)
  │
  ├─ [kTLS TX 路径] (rec_layer_s3.c:767-778)
  │   └─ 直接设置 wbuf[0].buf = 应用 buf（零拷贝）
  │       goto wpacket_init_complete
  │
  ├─ [常规路径] 分配 write buffer, 构造 TLS record header
  │
  ├─ 设置 SSL3_RECORD 字段 (type, data, input, length)
  │
  ├─ [TLS 1.3 特殊处理] (rec_layer_s3.c:935-936)
  │   └─ 追加 content_type byte（隐藏真实类型）
  │       仅当 !BIO_get_ktls_send() 时
  │
  ├─ MAC 计算 (如果 mac_size != 0 且 !kTLS)
  │   └─ s->method->ssl3_enc->mac(s, &wr[j], ...)
  │
  ├─ 加密 (rec_layer_s3.c:1056)
  │   ├─ if (BIO_get_ktls_send(s->wbio)) → goto mac_done (跳过)
  │   └─ s->method->ssl3_enc->enc(s, wr, numpipes, 1, mac, mac_size)
  │       调用 tls1_enc() 或 tls13_enc()
  │
  └─ 写出 → ssl3_write_pending() → BIO_write(s->wbio, ...)
```

### 写挂起：`ssl3_write_pending()`（`rec_layer_s3.c:1180-1240`）

```c
// 控制消息通过 kTLS ctrl msg 机制发送
if (BIO_get_ktls_send(s->wbio) && type != SSL3_RT_APPLICATION_DATA) {
    BIO_flush(s->wbio);
    BIO_set_ktls_ctrl_msg(s->wbio, type);  // sendmsg + cmsg
}
i = BIO_write(s->wbio, buf + offset, left);
```

## 读路径详细流程

### 入口：`ssl3_read_bytes()`（`rec_layer_s3.c` 后半部分）

```
SSL_read(s, buf, len)
  └─ ssl3_read_bytes(s, SSL3_RT_APPLICATION_DATA, &recvd_type, buf, len, peek, &readbytes)
      ├─ 检查 rrec[0] 中是否有剩余数据
      ├─ 如无 → ssl3_get_record(s)
      └─ 复制解密数据到应用缓冲区
```

### 核心：`ssl3_get_record()`（`ssl3_record.c:173-800`）

```
ssl3_get_record(s)
  │
  ├─ ssl3_read_n(s, SSL3_RT_HEADER_LENGTH, ...) — 读取 5 字节 record header
  │   ├─ [kTLS RX] 内核已解密，通过 recvmsg + cmsg 获取 record_type
  │   │   错误时 errno 映射: EBADMSG→MAC错误, EMSGSIZE→溢出, EINVAL→版本错
  │   └─ [常规] BIO_read(s->rbio, ...) 读取原始密文
  │
  ├─ 解析 header: type(1) + version(2) + length(2)
  │
  ├─ ssl3_read_n(s, length, ...) — 读取 record body
  │
  ├─ 处理 SSLv2 兼容 ClientHello
  │
  ├─ 解压缩 (如果启用): ssl3_do_uncompress()
  │
  ├─ [kTLS RX 跳过解密] (ssl3_record.c:521-522)
  │   if (BIO_get_ktls_recv(s->rbio) && !is_ktls_left)
  │       goto skip_decryption;
  │
  ├─ MAC 验证 (TLS 1.0-1.2 CBC):
  │   └─ tls1_cbc_remove_padding_and_mac() — 常量时间实现
  │
  ├─ 解密: s->method->ssl3_enc->enc(s, rr, num_recs, 0, macbufs, mac_size)
  │   ├─ tls1_enc(): EVP_Cipher() — AES-CBC/GCM/CCM
  │   └─ tls13_enc(): EVP_CipherInit_ex + EVP_CipherUpdate + EVP_CipherFinal
  │       AEAD 模式: IV = staticiv XOR sequence_number
  │
  └─ 后处理:
      ├─ Encrypt-then-MAC (ETM) 验证
      ├─ TLS 1.3: 去除尾部 content_type byte，恢复真实类型
      └─ 版本/大小/类型合法性检查
```

## TLS 1.3 加密实现（`ssl3_record_tls13.c`）

### tls13_enc() 详细流程

```c
int tls13_enc(SSL *s, SSL3_RECORD *recs, size_t n_recs, int sending, ...)
{
    // 1. 选择方向的 ctx/iv/seq
    ctx = sending ? s->enc_write_ctx : s->enc_read_ctx;
    staticiv = sending ? s->write_iv : s->read_iv;
    seq = sending ? write_sequence : read_sequence;
    
    // 2. 计算 per-record nonce: IV = staticiv XOR seq
    for (i = 0; i < 8; i++)
        iv[offset + i] = staticiv[offset + i] ^ seq[i];
    
    // 3. 递增序号
    for (i = 7; i >= 0; i--) { ++seq[i]; if (seq[i] != 0) break; }
    
    // 4. 构造 AAD (Additional Authenticated Data)
    //    AAD = record_type(1) + version(2) + length(2)
    
    // 5. AEAD 加密/解密
    EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, sending);
    EVP_CipherUpdate(ctx, NULL, &lenu, recheader, 5);       // AAD
    EVP_CipherUpdate(ctx, rec->data, &lenu, rec->input, len); // 数据
    EVP_CipherFinal_ex(ctx, rec->data + lenu, &lenf);
    
    // 6. 发送时追加 tag; 接收时已在 CipherFinal 中验证
}
```

### IV 构造方式

```
staticiv:  [write_iv 12 bytes]
seq:       [00 00 00 00 00 00 00 XX]  (8 bytes, big-endian counter)
                    ↓ XOR (后8字节)
nonce:     [iv0 iv1 iv2 iv3 | iv4⊕0 iv5⊕0 iv6⊕0 iv7⊕0 iv8⊕0 iv9⊕0 iv10⊕0 iv11⊕XX]
```

## 管道（Pipeline）支持

Record Layer 支持同时处理多条记录（提升吞吐量）：

- `SSL_MAX_PIPELINES` — 最大管道数
- `wbuf[SSL_MAX_PIPELINES]` — 多个写缓冲区
- `rrec[SSL_MAX_PIPELINES]` — 多个读记录
- `pipelens` 数组指定每条管道的数据长度
- 要求所有管道记录类型相同（`SSL3_RT_APPLICATION_DATA`）

写路径中 `numpipes` 条记录可在一次 `enc()` 调用中批量加密。

## 缓冲区管理

### 读缓冲区

```c
ssl3_setup_read_buffer(s)
  └─ 分配 SSL3_RT_MAX_PLAIN_LENGTH + header + overhead
     默认: 16384 + 5 + 256 + 16 = ~16661 bytes
```

### 写缓冲区

```c
ssl3_setup_write_buffer(s, numwpipes, len)
  └─ 为每个 pipe 分配缓冲区
     kTLS TX 启用后: ssl3_release_write_buffer(s) — 释放写缓冲区（不再需要）
```

### kTLS 零拷贝

kTLS TX 模式下不需要写缓冲区：
```c
if (BIO_get_ktls_send(s->wbio)) {
    SSL3_BUFFER_set_buf(&wbuf[0], (unsigned char *)buf);  // 直接指向应用 buf
    SSL3_BUFFER_set_app_buffer(&wbuf[0], 1);              // 标记为应用缓冲区
}
```

## 空片段防御（CBC 已知 IV 攻击）

针对 TLS 1.0 CBC 的 BEAST 攻击防御（`rec_layer_s3.c:734-764`）：

```c
if (s->s3.need_empty_fragments && type == SSL3_RT_APPLICATION_DATA) {
    // 递归调用自己，create_empty_fragment=1
    // 发送一个 0 长度的加密记录作为前缀
    do_ssl3_write(s, type, buf, &tmppipelen, 1, 1, &prefix_len);
}
```

## Multi-block 优化（`rec_layer_s3.c:427-580`）

x86_64 平台的 AES-NI 批量加密优化（TLS 1.1+，非 kTLS）：

- 条件：`len >= 4 * max_send_fragment` + AES-NI + 非 kTLS
- 最多一次加密 8 条记录
- 使用 `EVP_CTRL_TLS1_1_MULTIBLOCK_AAD` + `EVP_CTRL_TLS1_1_MULTIBLOCK_ENCRYPT`
- 减少 EVP 调用次数，利用 CPU 流水线

## KeyUpdate 触发机制（`rec_layer_s3.c:392-394`）

```c
// 在 ssl3_write_bytes 开头检查
if (wb->left == 0 && (s->key_update != SSL_KEY_UPDATE_NONE
                      || s->ext.extra_tickets_expected > 0))
    ossl_statem_set_in_init(s, 1);  // 触发状态机进入 init → 发送 KeyUpdate
```

这意味着 Key Update 是在下一次 `SSL_write()` 时惰性触发的。

## DTLS Record Layer 扩展

DTLS 通过 `DTLS_RECORD_LAYER` 扩展基础结构：
- `r_epoch / w_epoch` — 当前读/写 epoch
- `DTLS1_BITMAP` — 重放检测位图
- `record_pqueue` — 乱序记录缓存（优先队列）
- `dtls1_get_record()` — 替代 `ssl3_get_record()`，处理序号/epoch

## 与 3.2+ 可插拔架构的对比

| 特性 | 3.0.x（当前） | 3.2+（新架构） |
|------|--------------|---------------|
| 架构 | 单体，紧耦合 | `OSSL_RECORD_METHOD` 接口 |
| kTLS | BIO flag + 条件分支 | 独立的 ktls record method |
| 版本分发 | `SSL3_ENC_METHOD` 虚表 | 不同 record method 实现 |
| Key Update + kTLS | 不兼容 | 可重新配置内核密钥 |
| 扩展性 | 修改核心代码 | 实现新的 record method |
| QUIC | 不支持 | QUIC record method |

## 关键函数索引

| 函数 | 文件 | 行 | 作用 |
|------|------|-----|------|
| `RECORD_LAYER_init` | rec_layer_s3.c | 29 | 初始化记录层 |
| `ssl3_write_bytes` | rec_layer_s3.c | 349 | 写入入口 |
| `do_ssl3_write` | rec_layer_s3.c | 627 | 核心写逻辑 |
| `ssl3_write_pending` | rec_layer_s3.c | 1180 | 写挂起/重试 |
| `ssl3_read_bytes` | rec_layer_s3.c | 后半 | 读取入口 |
| `ssl3_get_record` | ssl3_record.c | 173 | 核心读逻辑 |
| `ssl3_read_n` | rec_layer_s3.c | 250 | 从 BIO 读 N 字节 |
| `tls1_enc` | ssl3_record.c | (via vtable) | TLS 1.0-1.2 加密 |
| `tls13_enc` | ssl3_record_tls13.c | 23 | TLS 1.3 AEAD 加密 |
| `ssl3_setup_read_buffer` | ssl3_buffer.c | | 分配读缓冲 |
| `ssl3_setup_write_buffer` | ssl3_buffer.c | | 分配写缓冲 |
| `tls_pad.c` | tls_pad.c | | CBC padding 常量时间处理 |

## 安全特性

1. **CBC 常量时间 MAC 验证** — `tls1_cbc_remove_padding_and_mac()`
2. **Lucky Thirteen 防御** — `orig_len` 用于固定时间 MAC 对比
3. **空片段防御** — BEAST 攻击对策
4. **序号溢出检测** — 8 字节计数器 wrap 检查
5. **连续警告计数** — `MAX_WARN_ALERT_COUNT=5` 防止 alert 泛洪
6. **kTLS 错误映射** — 内核 errno 转换为 TLS alert
