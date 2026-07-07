# OpenSSL Record Layer 分析

## 概述

Record Layer 是 TLS 协议栈最底层，负责将上层协议消息（Handshake、Alert、Application Data）分片、加密后发送到网络，以及从网络读取、解密、重组消息交给上层。

核心源文件：
| 文件 | 职责 |
|------|------|
| `ssl/record/record.h` | 数据结构定义 |
| `ssl/record/rec_layer_s3.c` | 写入路径 (`ssl3_write_bytes`, `do_ssl3_write`) + 读取分发 (`ssl3_read_bytes`) |
| `ssl/record/ssl3_record.c` | 记录解析 (`ssl3_get_record`) + TLS 1.0-1.2 加密 (`tls1_enc`) |
| `ssl/record/ssl3_record_tls13.c` | TLS 1.3 AEAD 加密 (`tls13_enc`) |

---

## 1. 核心数据结构

### SSL3_BUFFER — 原始 I/O 缓冲区
```c
typedef struct ssl3_buffer_st {
    unsigned char *buf;   // 缓冲区指针
    size_t len;           // 缓冲区总大小
    size_t offset;        // 当前写入/读取偏移
    size_t left;          // 剩余待写入/待读取字节数
    size_t app_buffer;    // 是否使用应用层缓冲区(KTLS)
} SSL3_BUFFER;
```
- **wbuf[SSL_MAX_PIPELINES]**: 写缓冲区数组（支持流水线并行加密）
- **rbuf**: 单个读缓冲区

### SSL3_RECORD — 解码后的单条记录
```c
typedef struct ssl3_record_st {
    int type;              // 记录类型: HANDSHAKE(22), ALERT(21), APPLICATION_DATA(23)
    unsigned int rec_version; // 记录版本号
    size_t length;         // 数据长度
    size_t off;            // 已消费偏移
    unsigned char *data;   // 解密后数据指针
    unsigned char *input;  // 原始输入指针
    size_t orig_len;       // 原始加密长度
    int read;              // 是否已被上层消费
} SSL3_RECORD;
```

### RECORD_LAYER — 顶层容器
```c
typedef struct record_layer_st {
    SSL3_BUFFER rbuf;                    // 读缓冲
    SSL3_BUFFER wbuf[SSL_MAX_PIPELINES]; // 写缓冲数组
    SSL3_RECORD rrec[SSL_MAX_PIPELINES]; // 读记录数组
    unsigned char read_sequence[SEQ_NUM_SIZE];   // 8字节读序列号
    unsigned char write_sequence[SEQ_NUM_SIZE];  // 8字节写序列号
    unsigned int rstate;     // 读状态机: SSL_ST_READ_HEADER / SSL_ST_READ_BODY
    size_t numrpipes;        // 当前有效读记录数
    size_t numwpipes;        // 当前写缓冲数
    size_t wnum;             // 部分写入已完成字节数
    /* ... */
} RECORD_LAYER;
```

---

## 2. 写入路径 (Write Path)

### 2.1 入口: `ssl3_write_bytes()` (rec_layer_s3.c:349)

```
应用层 SSL_write(data, len)
  └→ ssl3_write_bytes(s, SSL3_RT_APPLICATION_DATA, data, len)
       ├─ 检查 early_data 限额
       ├─ 处理 KeyUpdate / NewSessionTicket 触发
       ├─ 如果有未完成写入(wb->left != 0) → ssl3_write_pending()
       ├─ 计算分片参数:
       │   • max_send_fragment = 16384 (默认)
       │   • split_send_fragment (可配置)
       │   • maxpipes (流水线数, 默认1)
       └─ 循环分片:
            ├─ numpipes = min(ceil(n/split_fragment), maxpipes)
            ├─ pipelens[j] = 每个pipe的分片长度
            └─ do_ssl3_write(s, type, buf+offset, pipelens, numpipes)
```

**关键常量:**
- `SSL3_RT_MAX_PLAIN_LENGTH` = 16384 (单条记录最大明文)
- `SSL3_RT_HEADER_LENGTH` = 5 字节 (`type[1] + version[2] + length[2]`)
- `SSL3_RT_MAX_TLS13_ENCRYPTED_OVERHEAD` = 256 (含 AEAD tag + content_type + padding)

### 2.2 单条记录构造: `do_ssl3_write()` (rec_layer_s3.c:667)

完整流程:

```
do_ssl3_write(s, type, buf, pipelens[], numpipes, create_empty_fragment)
│
├─ [1] 清零重用检查 + 缓冲分配
│   RECORD_LAYER_write_pending() → ssl3_write_pending() 处理残留
│   ssl3_setup_write_buffer() 确保 wbuf 已分配
│
├─ [2] CBC empty fragment countermeasure (TLS 1.0)
│   if (CBC && need_empty_fragments && app_data):
│     递归调用 do_ssl3_write(..., create_empty_fragment=1)
│     写入 0 字节加密记录作为前缀 (防 BEAST 攻击)
│
├─ [3] 构造记录头 (per pipeline slot j)
│   ├─ version = TLS1_3 时伪装为 TLS1_2 (0x0303)
│   ├─ rectype:
│   │   TLS 1.3 加密时 → 固定 SSL3_RT_APPLICATION_DATA (0x17)
│   │   其他 → 真实 type
│   ├─ WPACKET 写入: [rectype(1)] [version(2)] [sub_packet_u16→长度占位]
│   └─ Explicit IV 空间预留 (TLS 1.1+ CBC/GCM/CCM)
│
├─ [4] 写入明文数据
│   ├─ 压缩 (如果启用, 已废弃)
│   └─ memcpy(thiswr->data ← buf, pipelens[j])
│
├─ [5] TLS 1.3 特殊处理 — 追加真实类型 + padding
│   ├─ WPACKET_put_bytes_u8(thispkt, type)  // 真实类型追加到末尾
│   ├─ record_padding_cb() 或 block_padding 计算 padding
│   └─ WPACKET_memset(thispkt, 0, padding)  // 零填充
│
├─ [6] MAC (Encrypt-then-MAC 之前的 MAC, TLS 1.2 MtE 模式)
│   if (!ETM && mac_size > 0):
│     s->method->ssl3_enc->mac(s, thiswr, mac, 1)
│
├─ [7] 加密
│   ├─ TLS 1.3 / early_data: tls13_enc(s, wr, numpipes, 1, ...)
│   └─ TLS 1.0-1.2: s->method->ssl3_enc->enc(s, wr, numpipes, 1, ...)
│       即 tls1_enc() 或 ssl3_enc()
│
├─ [8] Encrypt-then-MAC (TLS 1.2 ETM 扩展)
│   if (ETM && mac_size > 0):
│     写入 MAC 到密文之后
│
├─ [9] 关闭 WPACKET, 设置 wbuf.left
│   SSL3_BUFFER_set_left(wbuf[j], prefix_len + record_len)
│
└─ [10] 提交发送
    ssl3_write_pending(s, type, buf, totlen)
      └─ BIO_write(s->wbio, wbuf[currbuf]) 逐个缓冲区输出
```

### 2.3 `ssl3_write_pending()` — 非阻塞续传

当 `BIO_write` 返回 EAGAIN 时:
- 保存 `wbuf.offset` 和 `wbuf.left`
- 设置 `s->rwstate = SSL_WRITING`
- 下次 `SSL_write` 调用时继续从 offset 处写入

---

## 3. 读取路径 (Read Path)

### 3.1 入口: `ssl3_read_bytes()` (rec_layer_s3.c:1265)

```
应用层 SSL_read(buf, len)
  └→ ssl3_read_bytes(s, SSL3_RT_APPLICATION_DATA, buf, len)
       ├─ 先检查 handshake_fragment 残留
       ├─ 如果 in_init → 驱动握手状态机
       ├─ 获取已解密记录:
       │   if (num_recs == 0) → ssl3_get_record(s)
       ├─ 根据 rr->type 分发:
       │   ├─ APPLICATION_DATA → 拷贝到用户 buf
       │   ├─ ALERT → 处理 close_notify / fatal
       │   ├─ HANDSHAKE → 触发重协商/post-handshake 消息
       │   └─ 其他 → 错误
       └─ 返回读取字节数
```

### 3.2 记录解析: `ssl3_get_record()` (ssl3_record.c:173)

```
ssl3_get_record(s)
│
├─ [1] 读取 5 字节记录头
│   ssl3_read_n(s, SSL3_RT_HEADER_LENGTH, ...)
│   解析: type(1) + version(2) + length(2)
│
├─ [2] 版本检查
│   ├─ TLS 1.3 加密后: 必须是 0x0303, type 必须是 APPLICATION_DATA
│   ├─ 非 TLS: 检测 HTTP 明文 ("GET ", "POST ", "HEAD ")
│   └─ 版本不匹配 → WRONG_VERSION_NUMBER
│
├─ [3] 长度验证
│   ├─ TLS 1.3: length ≤ 16384 + 256 = 16640
│   └─ TLS 1.2: length ≤ 16384 + 256 + 48(MD) + 1024(compress) ≈ 17408+
│
├─ [4] 读取记录体
│   ssl3_read_n(s, thisrr->length, ...)
│
├─ [5] 流水线: 循环读取多条 APP_DATA 记录 (如果 cipher 支持 pipeline)
│
├─ [6] TLS 1.3 CCS 特殊处理
│   CCS 在 TLS 1.3 中被忽略, 转为空 HANDSHAKE 记录
│
├─ [7] Encrypt-then-MAC 验证 (TLS 1.2 ETM)
│   先验 MAC, 再解密
│
├─ [8] 解密
│   s->method->ssl3_enc->enc(s, rr, num_recs, 0, macbufs, mac_size)
│   ├─ TLS 1.3: tls13_enc() — AEAD 解密 + 验证 tag
│   └─ TLS 1.2: tls1_enc() — CBC/AEAD 解密
│
├─ [9] MAC 验证 (TLS 1.2 MtE 模式)
│   if (!ETM && mac_size > 0):
│     比较计算的 MAC 与记录中的 MAC (constant-time)
│
├─ [10] 解压缩 (如果启用)
│
└─ [11] TLS 1.3 内容类型提取
    ├─ 从尾部找到最后一个非零字节 → 真实 content_type
    ├─ thisrr->type = thisrr->data[end]
    ├─ thisrr->length = end (去掉 type 字节和 padding)
    └─ 验证类型必须是 APP_DATA / ALERT / HANDSHAKE
```

---

## 4. TLS 1.3 加密机制 (tls13_enc)

### 4.1 AEAD-only 设计

TLS 1.3 只使用 AEAD 密码:
- AES-128-GCM (tag=16)
- AES-256-GCM (tag=16)
- AES-128-CCM (tag=16)
- AES-128-CCM-8 (tag=8)
- ChaCha20-Poly1305 (tag=16)

### 4.2 IV 构造 (Per-Record Nonce)

```c
// iv[i] = static_iv[i] XOR sequence_number[i]
for (loop = 0; loop < ivlen; loop++)
    iv[loop] = staticiv[loop] ^ seq[loop];
```
- `static_iv`: 密钥派生时生成的固定 IV (12 字节)
- `seq`: 8 字节序列号, 大端, 左填零到 ivlen
- 每条记录后序列号 +1, 溢出则报错

### 4.3 AAD (Additional Authenticated Data)

```
AAD = record_header[5] = [0x17] [0x03 0x03] [encrypted_length(2)]
```
- 固定 5 字节, 就是线上记录头
- `encrypted_length` = plaintext_length + content_type(1) + padding + tag_length

### 4.4 记录格式

**线上格式 (加密后):**
```
[0x17 (application_data)] [0x03 0x03] [length] [encrypted_payload | tag]
```

**解密后明文布局:**
```
[actual_payload] [real_content_type(1)] [zeros_padding...]
```
- 真实类型隐藏在明文末尾最后一个非零字节
- 外部 header 始终显示 `application_data` (0x17) — 流量分析保护

---

## 5. TLS 1.0-1.2 加密机制 (tls1_enc)

### 5.1 CBC 模式

```
加密: plaintext + MAC + CBC_padding → ciphertext
解密: ciphertext → plaintext + MAC + padding → 验证 MAC + padding
```

- **TLS 1.0**: IV = 上一条记录的最后一个密文块 (BEAST 漏洞)
- **TLS 1.1+**: Explicit IV = 随机生成, 前置于密文 (每条记录独立)
- **CBC padding**: 最后 N 字节值为 N-1 (如 `03 03 03 03`)

### 5.2 AEAD 模式 (GCM/CCM)

```c
// AAD (13 bytes) = seq(8) + type(1) + version(2) + length(2)
buf[0..7] = sequence_number;
buf[8] = record_type;
buf[9..10] = version;
buf[11..12] = plaintext_length;

EVP_CIPHER_CTX_ctrl(ds, EVP_CTRL_AEAD_TLS1_AAD, 13, buf);
```

- Explicit nonce (8 bytes) 前置于密文
- Tag (16 bytes) 追加于密文末尾
- 注意: TLS 1.2 AEAD 的 AAD 包含 sequence number, 与 TLS 1.3 不同

### 5.3 对比: TLS 1.2 vs TLS 1.3

| 特性 | TLS 1.2 | TLS 1.3 |
|------|---------|---------|
| 密码类型 | CBC+HMAC / AEAD | 仅 AEAD |
| IV 构造 | Explicit IV (前置) | static_iv XOR seq (隐式) |
| AAD | seq(8)+type(1)+ver(2)+len(2) = 13B | record_header = 5B |
| MAC | 独立 HMAC 或 AEAD tag | 仅 AEAD tag |
| 内容类型 | 明文 header | 隐藏在加密载荷末尾 |
| Padding | CBC padding (0-255) | 任意长度零填充 |
| 序列号传输 | AEAD 时在 AAD 中 | 不传输, XOR 进 nonce |

---

## 6. 流水线 (Pipeline) 机制

### 6.1 原理

允许同时加密/解密多条记录, 利用 CPU 指令级并行 (如 AES-NI pipeline):

```c
// 写入: 将大数据分为多个 pipeline slots
numpipes = min(ceil(data_len / split_send_fragment), maxpipes);
for (j = 0; j < numpipes; j++)
    pipelens[j] = per_pipe_length;
do_ssl3_write(s, type, buf, pipelens, numpipes, ...);

// 读取: 循环读取多条 APP_DATA 记录
do {
    thisrr = &rr[num_recs++];
    // 读取并解析一条记录...
} while (num_recs < max_recs
         && type == APPLICATION_DATA
         && cipher_supports_pipeline
         && ssl3_record_app_data_waiting(s));
```

### 6.2 条件

Pipeline 仅在以下条件同时满足时启用:
1. `s->max_pipelines > 1` (用户配置)
2. `EVP_CIPH_FLAG_PIPELINE` 标志位设置 (cipher 支持)
3. 使用 Explicit IV (TLS 1.1+)
4. 不是 TLS 1.3 (TLS 1.3 用独立的 pipeline 逻辑)

---

## 7. Empty Fragment 防御 (BEAST Countermeasure)

针对 TLS 1.0 CBC 的 Known-IV 弱点:

```c
// rec_layer_s3.c:734
if (s->s3.need_empty_fragments && type == SSL3_RT_APPLICATION_DATA) {
    // 递归调用, 先发送一个 0 字节加密记录
    do_ssl3_write(s, type, buf, &tmppipelen=0, 1, create_empty_fragment=1, &prefix_len);
}
```

- 在真实数据记录之前发送一个空的加密记录
- 空记录的密文最后一块成为下一条记录的 IV → 打破可预测 IV
- 仅 TLS 1.0 + CBC + `SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS` 未设置时生效

---

## 8. 序列号管理

```c
// 8 字节大端序列号
unsigned char read_sequence[8];
unsigned char write_sequence[8];

// 每条记录后递增
for (i = 7; i >= 0; i--) {
    ++seq[i];
    if (seq[i] != 0) break;
}
// 如果所有 8 字节溢出为 0 → fatal error
```

- 读/写各自独立计数
- 新连接初始化为 0
- KeyUpdate 后重置为 0
- TLS 1.3: 序列号不在线上传输, 仅 XOR 进 nonce
- TLS 1.2 AEAD: 序列号作为 AAD 一部分

---

## 9. KTLS (Kernel TLS) 集成

当系统支持 KTLS 时:
```c
if (BIO_get_ktls_send(s->wbio)) {
    // 跳过用户空间加密
    // 直接将明文 buf 设置为 wbuf, 内核负责加密
    SSL3_BUFFER_set_buf(&s->rlayer.wbuf[0], (unsigned char *)buf);
    goto wpacket_init_complete;
}
```

- 写入: 内核自动添加记录头 + 加密
- 读取: 内核自动解密, 用户空间跳过 `skip_decryption`
- 控制消息 (Alert): 通过 `BIO_set_ktls_ctrl_msg()` 特殊处理

---

## 10. 非阻塞写入与重试

```
SSL_write(data, 100)
  → ssl3_write_bytes()
    → do_ssl3_write() 加密成功
      → ssl3_write_pending()
        → BIO_write() 返回 EAGAIN (只写了 50 字节)
          → 保存: wbuf.offset += 50, wbuf.left -= 50
          → 设置: s->rwstate = SSL_WRITING
          → 返回 WANT_WRITE 给应用

应用重试:
SSL_write(data, 100)  ← 必须是相同 buf 和 len!
  → ssl3_write_bytes()
    → wb->left != 0
      → ssl3_write_pending() 从上次 offset 继续写
```

**约束:**
- `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`: 允许 buf 地址变化
- `SSL_MODE_ENABLE_PARTIAL_WRITE`: 允许部分写入即返回成功

---

## 11. 记录大小限制

| 常量 | 值 | 含义 |
|------|-----|------|
| `SSL3_RT_MAX_PLAIN_LENGTH` | 16384 | 最大明文载荷 |
| `SSL3_RT_HEADER_LENGTH` | 5 | 记录头大小 |
| `SSL3_RT_MAX_TLS13_ENCRYPTED_OVERHEAD` | 256 | TLS 1.3 加密开销上限 |
| `SSL3_RT_MAX_TLS13_ENCRYPTED_LENGTH` | 16640 | TLS 1.3 最大密文 (16384+256) |
| `SSL3_RT_MAX_ENCRYPTED_OVERHEAD` | 256+48 | TLS 1.2 加密开销 (含 MAC) |
| `max_send_fragment` | 可配置 | 实际发送分片大小 (≤16384) |
| `split_send_fragment` | 可配置 | Pipeline 内分片大小 |

---

## 12. 完整数据流

### 写入方向
```
App → SSL_write(plaintext, len)
  → ssl3_write_bytes: 分片为 ≤max_send_fragment 块
    → do_ssl3_write (per fragment):
      1. 构造 5 字节记录头 (type/version/length placeholder)
      2. [TLS 1.3] 追加真实类型字节 + 零 padding
      3. [TLS 1.2 MtE] 计算并追加 MAC
      4. 加密 (tls1_enc / tls13_enc)
      5. [TLS 1.2 ETM] 计算并追加 MAC
      6. 回填 length 字段
    → ssl3_write_pending:
      → BIO_write → 网络
```

### 读取方向
```
网络 → BIO_read
  → ssl3_get_record:
    1. ssl3_read_n: 读取 5 字节记录头
    2. 解析 type / version / length
    3. ssl3_read_n: 读取 length 字节密文
    4. [TLS 1.2 ETM] 验证 MAC
    5. 解密 (tls1_enc / tls13_enc)
    6. [TLS 1.2 MtE] 验证 MAC
    7. [TLS 1.3] 去除 padding, 提取真实类型
  → ssl3_read_bytes:
    按 type 分发给上层 (handshake/alert/app_data)
  → App ← SSL_read(buf, len)
```
