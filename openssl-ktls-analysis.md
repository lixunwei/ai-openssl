# OpenSSL kTLS 内核 TLS 加速机制分析

## 概述

kTLS (Kernel TLS) 将 TLS 记录层的加密/解密操作卸载到 Linux/FreeBSD 内核中执行，
绕过用户态的加解密路径，实现零拷贝数据传输。OpenSSL 通过 BIO 控制命令与内核 TLS
模块交互，在握手完成后将密钥材料传递给内核，后续数据传输由内核直接加密。

## 架构总览

```
                    ┌─────────────────────────────────────────┐
                    │           Application                    │
                    │     SSL_write() / SSL_read()            │
                    └──────────────┬──────────────────────────┘
                                   │
                    ┌──────────────▼──────────────────────────┐
                    │         OpenSSL SSL Layer                │
                    │   (握手 + 控制消息仍在用户态)            │
                    └──────────────┬──────────────────────────┘
                                   │ BIO_write(plaintext)
                    ┌──────────────▼──────────────────────────┐
                    │     Socket BIO (bss_sock.c)              │
                    │  BIO_FLAGS_KTLS_TX / BIO_FLAGS_KTLS_RX  │
                    └──────────────┬──────────────────────────┘
                                   │ write()/sendmsg()
                    ┌──────────────▼──────────────────────────┐
                    │        Linux Kernel TLS Module           │
                    │  setsockopt(SOL_TLS, TLS_TX/TLS_RX)     │
                    │  加密 → 封装 TLS record → TCP 发送      │
                    └─────────────────────────────────────────┘
```

## 启用条件

kTLS 激活需要满足以下所有条件（`t1_enc.c:436-446`, `tls13_enc.c:691-706`）：

| 条件 | 代码 |
|------|------|
| 用户显式开启 | `s->options & SSL_OP_ENABLE_KTLS` (`ssl.h.in:332`) |
| 不使用压缩 | `!s->compress` |
| 最大分片大小 | `ssl_get_max_send_fragment(s) == SSL3_RT_MAX_PLAIN_LENGTH` (16384) |
| 支持的密码套件 | `ktls_check_supported_cipher(s, c, dd)` |
| TLS 1.3 无 record padding | `s->record_padding_cb == NULL` (仅 TLS 1.3) |

**用户 API**:
```c
SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);  // SSL_OP_BIT(3)
```

## 支持的密码套件

### Linux 内核版本要求（`ktls.h:202-224`）

| 密码套件 | 最低内核版本 | 宏定义 |
|----------|-------------|--------|
| AES-128-GCM | 4.13 | `OPENSSL_KTLS_AES_GCM_128` |
| AES-256-GCM | 5.1 | `OPENSSL_KTLS_AES_GCM_256` |
| AES-128-CCM | 5.2 | `OPENSSL_KTLS_AES_CCM_128` |
| ChaCha20-Poly1305 | 5.11 | `OPENSSL_KTLS_CHACHA20_POLY1305` |
| TLS 1.3 支持 | 5.1 | `OPENSSL_KTLS_TLS13` |
| RX (接收方向) | 4.17 | 否则定义 `OPENSSL_NO_KTLS_RX` |

### FreeBSD
- AES-128-GCM, AES-256-GCM
- 还支持 AES-CBC + HMAC-SHA1/SHA256/SHA384（仅 CBC 模式下 non-ETM）

## 内核 TLS 激活流程

### 第一步：注册 ULP（`ktls.h:271-273`）

```c
// Linux: 注册 "tls" Upper Layer Protocol
static ossl_inline int ktls_enable(int fd)
{
    return setsockopt(fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) ? 0 : 1;
}
```

这一步将 TCP socket 的 send/recv handler 替换为 TLS-aware 版本。

### 第二步：配置密钥材料（`ktls.c:157-242`）

`ktls_configure_crypto()` 填充 `ktls_crypto_info_t` 联合体：

```c
struct tls_crypto_info_all {
    union {
        struct tls12_crypto_info_aes_gcm_128 gcm128;
        struct tls12_crypto_info_aes_gcm_256 gcm256;
        struct tls12_crypto_info_aes_ccm_128 ccm128;
        struct tls12_crypto_info_chacha20_poly1305 chacha20poly1305;
    };
    size_t tls_crypto_info_len;
};
```

每种结构体包含：
- `info.cipher_type` — 算法标识
- `info.version` — TLS 版本
- `iv` — 显式 nonce 部分
- `salt` — 隐式 IV (固定前缀)
- `key` — 对称密钥
- `rec_seq` — 当前记录序号

### 第三步：setsockopt 传递给内核（`ktls.h:284-288`）

```c
static ossl_inline int ktls_start(int fd, ktls_crypto_info_t *crypto_info, int is_tx)
{
    return setsockopt(fd, SOL_TLS, is_tx ? TLS_TX : TLS_RX,
                      crypto_info, crypto_info->tls_crypto_info_len) ? 0 : 1;
}
```

### 第四步：BIO 标记（`bss_sock.c:185-190`）

```c
case BIO_CTRL_SET_KTLS:
    crypto_info = (ktls_crypto_info_t *)ptr;
    ret = ktls_start(b->num, crypto_info, num);  // num = is_tx
    if (ret)
        BIO_set_ktls_flag(b, num);  // 设置 BIO_FLAGS_KTLS_TX 或 BIO_FLAGS_KTLS_RX
    break;
```

## BIO 集成层

### 控制命令（`include/internal/bio.h:41-72`）

| 命令 | 编号 | 作用 |
|------|------|------|
| `BIO_CTRL_SET_KTLS` | 72 | 传递 crypto_info，调用 ktls_start |
| `BIO_CTRL_GET_KTLS_SEND` | 73 | 查询发送方向是否已启用 kTLS |
| `BIO_CTRL_SET_KTLS_TX_SEND_CTRL_MSG` | 74 | 设置下一次 write 为控制消息 |
| `BIO_CTRL_CLEAR_KTLS_TX_CTRL_MSG` | 75 | 清除控制消息标志 |
| `BIO_CTRL_GET_KTLS_RECV` | 76 | 查询接收方向是否已启用 kTLS |

### 标志位

```c
#define BIO_FLAGS_KTLS_TX          0x800   // 发送方向已卸载
#define BIO_FLAGS_KTLS_TX_CTRL_MSG 0x1000  // 下一次写入是控制消息
#define BIO_FLAGS_KTLS_RX          0x2000  // 接收方向已卸载
```

## TLS 1.2 激活路径（`t1_enc.c:436-508`）

```
tls1_change_cipher_state()
  └─ 在设置完 EVP_CIPHER_CTX 之后
      ├─ 检查 SSL_OP_ENABLE_KTLS + 压缩 + 分片大小
      ├─ ktls_check_supported_cipher()
      ├─ BIO_flush(bio)  ← 确保无残留数据
      ├─ 检查不允许 renegotiation（已启用 kTLS 后）
      ├─ 获取 rl_sequence（记录序号）
      ├─ count_unprocessed_records()  ← 调整 RX 方向序号
      ├─ ktls_configure_crypto()
      └─ BIO_set_ktls(bio, &crypto_info, is_tx)
          └─ 成功后: ssl3_release_write_buffer() + SSL_OP_NO_RENEGOTIATION
```

**关键点**：kTLS 启用后禁止重协商 (`SSL_OP_NO_RENEGOTIATION`)，因为内核无法处理密钥切换。

## TLS 1.3 激活路径（`tls13_enc.c:689-728`）

```
tls13_change_cipher_state(which = SSL3_CC_APPLICATION | SSL3_CC_WRITE)
  └─ 仅在 APPLICATION 阶段的 WRITE 方向激活
      ├─ 检查 SSL_OP_ENABLE_KTLS + 分片 + record_padding_cb
      ├─ ktls_check_supported_cipher()
      ├─ BIO_flush(bio)
      ├─ ktls_configure_crypto()
      └─ BIO_set_ktls(bio, &crypto_info, SSL3_CC_WRITE)
```

**TLS 1.3 限制**：
- 仅支持 **发送方向 (TX)**（当前版本不支持 TLS 1.3 RX kTLS）
- 仅在 Application Traffic 密钥阶段激活（Handshake 阶段不卸载）
- 不支持 record padding callback

## 记录层适配

### 发送路径（`rec_layer_s3.c:767-778, 1189-1194`）

kTLS TX 模式下的数据发送：

```c
// 直接使用应用程序缓冲区（零拷贝）
if (BIO_get_ktls_send(s->wbio)) {
    SSL3_BUFFER_set_buf(&s->rlayer.wbuf[0], (unsigned char *)buf);
    SSL3_BUFFER_set_offset(&s->rlayer.wbuf[0], 0);
    SSL3_BUFFER_set_app_buffer(&s->rlayer.wbuf[0], 1);
    goto wpacket_init_complete;  // 跳过 TLS header 构造
}
```

**控制消息处理**（非 APPLICATION_DATA，如 Alert/Handshake）：
```c
if (BIO_get_ktls_send(s->wbio) && type != SSL3_RT_APPLICATION_DATA) {
    BIO_flush(s->wbio);                    // 先刷空缓冲
    BIO_set_ktls_ctrl_msg(s->wbio, type);  // 告诉内核下一条是控制消息
}
// 然后 BIO_write() → 内核用 sendmsg + cmsg 发送特殊 record_type
```

内核通过 `cmsg` 辅助数据的 `TLS_SET_RECORD_TYPE` 来设置非 APPLICATION_DATA 的记录类型。

### 接收路径（`ssl3_record.c:214-230, 521-522`）

kTLS RX 模式下：
```c
// 内核解密失败映射到 errno
case EBADMSG:   → SSL_AD_BAD_RECORD_MAC
case EMSGSIZE:  → SSL_AD_RECORD_OVERFLOW  
case EINVAL:    → SSL_AD_PROTOCOL_VERSION

// kTLS 已解密的记录跳过用户态解密
if (BIO_get_ktls_recv(s->rbio) && !is_ktls_left)
    goto skip_decryption;
```

`ktls_read_record()` 通过 `recvmsg()` 接收数据，内核已解密并剥离 IV/Tag，
然后手动拼装一个 5 字节 TLS record header 以兼容 OpenSSL 上层解析。

## 零拷贝 sendfile（`ssl_lib.c:2051-2098`）

kTLS 的核心优势之一：支持 `SSL_sendfile()` 直接从文件描述符发送加密数据：

```c
ossl_ssize_t SSL_sendfile(SSL *s, int fd, off_t offset, size_t size, int flags)
{
    if (!BIO_get_ktls_send(s->wbio))    // 必须已启用 kTLS TX
        return -1;
    BIO_flush(s->wbio);                 // 刷空写缓冲
    ret = ktls_sendfile(SSL_get_wfd(s), fd, offset, size, flags);
    // Linux: sendfile(wfd, fd, &offset, size)
    // FreeBSD: sendfile(fd, wfd, offset, size, ...)
}
```

**数据流**: 文件 → 内核页缓存 → 内核 TLS 加密 → TCP 发送，全程不进入用户态。

## 序号同步：count_unprocessed_records（`t1_enc.c:110-132`）

启用 kTLS RX 时，可能有些记录已经被读入用户态 buffer 但还未处理，需要调整序号：

```c
static int count_unprocessed_records(SSL *s)
{
    SSL3_BUFFER *rbuf = RECORD_LAYER_get_rbuf(&s->rlayer);
    // 遍历 rbuf 中剩余的完整 TLS records
    // 每找到一条 → count++
    // 将 rec_seq 递增 count 次
}
```

这确保内核从正确的序号开始解密后续记录。

## Key Update 与 kTLS 的冲突

TLS 1.3 的 Key Update 会更换密钥，但当前版本 kTLS：
- **TX**：只在 Application 密钥阶段激活，Key Update 后需要重新配置内核密钥（或回退到用户态加密）
- **RX**：TLS 1.3 不支持 kTLS RX，所以不存在此问题
- TLS 1.2 kTLS 启用后直接禁止 renegotiation（`SSL_OP_NO_RENEGOTIATION`）

## 平台差异总结

| 特性 | Linux | FreeBSD |
|------|-------|---------|
| ULP 注册 | `setsockopt(SOL_TCP, TCP_ULP, "tls")` | 不需要 |
| 密钥设置 | `setsockopt(SOL_TLS, TLS_TX/TLS_RX, ...)` | `setsockopt(IPPROTO_TCP, TCP_TXTLS_ENABLE/TCP_RXTLS_ENABLE, ...)` |
| 控制消息 | `sendmsg()` + `cmsg_level=SOL_TLS` | `sendmsg()` + `cmsg_level=IPPROTO_TCP` |
| 接收 | `recvmsg()` + `TLS_GET_RECORD_TYPE` | `recvmsg()` + `tls_get_record` 结构 |
| sendfile | `sendfile(wfd, fd, &off, size)` | `sendfile(fd, wfd, off, size, NULL, &sbytes, flags)` |
| 支持的算法 | GCM/CCM/ChaCha20 (AEAD only) | GCM + AES-CBC-HMAC |
| TLS 1.3 | 支持 (≥5.1) | 支持 |

## 关键源文件

| 文件 | 内容 |
|------|------|
| `include/internal/ktls.h` | 平台抽象层：ktls_enable, ktls_start, ktls_send_ctrl_message, ktls_read_record, ktls_sendfile |
| `ssl/ktls.c` | ktls_check_supported_cipher, ktls_configure_crypto (填充 crypto_info 结构) |
| `include/internal/bio.h:41-72` | BIO kTLS 控制命令和标志位定义 |
| `crypto/bio/bss_sock.c:184-204` | Socket BIO 处理 kTLS ctrl 命令 |
| `ssl/t1_enc.c:436-508` | TLS 1.2 kTLS 激活逻辑 |
| `ssl/tls13_enc.c:689-728` | TLS 1.3 kTLS 激活逻辑 (TX only) |
| `ssl/record/rec_layer_s3.c:767,1189` | 记录层发送适配 (零拷贝 + ctrl msg) |
| `ssl/record/ssl3_record.c:214,521` | 记录层接收适配 (skip_decryption + errno 映射) |
| `ssl/ssl_lib.c:2051-2098` | SSL_sendfile() 公共 API |

## 性能优势

1. **零拷贝 TX**：应用缓冲区直接传递给内核加密，无 memcpy
2. **sendfile 加速**：文件 → 加密 → TCP 全程内核态
3. **减少系统调用**：无需用户态构造 TLS record header
4. **减少上下文切换**：加密在内核完成，避免用户/内核态切换
5. **利用硬件加速**：内核可利用 AES-NI 等硬件加速指令

## Key Update 与 kTLS 的交互（深入分析）

### 问题本质

TLS 1.3 允许在连接生命周期内通过 KeyUpdate 消息轮换加密密钥。但 kTLS 将密钥
设置到内核后，内核无法感知用户态的密钥变更。这产生了根本性矛盾。

### 当前版本的处理策略

**策略：kTLS 仅在 TX 方向激活，且 Key Update 后内核密钥不更新。**

分析 `tls13_update_key()`（`tls13_enc.c:742-790`）的行为：

```c
int tls13_update_key(SSL *s, int sending)
{
    // 1. 获取当前 app_traffic_secret
    insecret = sending ? s->server_app_traffic_secret 
                       : s->client_app_traffic_secret;
    
    // 2. 标记写状态无效
    s->statem.enc_write_state = ENC_WRITE_STATE_INVALID;
    
    // 3. 重置序号
    RECORD_LAYER_reset_write_sequence(&s->rlayer);
    
    // 4. 派生新密钥并设置到 EVP cipher context
    derive_secret_key_and_iv(s, sending, md, cipher, insecret, NULL,
                             "traffic upd", ..., secret, key, iv, ciph_ctx);
    
    // 5. 更新 secret 为新 secret
    memcpy(insecret, secret, hashlen);
    
    // 6. 标记写状态有效
    s->statem.enc_write_state = ENC_WRITE_STATE_VALID;
}
```

**关键观察**：此函数完全不涉及 kTLS/BIO 操作。它只更新了用户态 `EVP_CIPHER_CTX`。

### 发送 KeyUpdate 消息本身

KeyUpdate 是一个 Handshake 消息（`SSL3_RT_HANDSHAKE`, record_type=22）：

```c
// rec_layer_s3.c:1189-1194
if (BIO_get_ktls_send(s->wbio) && type != SSL3_RT_APPLICATION_DATA) {
    BIO_flush(s->wbio);
    BIO_set_ktls_ctrl_msg(s->wbio, type);  // 设置 cmsg 的 record_type=22
}
// 接着 BIO_write() → sendmsg() 通过 cmsg 发送非 APPLICATION_DATA 记录
```

所以 KeyUpdate 消息通过 kTLS 的控制消息机制（`sendmsg` + `cmsg_level=SOL_TLS` +
`TLS_SET_RECORD_TYPE`）以 Handshake record 形式加密发送，**使用的仍是旧密钥**。

### Key Update 后的数据写入

执行顺序：
1. `tls_construct_key_update()` — 构造 KeyUpdate 消息
2. `statem_flush(s)` — 确保 KeyUpdate 已发送
3. `tls13_update_key(s, 1)` — 更新用户态 EVP context 为新密钥
4. 后续 `SSL_write()` 继续通过 kTLS 发送

**这里的矛盾**：步骤 4 后，用户态密钥已更新为 N+1 代，但内核 kTLS 仍使用 N 代密钥。

### 分析记录层写路径

```c
// rec_layer_s3.c:767 - kTLS TX 直接使用应用缓冲区
if (BIO_get_ktls_send(s->wbio)) {
    SSL3_BUFFER_set_buf(&wbuf[0], (unsigned char *)buf);  // 零拷贝
    goto wpacket_init_complete;  // 跳过 TLS header 构造
}

// rec_layer_s3.c:935-936 - kTLS TX 跳过 TLS 1.3 内容类型追加
if (SSL_TREAT_AS_TLS13(s)
        && !BIO_get_ktls_send(s->wbio)  // kTLS时不走此分支
        && s->enc_write_ctx != NULL ...) {
    // 追加 content_type byte (TLS 1.3 record layer)
}

// rec_layer_s3.c:1056 - kTLS TX 跳过用户态加密
if (BIO_get_ktls_send(s->wbio))
    goto mac_done;  // 跳过 EVP 加密
```

**结论**：当 `BIO_FLAGS_KTLS_TX` 被设置后，所有后续写入都跳过用户态加密，
直接由内核处理。内核使用的是 setsockopt 时设置的密钥（N 代），不会自动更新。

### 实际行为：Key Update 导致 kTLS 失效

在这个版本的 OpenSSL 中，TLS 1.3 kTLS 的行为是：

```
时间线：
┌──────────────────────────────────────────────────────────────────┐
│ 1. 握手完成 → tls13_change_cipher_state(APPLICATION|WRITE)     │
│    └─ BIO_set_ktls() 成功 → 内核持有 Key_N                      │
│                                                                  │
│ 2. 应用数据传输（kTLS TX 加密，零拷贝）                          │
│                                                                  │
│ 3. SSL_key_update() 或 收到 KeyUpdate(requested)                │
│    ├─ 发送 KeyUpdate msg（via ktls ctrl_msg, 用 Key_N 加密）    │
│    └─ tls13_update_key(s, 1): EVP ctx → Key_N+1                 │
│                                                                  │
│ 4. 后续 SSL_write()                                             │
│    ├─ BIO_get_ktls_send(wbio) == TRUE                           │
│    ├─ 跳过用户态加密                                             │
│    └─ 内核仍用 Key_N 加密 ← ❌ 错误！对端期望 Key_N+1          │
└──────────────────────────────────────────────────────────────────┘
```

### 实际保护机制

在实际部署中，这个问题通过以下方式避免：

1. **kTLS 仅激活 TX 的 APPLICATION 密钥**（`tls13_enc.c:691-692`）：
   ```c
   if (!(which & SSL3_CC_WRITE)
           || !(which & SSL3_CC_APPLICATION)  // 只在 APPLICATION 阶段
           || (s->options & SSL_OP_ENABLE_KTLS) == 0)
       goto skip_ktls;
   ```

2. **OpenSSL 当前版本（3.0.x）不会主动发起 Key Update 当 kTLS 活跃时**：
   - `SSL_key_update()` API 不检查 kTLS 状态
   - 但在正常 HTTPS 服务器场景下，Key Update 很少被触发
   - 如果对端发来 KeyUpdate(requested)，OpenSSL 会处理但产生数据完整性错误

3. **Linux 内核 5.x+ 的 TLS_TX_ZEROCOPY_RO 改进**：
   较新内核支持在 setsockopt 时更新密钥（重复调用 `setsockopt(SOL_TLS, TLS_TX, ...)`），
   但 **OpenSSL 3.0.x 并未实现此路径**。

### 与 OpenSSL 3.2+ 的对比

在更新版本的 OpenSSL（3.2+）中，Record Layer 被重构为可插拔架构（`OSSL_RECORD_METHOD`），
kTLS 作为独立的 record method 实现。Key Update 时：
- 新的 record layer 会检测到密钥变更
- 调用 `setsockopt` 重新配置内核密钥
- 或者回退到用户态加密

### 风险总结

| 场景 | 结果 |
|------|------|
| 服务端启用 kTLS TX，不触发 Key Update | ✅ 正常工作 |
| 服务端启用 kTLS TX，客户端发送 KeyUpdate(requested) | ❌ 后续数据用旧密钥加密 |
| 服务端启用 kTLS TX，应用调用 SSL_key_update() | ❌ 同上 |
| kTLS RX（TLS 1.3 不支持） | N/A |
| TLS 1.2 kTLS + SSL_OP_NO_RENEGOTIATION | ✅ 强制禁止密钥变更 |

### 安全建议

1. 使用 kTLS 时确保不会触发 Key Update（短连接、无长期会话）
2. TLS 1.2 场景更安全（kTLS 自动设置 `SSL_OP_NO_RENEGOTIATION`）
3. 升级到 OpenSSL 3.2+ 获得正确的 Key Update + kTLS 支持

## 限制

1. 仅支持 AEAD 密码套件（Linux）或 AEAD + CBC-HMAC（FreeBSD）
2. 不支持压缩
3. 不支持 TLS 重协商（1.2）
4. TLS 1.3 当前仅支持发送方向
5. 不支持 record padding（1.3）
6. 必须使用最大分片大小 (16384)
7. Key Update 后密钥不同步（3.0.x 版本的已知限制）
