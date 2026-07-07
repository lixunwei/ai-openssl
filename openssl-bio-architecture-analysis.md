# OpenSSL BIO 抽象 I/O 层 — 链式过滤器架构分析

## 1. 架构概述

BIO (Basic I/O abstraction) 是 OpenSSL 的统一 I/O 层，采用 **Unix 管道** 风格的链式过滤器架构：

```
应用层
  │ BIO_read/BIO_write
  ▼
┌──────────┐     ┌──────────┐     ┌──────────┐
│ BIO_SSL  │────→│BIO_BUFFER│────→│BIO_SOCKET│
│ (filter) │     │ (filter) │     │ (source) │
└──────────┘     └──────────┘     └──────────┘
  TLS 加解密       读写缓冲         TCP socket
```

**设计原则**：
- **Source/Sink BIO**: 数据的实际来源/目标 (file, socket, memory)
- **Filter BIO**: 数据处理中间层 (buffer, SSL, base64, digest)
- **链式组合**: `BIO_push()` 将多个 BIO 串成管道
- **统一接口**: 所有 BIO 通过相同的 read/write/ctrl 接口操作

## 2. 核心数据结构

### 2.1 BIO 实例 (bio_local.h:115)

```c
struct bio_st {
    OSSL_LIB_CTX *libctx;           // OpenSSL 库上下文
    const BIO_METHOD *method;        // 虚函数表 (类型行为)
    BIO_callback_fn_ex callback_ex;  // 全局回调 (调试/审计)
    char *cb_arg;                    // 回调参数

    int init;                        // 是否已初始化
    int shutdown;                    // 关闭时是否释放底层资源
    int flags;                       // 状态标志 (retry, RWS, kTLS)
    int retry_reason;                // 重试原因码
    int num;                         // 数字参数 (如 fd)
    void *ptr;                       // 私有数据指针 (类型特定状态)

    struct bio_st *next_bio;         // 链表: 下一个 BIO (更底层)
    struct bio_st *prev_bio;         // 链表: 上一个 BIO (更上层)

    CRYPTO_REF_COUNT references;     // 引用计数
    uint64_t num_read;               // 读统计
    uint64_t num_write;              // 写统计
    CRYPTO_EX_DATA ex_data;          // 扩展数据
    CRYPTO_RWLOCK *lock;
};
```

### 2.2 BIO_METHOD 虚函数表 (internal/bio.h:17)

```c
struct bio_method_st {
    int type;                                          // BIO 类型标识
    char *name;                                        // 类型名称 (调试用)
    int (*bwrite)(BIO *, const char *, size_t, size_t *);  // 写 (新式)
    int (*bwrite_old)(BIO *, const char *, int);           // 写 (兼容)
    int (*bread)(BIO *, char *, size_t, size_t *);         // 读 (新式)
    int (*bread_old)(BIO *, char *, int);                  // 读 (兼容)
    int (*bputs)(BIO *, const char *);                     // 写字符串
    int (*bgets)(BIO *, char *, int);                      // 读一行
    long (*ctrl)(BIO *, int, long, void *);                // 控制命令
    int (*create)(BIO *);                                  // 构造函数
    int (*destroy)(BIO *);                                 // 析构函数
    long (*callback_ctrl)(BIO *, int, BIO_info_cb *);      // 回调控制
};
```

## 3. BIO 类型分类

### Source/Sink BIO (0x0400)
| 类型 | 标识 | 文件 | 说明 |
|------|------|------|------|
| BIO_TYPE_MEM | 1 | bss_mem.c | 内存缓冲区 |
| BIO_TYPE_FILE | 2 | bss_file.c | FILE* 文件 |
| BIO_TYPE_FD | 4 | bss_fd.c | 文件描述符 |
| BIO_TYPE_SOCKET | 5 | bss_sock.c | TCP socket |
| BIO_TYPE_CONNECT | 12 | bss_conn.c | 主动连接 socket |
| BIO_TYPE_ACCEPT | 13 | bss_acpt.c | 监听 socket |
| BIO_TYPE_BIO | 19 | bss_bio.c | BIO pair (管道) |
| BIO_TYPE_DGRAM | 21 | bss_dgram.c | UDP datagram |

### Filter BIO (0x0200)
| 类型 | 标识 | 文件 | 说明 |
|------|------|------|------|
| BIO_TYPE_SSL | 7 | ssl/bio_ssl.c | TLS 加解密 |
| BIO_TYPE_MD | 8 | crypto/evp/ | 摘要计算 |
| BIO_TYPE_BUFFER | 9 | bf_buff.c | 缓冲 I/O |
| BIO_TYPE_CIPHER | 10 | crypto/evp/ | 对称加解密 |
| BIO_TYPE_BASE64 | 11 | crypto/evp/ | Base64 编解码 |
| BIO_TYPE_LINEBUFFER | 20 | bf_lbuf.c | 行缓冲 |
| BIO_TYPE_ASN1 | 22 | — | ASN.1 编解码 |
| BIO_TYPE_COMP | 23 | — | 压缩 |

## 4. 链式操作

### 4.1 BIO_push — 构建管道

```c
// crypto/bio/bio_lib.c:632-647
BIO *BIO_push(BIO *b, BIO *bio) {
    BIO *lb = b;
    // 找到 b 链的末尾
    while (lb->next_bio != NULL)
        lb = lb->next_bio;
    // 将 bio 挂在末尾
    lb->next_bio = bio;
    if (bio != NULL)
        bio->prev_bio = lb;
    // 通知 b 链发生变化
    BIO_ctrl(b, BIO_CTRL_PUSH, 0, lb);
    return b;
}
```

### 4.2 BIO_pop — 分离头部

```c
// crypto/bio/bio_lib.c:650-668
BIO *BIO_pop(BIO *b) {
    BIO *ret = b->next_bio;
    BIO_ctrl(b, BIO_CTRL_POP, 0, b);
    // 从双向链表中摘除
    if (b->prev_bio != NULL)
        b->prev_bio->next_bio = b->next_bio;
    if (b->next_bio != NULL)
        b->next_bio->prev_bio = b->prev_bio;
    b->next_bio = NULL;
    b->prev_bio = NULL;
    return ret;
}
```

### 4.3 BIO_free_all — 递归释放

```c
// crypto/bio/bio_lib.c:735-749
void BIO_free_all(BIO *bio) {
    while (bio != NULL) {
        b = bio;
        ref = b->references;
        bio = bio->next_bio;
        BIO_free(b);
        if (ref > 1) break;  // 有其他引用，停止
    }
}
```

## 5. 数据流转机制

### 5.1 Filter BIO 的转发模式 (以 buffer_read 为例)

```c
// crypto/bio/bf_buff.c:87-155
static int buffer_read(BIO *b, char *out, int outl) {
    ctx = (BIO_F_BUFFER_CTX *)b->ptr;

    // 1. 先从自身缓冲区取数据
    if (ctx->ibuf_len != 0) {
        memcpy(out, &ctx->ibuf[ctx->ibuf_off], i);
        ctx->ibuf_off += i;
        ctx->ibuf_len -= i;
    }

    // 2. 大块读取: 直接透传给下层 (bypass 缓冲)
    if (outl > ctx->ibuf_size) {
        i = BIO_read(b->next_bio, out, outl);  // ← 递归调用下层
        BIO_copy_next_retry(b);                 // 传播 retry 状态
    }

    // 3. 正常读取: 填充缓冲区
    i = BIO_read(b->next_bio, ctx->ibuf, ctx->ibuf_size);
    goto start;  // 从缓冲区取
}
```

### 5.2 数据流向

```
BIO_read(ssl_bio, buf, len)
  │
  ├── ssl_bio->method->bread()
  │   = ssl_read()
  │     └── SSL_read_internal(ssl, buf, len)
  │         └── record_layer → 解密 → 返回明文
  │             └── BIO_read(ssl->rbio, ...)  ← ssl 内部读底层 BIO
  │                 │
  │                 └── buffer_bio->method->bread()
  │                     = buffer_read()
  │                       └── BIO_read(buffer->next_bio, ...)
  │                           │
  │                           └── socket_bio->method->bread()
  │                               = sock_read()
  │                                 └── recv(fd, ...)  ← 系统调用
```

## 6. ctrl 命令机制

`BIO_ctrl()` 是 BIO 的通用控制通道，类似 Unix `ioctl`：

```c
long BIO_ctrl(BIO *b, int cmd, long larg, void *parg) {
    // 前置回调
    if (HAS_CALLBACK(b))
        bio_call_callback(b, BIO_CB_CTRL, ...);

    // 调用实际的 ctrl 方法
    ret = b->method->ctrl(b, cmd, larg, parg);

    // 后置回调
    if (HAS_CALLBACK(b))
        bio_call_callback(b, BIO_CB_CTRL | BIO_CB_RETURN, ...);
    return ret;
}
```

### 常见 ctrl 命令:

| 命令 | 值 | 说明 |
|------|-----|------|
| BIO_CTRL_RESET | 1 | 重置到初始状态 |
| BIO_CTRL_EOF | 2 | 检查 EOF |
| BIO_CTRL_INFO | 3 | 获取信息 |
| BIO_CTRL_PUSH | 6 | push 通知 |
| BIO_CTRL_POP | 7 | pop 通知 |
| BIO_CTRL_FLUSH | 11 | 刷新缓冲区 |
| BIO_CTRL_PENDING | 10 | 可读字节数 |
| BIO_CTRL_WPENDING | 13 | 待写字节数 |

**Filter BIO 的 ctrl 转发**: 未识别的 ctrl 命令通常转发给 `next_bio`：
```c
static long buffer_ctrl(BIO *b, int cmd, long num, void *ptr) {
    ...
    default:
        ret = BIO_ctrl(b->next_bio, cmd, num, ptr);
        break;
}
```

## 7. Retry 机制 (非阻塞 I/O)

```c
// 标志位
#define BIO_FLAGS_READ        0x01
#define BIO_FLAGS_WRITE       0x02
#define BIO_FLAGS_IO_SPECIAL  0x04
#define BIO_FLAGS_RWS         (BIO_FLAGS_READ|BIO_FLAGS_WRITE|BIO_FLAGS_IO_SPECIAL)
#define BIO_FLAGS_SHOULD_RETRY 0x08

// 检查是否需要重试
#define BIO_should_retry(a)  BIO_test_flags(a, BIO_FLAGS_SHOULD_RETRY)
#define BIO_should_read(a)   BIO_test_flags(a, BIO_FLAGS_READ)
#define BIO_should_write(a)  BIO_test_flags(a, BIO_FLAGS_WRITE)
```

**传播机制**:
```c
// crypto/bio/bio_lib.c:797-800
void BIO_copy_next_retry(BIO *b) {
    BIO_set_flags(b, BIO_get_retry_flags(b->next_bio));
    b->retry_reason = b->next_bio->retry_reason;
}
```

Filter BIO 在底层返回 EAGAIN 时，将 retry 标志向上传播给调用者。

## 8. 回调系统

```c
// 每个操作前后都可触发回调
bio_call_callback(b, BIO_CB_READ, data, len, ...);       // 读之前
result = b->method->bread(b, data, len, &readbytes);
bio_call_callback(b, BIO_CB_READ | BIO_CB_RETURN, ...);  // 读之后

// 回调类型
#define BIO_CB_FREE    0x01
#define BIO_CB_READ    0x02
#define BIO_CB_WRITE   0x03
#define BIO_CB_PUTS    0x04
#define BIO_CB_GETS    0x05
#define BIO_CB_CTRL    0x06
#define BIO_CB_RETURN  0x80  // OR 上表示"返回后"
```

**用途**: 调试日志、流量审计、SSL 握手跟踪。

## 9. TLS 中的 BIO 使用

### 9.1 标准 TLS 连接的 BIO 链

```
SSL 对象:
  s->rbio = socket_bio (或 buffer → socket)  ← 读链路
  s->wbio = socket_bio (或 buffer → socket)  ← 写链路

典型设置:
  BIO *sbio = BIO_new_socket(fd, BIO_NOCLOSE);
  SSL_set_bio(ssl, sbio, sbio);  // rbio = wbio = socket
```

### 9.2 BIO pair (内存管道，用于非阻塞/异步)

```
应用                                    网络
  │                                       │
  │ SSL_read/write                        │
  ▼                                       ▼
┌─────────┐        BIO pair          ┌─────────┐
│  SSL    │  internal_bio ←→ network_bio  │ Socket  │
│         │  (half A)         (half B)    │         │
└─────────┘                           └─────────┘
              ↑ 应用侧做 BIO_read(network_bio) → send(fd)
              ↓ 应用侧做 BIO_write(network_bio) ← recv(fd)
```

### 9.3 SSL BIO (BIO_f_ssl) — 高级封装

```c
// ssl/bio_ssl.c
BIO *bio = BIO_new_ssl_connect(ctx);
BIO_set_conn_hostname(bio, "example.com:443");
BIO_do_connect(bio);  // 连接 + TLS 握手
BIO_puts(bio, "GET / HTTP/1.0\r\n\r\n");
BIO_read(bio, buf, sizeof(buf));
```

## 10. BIO_METHOD 注册 (自定义 BIO)

```c
// 创建自定义 BIO 类型
BIO_METHOD *meth = BIO_meth_new(BIO_TYPE_START + n, "my_bio");
BIO_meth_set_write_ex(meth, my_write);
BIO_meth_set_read_ex(meth, my_read);
BIO_meth_set_ctrl(meth, my_ctrl);
BIO_meth_set_create(meth, my_new);
BIO_meth_set_destroy(meth, my_free);

BIO *bio = BIO_new(meth);
```

`BIO_TYPE_START = 128` — 用户自定义类型从 128 开始。

## 11. 源码文件命名规范

| 前缀 | 含义 | 示例 |
|------|------|------|
| `bss_` | **B**IO **S**ource/**S**ink | bss_sock.c, bss_mem.c, bss_file.c |
| `bf_` | **B**IO **F**ilter | bf_buff.c, bf_lbuf.c, bf_null.c |
| `bio_` | 通用/基础设施 | bio_lib.c, bio_cb.c, bio_meth.c |

## 12. 性能设计

| 特性 | 实现 | 优势 |
|------|------|------|
| 大块直通 | buffer_read 对 > buf_size 的读直接转发 | 避免不必要的拷贝 |
| kTLS 支持 | BIO_FLAGS_KTLS_TX/RX | 内核完成 TLS 加密，零拷贝 |
| BIO pair | 两端独立的内存缓冲区 | 非阻塞 TLS 无需真实 socket |
| 引用计数 | CRYPTO_REF_COUNT | 安全共享 rbio/wbio |
| DUP 链 | BIO_dup_chain | 克隆整条管道 (包括状态) |

## 13. 完整架构图

```
┌─────────────────────────────────────────────────────────────────┐
│  应用代码                                                        │
│  BIO_read() / BIO_write() / BIO_puts() / BIO_ctrl()            │
└────────────────────┬────────────────────────────────────────────┘
                     │ 虚函数分派: b->method->bread/bwrite/ctrl
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Filter BIO 链 (可选多层叠加)                                    │
│                                                                  │
│  ┌─────────┐ next_bio  ┌─────────┐ next_bio  ┌─────────┐       │
│  │ SSL BIO │──────────→│ Buffer  │──────────→│ ...     │       │
│  │ 加解密  │←──────────│ 缓冲    │←──────────│         │       │
│  └─────────┘ prev_bio  └─────────┘ prev_bio  └─────────┘       │
│                                                                  │
│  每层: 处理数据 → BIO_read/write(next_bio) → 传给下层            │
│  retry: BIO_copy_next_retry() 向上传播                           │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Source/Sink BIO (数据终点)                                       │
│                                                                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │  Socket  │  │   File   │  │  Memory  │  │ BIO pair │       │
│  │ recv/send│  │ fread/   │  │ memcpy   │  │ 内存管道 │       │
│  │          │  │ fwrite   │  │          │  │          │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
│                                                                  │
│  系统调用 / 内存操作                                              │
└─────────────────────────────────────────────────────────────────┘
```
