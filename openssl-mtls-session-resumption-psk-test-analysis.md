# OpenSSL mTLS 会话复用与 TLS 1.3 PSK 复用测试分析

## 1. 背景与目标

在双向 TLS（mTLS）场景下，每次完整握手都要做证书验证、ECDHE 密钥协商、签名/验签，开销显著。OpenSSL 3.0.1 提供两条"避免完整握手"的路径：

1. **会话复用 (Session Resumption)** —— 客户端把首次握手得到的 `SSL_SESSION` 序列化保存（`i2d_SSL_SESSION`），再次连接时反序列化（`d2i_SSL_SESSION`）并通过 `SSL_set_session` 注入；TLS 1.3 下服务端在握手成功后发 `NewSessionTicket`，客户端复用时在 ClientHello 携带 PSK binder，服务端匹配后跳过证书与 ECDHE，握手消息从 10+ 条减至 ~4 条。

2. **TLS 1.3 Resumption PSK** —— 首次握手成功后，双方从 `SSL_SESSION` 中提取 resumption master secret、cipher、protocol version，构造一个"PSK 会话"对象（本质上就是一张外部 PSK）。再次握手时客户端通过 `SSL_CTX_set_psk_use_session_callback` 提供 PSK，服务端通过 `SSL_CTX_set_psk_find_session_callback` 找到对应 PSK，握手完全跳过证书与 ECDHE，双方 `SSL_get_peer_certificate` 返回 `NULL`。

本文档记录在 `darren/test/` 下落盘两个完整、可独立编译运行的 C 示例的全过程，并对运行结果进行分析。代码与文档同步提交到 `darren/` 子仓库（远端 `git@github.com:lixunwei/ai-openssl.git`）。

## 2. 测试环境

| 项目 | 值 |
| --- | --- |
| OpenSSL 版本 | 3.0.1（`openssl-3.0.1` 分支） |
| 编译产物目录 | `build-dbg/`（已 `./Configure debug` 并 `make` 完成） |
| 头文件路径 | `build-dbg/include/openssl/ssl.h` 等 |
| 库路径 | `build-dbg/libssl.so` / `build-dbg/libcrypto.so`（含 `.a`） |
| 测试代码目录 | `darren/test/` |
| TCP 端口 | 会话复用 44330 / PSK 复用 44331（loopback） |
| 进程模型 | `fork` —— 子进程为 server，父进程为 client |

### 2.1 证书清单

直接复用 OpenSSL 自带测试证书：

| 用途 | 文件 | Subject | Issuer |
| --- | --- | --- | --- |
| 服务端证书 | `test/certs/servercert.pem` | `CN=server.example` | `CN=Root CA` |
| 服务端私钥 | `test/certs/serverkey.pem` | - | - |
| 客户端证书链 | `test/certs/ee-client-chain.pem` | `CN=server.example` + 中间 `CN=CA` | `CN=CA` → `CN=Root CA` |
| 客户端私钥 | `test/certs/ee-key.pem` | - | - |
| 信任根 1（签发 servercert） | `test/certs/rootcert.pem` | `CN=Root CA` | `CN=Root CA`（自签） |
| 信任根 2（签发 ca-cert → ee-cert） | `test/certs/root-cert.pem` | `CN=Root CA` | `CN=Root CA`（自签） |

**踩坑提示**：`rootcert.pem` 与 `root-cert.pem` 是两张不同的自签根证书，SKI 分别为 `70:7F:…` 与 `8E:F5:…`。前者直接签发 `servercert.pem`，后者签发 `ca-cert.pem`，`ca-cert.pem` 再签发 `ee-cert.pem`。必须同时把两张根都通过 `SSL_CTX_load_verify_locations` 加入信任库，双方才能互相验证。

## 3. 示例一：mTLS + 会话复用

源文件：`darren/test/mtls_session_resumption.c`

### 3.1 时序图

```mermaid
sequenceDiagram
    participant C as Client (父进程)
    participant S as Server (子进程)
    S->>S: socket + bind + listen :44330
    C->>S: connect
    S->>S: accept
    C->>S: ClientHello (无 PSK)
    S->>C: ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished
    C->>S: Finished + Certificate (mTLS 双向)
    Note over C,S: 握手完成；服务端 NewSessionTicket 排队待发
    S->>C: NewSessionTicket × 2 + 哨兵 'R' (SSL_write)
    C->>C: SSL_get1_session → i2d_SSL_SESSION → session.der
    C->>S: close_notify
    S->>C: close_notify
    Note over C,S: 连接 #1 关闭
    C->>S: connect (第二次)
    S->>S: accept
    C->>C: d2i_SSL_SESSION → SSL_set_session
    C->>S: ClientHello + PSK binder
    S->>C: ServerHello (选择 PSK), Finished
    C->>S: Finished
    Note over C,S: 简短握手；SSL_session_reused=1
    S->>C: 哨兵 'R'
    C->>S: close_notify
    S->>C: close_notify
```

### 3.2 关键 API 调用链

| 阶段 | 客户端 | 服务端 |
| --- | --- | --- |
| CTX 初始化 | `TLS_client_method` + `SSL_CTX_set_min/max_proto_version(TLS1_3_VERSION)` + `load_trust_anchors` + `SSL_CTX_use_certificate_chain_file` | `TLS_server_method` + 同上 + `SSL_CTX_set_session_id_context` + `SSL_CTX_set_session_cache_mode(SERVER)` |
| 验证模式 | `SSL_CTX_set_verify(SSL_VERIFY_PEER)` | `SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT` |
| 首次握手 | `SSL_set1_host` + `SSL_connect` | `SSL_accept` |
| 触发票据发送 | `client_recv_sentinel`（读 'R'） | `server_send_sentinel`（`SSL_write_ex` 1 字节） |
| 会话保存 | `SSL_get1_session` → `i2d_SSL_SESSION` → `fwrite` | 服务端会话自动进入内部 cache |
| 二次握手 | `d2i_SSL_SESSION` → `SSL_set_session` → `SSL_connect` | `SSL_accept`（自动匹配 PSK） |
| 复用判定 | `SSL_session_reused(ssl)` 返回 1 | 同上 |

### 3.3 与 NewSessionTicket 的协作（TLS 1.3）

TLS 1.3 下，服务端在 `SSL_accept` 返回 1 之后才把 `NewSessionTicket` 写入 SSL 内部缓冲。OpenSSL 文档明确指出票据在下一次 `SSL_do_handshake` 或 `SSL_write` 时刷到底层 BIO。在本测试中通过显式 `SSL_write_ex(ssl, "R", 1, …)` 把票据和哨兵字节一起冲刷到 socket，客户端 `SSL_read_ex` 收到 'R' 即可保证票据已被本地 SSL 栈消化，`SSL_get1_session` 返回的会话才有 resumption master secret，下次复用才会成功。

详细机制可参考既有分析文档：

- `darren/openssl-tls13-session-ticket-analysis.md` —— NewSessionTicket 字段与生命周期
- `darren/openssl-session-asn1-serialization-analysis.md` —— `i2d_SSL_SESSION` 的 ASN.1 编码
- `darren/openssl-session-cache-lru-analysis.md` —— 服务端会话缓存

### 3.4 运行输出摘录

```
[server] listening on 127.0.0.1:44330
[server] connection #1 accepted
[client] first handshake done, cipher=TLS_AES_256_GCM_SHA384
[client] peer subject=/CN=server.example
[client] peer issuer=/CN=Root CA
[client] session id (len=0):
[client] cipher=TLS_AES_256_GCM_SHA384 version=0x304 reused=0
[server] conn#1 handshake done, cipher=TLS_AES_256_GCM_SHA384
[server] peer subject=/CN=server.example
[server] peer issuer=/CN=CA
[server] session id (len=32): 2e0eaa14a09d5853b4e22da968797bc0a68d87fdd56cc522cc1a8c96b2870ae3
[server] cipher=TLS_AES_256_GCM_SHA384 version=0x304 reused=0
[client] session saved to session.der (1981 bytes)
[client] session reused = NO
[server] conn#1 closed
[server] connection #2 accepted
[client] reconnecting with saved session...
[client] second handshake done, cipher=TLS_AES_256_GCM_SHA384
[client] peer subject=/CN=server.example
[client] peer issuer=/CN=Root CA
[client] session id (len=32): 92d031d6e4c7cb9fec8c70a01d78f4cb0fee310761262c796f44c1d99faf1a44
[client] cipher=TLS_AES_256_GCM_SHA384 version=0x304 reused=1
[server] conn#2 handshake done, cipher=TLS_AES_256_GCM_SHA384
[server] peer subject=/CN=server.example
[server] peer issuer=/CN=CA
[server] session id (len=32): 8f849d6268d3788b01862670ae6c4bc9f4b37829ada4f857bfc06ac97df70558
[server] cipher=TLS_AES_256_GCM_SHA384 version=0x304 reused=1
[client] session reused = YES
[server] conn#2 closed

[main] server exited status=0, second-conn reused=1
[main] TEST PASS
```

**复用判定证据**：

1. 第二次连接客户端打印 `reused=1`，服务端打印 `reused=1`；
2. 第二次握手两边 `session id (len=32)` 都是新的票据 ID（TLS 1.3 每次握手发放新票）；
3. `session.der` 大小 1981 字节，`openssl sess_id -inform DER -in session.der -text` 可解析出 `Resumption PSK: 437053…` 与 `TLS session ticket: 7b 6e 61 33 …`，证明序列化正确。

## 4. 示例二：mTLS + Resumption PSK

源文件：`darren/test/mtls_psk_resumption.c`

### 4.1 时序图

```mermaid
sequenceDiagram
    participant C as Client (父进程)
    participant S as Server (子进程)
    S->>S: listen :44331
    C->>S: connect #1
    S->>S: accept #1
    C->>S: ClientHello (证书模式)
    S->>C: Certificate, CertificateVerify, Finished
    C->>S: Certificate, CertificateVerify, Finished (mTLS)
    Note over C,S: 完整握手完成
    S->>C: NewSessionTicket + 哨兵 'R'
    C->>C: SSL_get1_session → derive_psk_from_session → psk_client.der
    S->>S: SSL_get1_session → derive_psk_from_session → psk_server.der
    C->>S: close_notify
    S->>C: close_notify
    Note over C,S: 第二次握手开始：纯 PSK，无证书
    C->>S: connect #2
    C->>C: load psk_client.der → g_client_psk
    S->>S: load psk_server.der → g_server_psk
    S->>S: accept #2
    C->>C: use_session_cb 返回 g_client_psk (identity="mtls-resumption-psk")
    C->>S: ClientHello + PSK identity + binder
    S->>S: find_session_cb 匹配 identity，返回 g_server_psk
    S->>C: ServerHello (选择 PSK), Finished
    C->>S: Finished
    Note over C,S: PSK 握手；peer cert = (null)
    S->>C: 哨兵 'R'
    C->>S: close_notify
    S->>C: close_notify
```

### 4.2 PSK 派生过程

`derive_psk_from_session(SSL_SESSION *src)` 实现如下逻辑：

```c
size_t key_len = SSL_SESSION_get_master_key(src, NULL, 0);  /* TLS1.3 下 = 48 */
unsigned char *key = OPENSSL_malloc(key_len);
SSL_SESSION_get_master_key(src, key, key_len);              /* 取出 resumption_master_secret */

SSL_SESSION *psk = SSL_SESSION_new();
SSL_SESSION_set1_master_key(psk, key, key_len);             /* 写入新会话 */
SSL_SESSION_set_cipher(psk, SSL_SESSION_get0_cipher(src));  /* TLS_AES_256_GCM_SHA384 */
SSL_SESSION_set_protocol_version(psk, TLS1_3_VERSION);
```

要点：

- TLS 1.3 中 `SSL_SESSION_get_master_key` 返回的就是 RFC 8446 定义的 `resumption_master_secret`，长度固定 48 字节（HKDF-SHA384 输出）。
- 双方独立派生但得到相同密钥（首次握手密钥协商的产物）。
- PSK 会话对象不需要 `peer cert`、`SN`、`ticket` 等字段，最小三要素足以驱动 `SSL_CIPHER_find` 与 binder 计算。

### 4.3 回调时序

| 时刻 | 客户端回调 | 服务端回调 |
| --- | --- | --- |
| ClientHello 构造 | `use_session_cb` 被调用 1 次（`md=NULL`，第一次选 cipher） | - |
| ClientHello 处理 | - | `find_session_cb` 被调用 1 次，比对 identity |
| Finished 验证 | （隐式 binder 校验） | （隐式 binder 校验） |

回调返回 1 且 `*sess` 非 NULL 时表示找到了匹配 PSK；返回 1 且 `*sess=NULL` 表示未找到但继续握手（会回退到证书模式，本例不触发）。

详细机制参考：

- `darren/openssl-tls13-psk-overview.md` —— TLS 1.3 PSK 三种来源
- `darren/openssl-tls13-psk-resumption-analysis.md` —— Resumption PSK 与 External PSK 对比

### 4.4 运行输出摘录

```
[server] listening on 127.0.0.1:44331
[client] conn#1 mTLS handshake done, cipher=TLS_AES_256_GCM_SHA384
[client#1] peer subject=/CN=server.example
[server] conn#1 mTLS handshake done, cipher=TLS_AES_256_GCM_SHA384
[server#1] peer subject=/CN=server.example
[psk] derived: master_key_len=48, cipher=TLS_AES_256_GCM_SHA384, version=0x304
[save] psk_client.der (93 bytes)
[client] conn#1 closed
[psk] derived: master_key_len=48, cipher=TLS_AES_256_GCM_SHA384, version=0x304
[save] psk_server.der (93 bytes)
[server] conn#1 closed
[client] PSK loaded from psk_client.der
[client] conn#2 starting PSK handshake...
[client] use_session_cb called (cnt=1, md=(null))
[client] conn#2 PSK handshake done, cipher=TLS_AES_256_GCM_SHA384, reused=1
[client#2] peer cert = (null)
[client] callbacks: use_session_cb_cnt=1
[server] PSK loaded from psk_server.der
[server] conn#2 (PSK) accepted
[server] find_session_cb called (cnt=1, identity='mtls-resumption-psk')
[server] conn#2 PSK handshake done, cipher=TLS_AES_256_GCM_SHA384, reused=1
[server#2] peer cert = (null)
[server] callbacks: find_session_cb_cnt=1
[client] conn#2 closed

[main] server exited status=0, PSK handshake reused=1
[main] TEST PASS
```

**PSK 模式判定证据**：

1. 双方 `peer cert = (null)` —— 第二次握手完全没有证书交换；
2. `use_session_cb_cnt=1` / `find_session_cb_cnt=1` —— 各自回调被触发一次；
3. `reused=1` —— OpenSSL 把"用 PSK 完成握手"也视为 `SSL_session_reused` 成功；
4. `psk_client.der` 与 `psk_server.der` 均为 93 字节且内容相同（仅含 master_key + cipher + version 三要素），可用 `openssl sess_id -inform DER -in psk_client.der -text` 验证。

### 4.5 与示例一对比

| 维度 | 示例一：会话复用 | 示例二：Resumption PSK |
| --- | --- | --- |
| 谁保存 PSK | 客户端保存 `SSL_SESSION`（含 ticket） | 双方各自保存派生出的 PSK 会话对象 |
| 谁触发复用 | 客户端 `SSL_set_session` | 客户端 `use_session_cb` 回调返回 PSK |
| 服务端匹配方式 | 自动查内部 session cache（按 ticket） | `find_session_cb` 按 identity 比对 |
| 握手消息 | ClientHello 含 PSK extension（基于 ticket） | ClientHello 含 PSK extension（基于外部 PSK） |
| 是否需要服务端有原始 session | 需要（cache 中存留） | 不需要（PSK 自包含） |
| 适用场景 | 同一 client/server 短期重连 | 跨进程/跨服务器、需显式 PSK 分发 |

本质上 TLS 1.3 的所有 resumption 都是 PSK resumption；示例一的"ticket 模式"是让服务端帮 client 携带 PSK，示例二的"external PSK 模式"是双方各自提前备好 PSK。两者底层都走 `ClientHello.ps_ke_modes` + `pre_shared_key` 扩展，差别仅在 PSK 来源与回调链。

## 5. 踩坑记录

| # | 现象 | 原因 | 解决 |
| --- | --- | --- | --- |
| 1 | `SSL_SESSION_get_cipher` 未定义 | 3.0 头文件中该函数名实际为 `SSL_SESSION_get0_cipher` | 改用 `SSL_SESSION_get0_cipher` |
| 2 | 服务端 `certificate verify failed` | 客户端只发了 `ee-cert.pem`，服务端无法构建到根的链 | 改用 `SSL_CTX_use_certificate_chain_file` 加载 `ee-client-chain.pem`（含中间 ca-cert） |
| 3 | 客户端 `certificate verify failed` | `rootcert.pem` 与 `root-cert.pem` 是两张不同的自签根，单一 CA 文件无法同时验证双方 | 在 `load_trust_anchors` 里调用两次 `SSL_CTX_load_verify_locations` 分别加载两张根 |
| 4 | 第二次握手失败：`session id context uninitialized` | 服务端未设置 `session_id_context`，TLS 1.3 resumption 强制要求 | 调用 `SSL_CTX_set_session_id_context(sctx, "mtls-resume-test", 16)` |
| 5 | 程序 hang 在客户端 `SSL_read_ex` | TLS 1.3 下 `SSL_accept` 返回时 NewSessionTicket 尚未刷到 socket，客户端阻塞读，双方死锁 | 服务端握手后 `SSL_write_ex` 一个哨兵字节 'R'，把票据和哨兵一并冲刷；客户端读到 'R' 即保证票据已消化 |
| 6 | `openssl verify -CAfile rootcert.pem ee-cert.pem` 报 `AKID_SKID_MISMATCH` | `rootcert.pem` 不签发 `ca-cert.pem`，而 `root-cert.pem` 才是 | 区分两张根，分别用于不同链 |

## 6. 关键结论

1. **TLS 1.3 mTLS 会话复用可用**：客户端序列化 `SSL_SESSION` 到文件、重启进程后反序列化复用，跨进程可行；前提是服务端设置 `session_id_context` 并开启会话缓存。
2. **TLS 1.3 External PSK 可由 mTLS 会话派生**：双方独立调用 `SSL_SESSION_get_master_key` 取得 48 字节 resumption master secret，配合 cipher 与 version 即可构造可用的 PSK 会话对象，序列化持久化亦无问题。
3. **阻塞 socket 下需手动触发 NewSessionTicket 刷新**：服务端握手后必须 `SSL_write`（或 `SSL_shutdown`）才能把队列里的票据发出；本测试用单字节哨兵简化协议。
4. **OpenSSL 测试证书存在两张同名根**：`rootcert.pem` 与 `root-cert.pem` 是不同根，证书链验证必须按 issuer/SKI 配对，不能凭文件名猜。
5. **两种复用本质相同**：`SSL_session_reused` 在两种模式下都返回 1，差异仅在 PSK 来源与回调链；选择哪种取决于"谁保存 PSK、谁触发匹配"的工程约束。

## 7. 文件清单

| 文件 | 说明 |
| --- | --- |
| `darren/test/mtls_session_resumption.c` | 示例一：mTLS + 会话序列化复用 |
| `darren/test/mtls_psk_resumption.c` | 示例二：mTLS 派生 PSK + 第二次纯 PSK 握手 |
| `darren/test/Makefile` | 基于 `build-dbg` 的编译规则，含 `run`/`clean` 目标 |
| `darren/test/session.der` | 运行示例一生成的会话序列化文件（已在 `.gitignore` 之外，可在 Makefile `clean` 中清理） |
| `darren/test/psk_client.der` / `psk_server.der` | 运行示例二生成的 PSK 持久化文件 |
| `darren/openssl-mtls-session-resumption-psk-test-analysis.md` | 本文档 |

## 8. 复现步骤

```bash
cd /home/nio/sda/source/Linux/openssl/darren/test
make                                    # 编译两个示例
./mtls_session_resumption               # 退出码 0 = 通过
./mtls_psk_resumption                   # 退出码 0 = 通过
openssl sess_id -inform DER -in session.der -text -noout   # 验证会话文件
make clean                              # 清理产物
```

无需 `LD_LIBRARY_PATH`，Makefile 已用 `-Wl,-rpath,...` 把 `build-dbg` 写入运行时搜索路径。
