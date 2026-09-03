/*
 * mTLS 派生 TLS 1.3 PSK，第二次握手直接走纯 PSK
 * --------------------------------------------
 * 第一次握手：完整 mTLS（双向证书认证），握手完成后双方各自从会话中
 *             提取 master_key / cipher / version 构造 PSK 会话对象，
 *             序列化保存到 psk_{client,server}.der。
 * 第二次握手：双方都不加载证书，分别注册 use_session_cb / find_session_cb
 *             回调，回调返回保存的 PSK 会话对象；握手跳过证书与 ECDHE，
 *             直接走 PSK 完成握手（peer cert 为空）。
 *
 * 网络模型：真实 TCP socket + fork（子进程=server，父进程=client）。
 *
 * 编译：make
 * 运行：LD_LIBRARY_PATH=../build-dbg ./mtls_psk_resumption
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define PORT            44331
#define CA_FILE_ROOT    "../../test/certs/rootcert.pem"
#define CA_FILE_INT     "../../test/certs/root-cert.pem"
#define SERVER_CERT     "../../test/certs/servercert.pem"
#define SERVER_KEY      "../../test/certs/serverkey.pem"
#define CLIENT_CERT     "../../test/certs/ee-client-chain.pem"
#define CLIENT_KEY      "../../test/certs/ee-key.pem"
#define PSK_CLIENT_FILE "psk_client.der"
#define PSK_SERVER_FILE "psk_server.der"
#define PSK_ID          "mtls-resumption-psk"

/* 进程级全局：PSK 回调返回的会话对象 */
static SSL_SESSION *g_client_psk = NULL;
static SSL_SESSION *g_server_psk = NULL;

static int g_use_session_cb_cnt = 0;
static int g_find_session_cb_cnt = 0;

/* 前向声明 */
static int use_session_cb(SSL *ssl, const EVP_MD *md,
                          const unsigned char **id, size_t *idlen,
                          SSL_SESSION **sess);
static int find_session_cb(SSL *ssl, const unsigned char *identity,
                           size_t identity_len, SSL_SESSION **sess);

static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

static void ssl_die(const char *msg)
{
    unsigned long e;
    fprintf(stderr, "[ssl] %s\n", msg);
    while ((e = ERR_get_error()) != 0)
        fprintf(stderr, "  %s\n", ERR_error_string(e, NULL));
    exit(EXIT_FAILURE);
}

/* ============ SSL_CTX 构造 ============ */

static void load_trust_anchors(SSL_CTX *ctx)
{
    if (SSL_CTX_load_verify_locations(ctx, CA_FILE_ROOT, NULL) <= 0)
        ssl_die("SSL_CTX_load_verify_locations(rootcert)");
    if (SSL_CTX_load_verify_locations(ctx, CA_FILE_INT, NULL) <= 0)
        ssl_die("SSL_CTX_load_verify_locations(root-cert)");
}

static SSL_CTX *create_mtls_server_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) ssl_die("SSL_CTX_new(server-mtls)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_file(ctx, SERVER_CERT, SSL_FILETYPE_PEM) <= 0)
        ssl_die("SSL_CTX_use_certificate_file(server)");
    if (SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY, SSL_FILETYPE_PEM) <= 0)
        ssl_die("SSL_CTX_use_PrivateKey_file(server)");
    load_trust_anchors(ctx);

    SSL_CTX_set_verify(ctx,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);

    static const unsigned char sid_ctx[] = "mtls-psk-test";
    SSL_CTX_set_session_id_context(ctx, sid_ctx, sizeof(sid_ctx) - 1);
    return ctx;
}

static SSL_CTX *create_mtls_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) ssl_die("SSL_CTX_new(client-mtls)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, CLIENT_CERT) <= 0)
        ssl_die("SSL_CTX_use_certificate_chain_file(client)");
    if (SSL_CTX_use_PrivateKey_file(ctx, CLIENT_KEY, SSL_FILETYPE_PEM) <= 0)
        ssl_die("SSL_CTX_use_PrivateKey_file(client)");
    load_trust_anchors(ctx);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}

static SSL_CTX *create_psk_server_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) ssl_die("SSL_CTX_new(server-psk)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    /* PSK 模式不需要证书 */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL_CTX_set_psk_find_session_callback(ctx, find_session_cb);
    return ctx;
}

static SSL_CTX *create_psk_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) ssl_die("SSL_CTX_new(client-psk)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL_CTX_set_psk_use_session_callback(ctx, use_session_cb);
    return ctx;
}

/* ============ PSK 回调 ============ */

static int use_session_cb(SSL *ssl, const EVP_MD *md,
                          const unsigned char **id, size_t *idlen,
                          SSL_SESSION **sess)
{
    g_use_session_cb_cnt++;
    printf("[client] use_session_cb called (cnt=%d, md=%s)\n",
           g_use_session_cb_cnt,
           md == NULL ? "(null)" : EVP_MD_get0_name(md));

    if (g_client_psk == NULL) {
        fprintf(stderr, "[client] PSK not loaded yet\n");
        return 0;
    }
    SSL_SESSION_up_ref(g_client_psk);
    *sess = g_client_psk;
    *id = (const unsigned char *)PSK_ID;
    *idlen = strlen(PSK_ID);
    return 1;
}

static int find_session_cb(SSL *ssl, const unsigned char *identity,
                           size_t identity_len, SSL_SESSION **sess)
{
    g_find_session_cb_cnt++;
    printf("[server] find_session_cb called (cnt=%d, identity='%.*s')\n",
           g_find_session_cb_cnt, (int)identity_len, identity);

    if (identity_len != strlen(PSK_ID)
        || memcmp(identity, PSK_ID, identity_len) != 0) {
        printf("[server] identity mismatch, no PSK\n");
        *sess = NULL;
        return 1;
    }
    if (g_server_psk == NULL) {
        fprintf(stderr, "[server] PSK not loaded yet\n");
        return 0;
    }
    SSL_SESSION_up_ref(g_server_psk);
    *sess = g_server_psk;
    return 1;
}

/* ============ PSK 派生与持久化 ============ */

static SSL_SESSION *derive_psk_from_session(SSL_SESSION *src)
{
    if (src == NULL) return NULL;

    /* 取出源会话的 master_key（TLS 1.3 下即 resumption_master_secret） */
    size_t key_len = SSL_SESSION_get_master_key(src, NULL, 0);
    if (key_len == 0) {
        fprintf(stderr, "[psk] master_key length is 0\n");
        return NULL;
    }
    unsigned char *key = OPENSSL_malloc(key_len);
    if (key == NULL) return NULL;
    if (SSL_SESSION_get_master_key(src, key, key_len) != key_len) {
        OPENSSL_free(key);
        return NULL;
    }

    SSL_SESSION *psk = SSL_SESSION_new();
    if (psk == NULL) {
        OPENSSL_free(key);
        return NULL;
    }
    if (!SSL_SESSION_set1_master_key(psk, key, key_len)
        || !SSL_SESSION_set_cipher(psk, SSL_SESSION_get0_cipher(src))
        || !SSL_SESSION_set_protocol_version(psk, TLS1_3_VERSION)) {
        SSL_SESSION_free(psk);
        OPENSSL_free(key);
        return NULL;
    }
    OPENSSL_free(key);

    printf("[psk] derived: master_key_len=%zu, cipher=%s, version=0x%x\n",
           key_len,
           SSL_CIPHER_get_name(SSL_SESSION_get0_cipher(psk)),
           SSL_SESSION_get_protocol_version(psk));
    return psk;
}

static int save_session_to_file(SSL_SESSION *sess, const char *path)
{
    unsigned char *der = NULL;
    int len = i2d_SSL_SESSION(sess, &der);
    if (len <= 0 || der == NULL) {
        fprintf(stderr, "[save] i2d_SSL_SESSION failed\n");
        return 0;
    }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        OPENSSL_free(der);
        die("fopen");
    }
    if (fwrite(der, 1, (size_t)len, fp) != (size_t)len) {
        fclose(fp);
        OPENSSL_free(der);
        die("fwrite");
    }
    fclose(fp);
    OPENSSL_free(der);
    printf("[save] %s (%d bytes)\n", path, len);
    return 1;
}

static SSL_SESSION *load_session_from_file(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) die("fopen(load)");
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) {
        fprintf(stderr, "[load] %s empty\n", path);
        fclose(fp);
        return NULL;
    }
    unsigned char *buf = OPENSSL_malloc(sz);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, sz, fp) != (size_t)sz) {
        OPENSSL_free(buf);
        fclose(fp);
        die("fread");
    }
    fclose(fp);
    const unsigned char *p = buf;
    SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, sz);
    OPENSSL_free(buf);
    if (sess == NULL)
        fprintf(stderr, "[load] d2i_SSL_SESSION(%s) failed\n", path);
    return sess;
}

/* ============ 通用辅助 ============ */

static int server_send_sentinel(SSL *ssl)
{
    unsigned char b = 'R';
    size_t n = 0;
    if (!SSL_write_ex(ssl, &b, 1, &n) || n != 1) {
        fprintf(stderr, "[server] SSL_write_ex(sentinel) failed\n");
        return 0;
    }
    return 1;
}

static int client_recv_sentinel(SSL *ssl)
{
    unsigned char b = 0;
    size_t n = 0;
    for (int i = 0; i < 8; i++) {
        if (SSL_read_ex(ssl, &b, 1, &n) > 0 && n == 1 && b == 'R')
            return 1;
        int err = SSL_get_error(ssl, 0);
        if (err == SSL_ERROR_WANT_READ)
            continue;
        if (err == SSL_ERROR_ZERO_RETURN)
            break;
        fprintf(stderr, "[client] recv sentinel err=%d\n", err);
        return 0;
    }
    fprintf(stderr, "[client] sentinel not received\n");
    return 0;
}

static void print_peer_cert(SSL *ssl, const char *tag)
{
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (peer == NULL) {
        printf("[%s] peer cert = (null)\n", tag);
        return;
    }
    char subj[256];
    X509_NAME_oneline(X509_get_subject_name(peer), subj, sizeof(subj));
    printf("[%s] peer subject=%s\n", tag, subj);
    X509_free(peer);
}

/* ============ server 流程 ============ */

static int run_server(void)
{
    SSL_CTX *mtls_ctx = create_mtls_server_ctx();
    SSL_CTX *psk_ctx  = create_psk_server_ctx();

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) die("socket");
    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(PORT);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) die("bind");
    if (listen(lfd, 4) < 0) die("listen");

    printf("[server] listening on 127.0.0.1:%d\n", PORT);
    fflush(stdout);

    /* ---------- 第一次连接：mTLS，握手后派生 PSK ---------- */
    int cfd1 = accept(lfd, NULL, NULL);
    if (cfd1 < 0) die("accept#1");
    printf("[server] conn#1 (mTLS) accepted\n");

    SSL *ssl1 = SSL_new(mtls_ctx);
    SSL_set_fd(ssl1, cfd1);
    SSL_set_accept_state(ssl1);
    if (SSL_accept(ssl1) <= 0) ssl_die("SSL_accept#1");

    printf("[server] conn#1 mTLS handshake done, cipher=%s\n",
           SSL_get_cipher_name(ssl1));
    print_peer_cert(ssl1, "server#1");
    fflush(stdout);

    SSL_SESSION *s1 = SSL_get1_session(ssl1);
    SSL_SESSION *psk = derive_psk_from_session(s1);
    if (psk == NULL) {
        fprintf(stderr, "[server] derive_psk failed\n");
        exit(EXIT_FAILURE);
    }
    if (!save_session_to_file(psk, PSK_SERVER_FILE))
        exit(EXIT_FAILURE);
    SSL_SESSION_free(psk);
    SSL_SESSION_free(s1);

    /* 发送哨兵字节，触发 NewSessionTicket 刷出 */
    if (!server_send_sentinel(ssl1)) {
        fprintf(stderr, "[server] conn#1 send_sentinel failed\n");
    }

    /* 等待客户端 close_notify */
    unsigned char b[16];
    size_t n = 0;
    SSL_read_ex(ssl1, b, sizeof(b), &n);
    SSL_shutdown(ssl1);
    SSL_free(ssl1);
    close(cfd1);
    printf("[server] conn#1 closed\n");
    fflush(stdout);

    /* ---------- 第二次连接：纯 PSK ---------- */
    g_server_psk = load_session_from_file(PSK_SERVER_FILE);
    if (g_server_psk == NULL) {
        fprintf(stderr, "[server] failed to load PSK from %s\n",
                PSK_SERVER_FILE);
        exit(EXIT_FAILURE);
    }
    printf("[server] PSK loaded from %s\n", PSK_SERVER_FILE);

    int cfd2 = accept(lfd, NULL, NULL);
    if (cfd2 < 0) die("accept#2");
    printf("[server] conn#2 (PSK) accepted\n");

    SSL *ssl2 = SSL_new(psk_ctx);
    SSL_set_fd(ssl2, cfd2);
    SSL_set_accept_state(ssl2);
    if (SSL_accept(ssl2) <= 0) ssl_die("SSL_accept#2");

    printf("[server] conn#2 PSK handshake done, cipher=%s, reused=%d\n",
           SSL_get_cipher_name(ssl2), SSL_session_reused(ssl2));
    print_peer_cert(ssl2, "server#2");
    printf("[server] callbacks: find_session_cb_cnt=%d\n",
           g_find_session_cb_cnt);
    fflush(stdout);

    /* 第二次连接：服务端也发哨兵，客户端用它确认握手完整 */
    if (!server_send_sentinel(ssl2)) {
        fprintf(stderr, "[server] conn#2 send_sentinel failed\n");
    }
    {
        unsigned char b[16];
        size_t n = 0;
        SSL_read_ex(ssl2, b, sizeof(b), &n);
    }

    SSL_shutdown(ssl2);
    SSL_free(ssl2);
    close(cfd2);
    printf("[server] conn#2 closed\n");

    close(lfd);
    SSL_SESSION_free(g_server_psk);
    SSL_CTX_free(mtls_ctx);
    SSL_CTX_free(psk_ctx);
    return 0;
}

/* ============ client 流程 ============ */

static int connect_to_server(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(PORT);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) die("connect");
    return fd;
}

static int run_client_first(SSL_CTX *cctx)
{
    int fd = connect_to_server();
    SSL *ssl = SSL_new(cctx);
    SSL_set_fd(ssl, fd);
    SSL_set_connect_state(ssl);
    if (!SSL_set1_host(ssl, "server.example"))
        ssl_die("SSL_set1_host#1");

    if (SSL_connect(ssl) <= 0) ssl_die("SSL_connect#1");

    printf("[client] conn#1 mTLS handshake done, cipher=%s\n",
           SSL_get_cipher_name(ssl));
    print_peer_cert(ssl, "client#1");
    fflush(stdout);

    /* 读哨兵确保服务端的 NewSessionTicket 已被本地处理 */
    if (!client_recv_sentinel(ssl)) {
        fprintf(stderr, "[client] conn#1 recv sentinel failed\n");
        exit(EXIT_FAILURE);
    }

    SSL_SESSION *s = SSL_get1_session(ssl);
    SSL_SESSION *psk = derive_psk_from_session(s);
    if (psk == NULL) {
        fprintf(stderr, "[client] derive_psk failed\n");
        exit(EXIT_FAILURE);
    }
    if (!save_session_to_file(psk, PSK_CLIENT_FILE))
        exit(EXIT_FAILURE);
    SSL_SESSION_free(psk);
    SSL_SESSION_free(s);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    printf("[client] conn#1 closed\n");
    fflush(stdout);
    return 1;
}

static int run_client_second(SSL_CTX *cctx)
{
    g_client_psk = load_session_from_file(PSK_CLIENT_FILE);
    if (g_client_psk == NULL) {
        fprintf(stderr, "[client] failed to load PSK from %s\n",
                PSK_CLIENT_FILE);
        exit(EXIT_FAILURE);
    }
    printf("[client] PSK loaded from %s\n", PSK_CLIENT_FILE);

    int fd = connect_to_server();
    SSL *ssl = SSL_new(cctx);
    SSL_set_fd(ssl, fd);
    SSL_set_connect_state(ssl);

    printf("[client] conn#2 starting PSK handshake...\n");
    if (SSL_connect(ssl) <= 0) ssl_die("SSL_connect#2");

    printf("[client] conn#2 PSK handshake done, cipher=%s, reused=%d\n",
           SSL_get_cipher_name(ssl), SSL_session_reused(ssl));
    print_peer_cert(ssl, "client#2");
    printf("[client] callbacks: use_session_cb_cnt=%d\n",
           g_use_session_cb_cnt);
    fflush(stdout);

    /* 读哨兵确认 PSK 握手完整 */
    if (!client_recv_sentinel(ssl)) {
        fprintf(stderr, "[client] conn#2 recv sentinel failed\n");
        exit(EXIT_FAILURE);
    }

    int reused = SSL_session_reused(ssl);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    printf("[client] conn#2 closed\n");
    return reused;
}

int main(void)
{
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS, NULL);

    SSL_CTX *mtls_cctx = create_mtls_client_ctx();
    SSL_CTX *psk_cctx  = create_psk_client_ctx();

    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        run_server();
        SSL_CTX_free(mtls_cctx);
        SSL_CTX_free(psk_cctx);
        _exit(EXIT_SUCCESS);
    }

    usleep(300 * 1000);

    run_client_first(mtls_cctx);
    usleep(100 * 1000);
    int reused = run_client_second(psk_cctx);

    int status = 0;
    waitpid(pid, &status, 0);

    SSL_SESSION_free(g_client_psk);
    SSL_CTX_free(mtls_cctx);
    SSL_CTX_free(psk_cctx);

    printf("\n[main] server exited status=%d, PSK handshake reused=%d\n",
           WEXITSTATUS(status), reused);
    if (reused
        && g_use_session_cb_cnt >= 1
        && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("[main] TEST PASS\n");
        return EXIT_SUCCESS;
    }
    printf("[main] TEST FAIL\n");
    return EXIT_FAILURE;
}