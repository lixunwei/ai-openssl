/*
 * mTLS + TLS 1.3 会话复用示例
 * --------------------------------------------
 * 真实 TCP socket + fork 模型：
 *   - 子进程：server，listen + accept 两个连接，依次完成握手后退出
 *   - 父进程：client，第一次连接完成 mTLS 握手并保存会话到 session.der，
 *             第二次连接加载会话并通过 SSL_set_session 实现复用
 *
 * 编译：make
 * 运行：LD_LIBRARY_PATH=../build-dbg ./mtls_session_resumption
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

#define PORT            44330
#define CA_FILE_ROOT    "../../test/certs/rootcert.pem"
#define CA_FILE_INT     "../../test/certs/root-cert.pem"
#define SERVER_CERT     "../../test/certs/servercert.pem"
#define SERVER_KEY      "../../test/certs/serverkey.pem"
#define CLIENT_CERT     "../../test/certs/ee-client-chain.pem"
#define CLIENT_KEY      "../../test/certs/ee-key.pem"
#define SESSION_FILE    "session.der"

static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

static void ssl_die(SSL *ssl, const char *msg)
{
    unsigned long e;
    fprintf(stderr, "[ssl] %s\n", msg);
    while ((e = ERR_get_error()) != 0)
        fprintf(stderr, "  %s\n", ERR_error_string(e, NULL));
    if (ssl != NULL) {
        int err = SSL_get_error(ssl, 0);
        fprintf(stderr, "  SSL_get_error=%d\n", err);
    }
    exit(EXIT_FAILURE);
}

static void load_trust_anchors(SSL_CTX *ctx)
{
    /*
     * 加载两个根：
     *   rootcert.pem  —— 签发 servercert.pem（验证服务器证书）
     *   root-cert.pem —— 签发 ca-cert.pem，ca-cert 再签发 ee-cert（验证客户端证书链）
     */
    if (SSL_CTX_load_verify_locations(ctx, CA_FILE_ROOT, NULL) <= 0)
        ssl_die(NULL, "SSL_CTX_load_verify_locations(rootcert)");
    if (SSL_CTX_load_verify_locations(ctx, CA_FILE_INT, NULL) <= 0)
        ssl_die(NULL, "SSL_CTX_load_verify_locations(root-cert)");
}

static SSL_CTX *create_server_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        ssl_die(NULL, "SSL_CTX_new(server)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_file(ctx, SERVER_CERT, SSL_FILETYPE_PEM) <= 0)
        ssl_die(NULL, "SSL_CTX_use_certificate_file(server)");
    if (SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY, SSL_FILETYPE_PEM) <= 0)
        ssl_die(NULL, "SSL_CTX_use_PrivateKey_file(server)");

    load_trust_anchors(ctx);

    /* mTLS：要求并验证客户端证书 */
    SSL_CTX_set_verify(ctx,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);

    /* 启用服务器端会话缓存以支持 TLS 1.3 票据复用 */
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);

    /*
     * 设置 session id context（TLS 1.3 resumption 必需，否则握手时
     * 服务端会返回 "session id context uninitialized" 警报）。
     */
    static const unsigned char sid_ctx[] = "mtls-resume-test";
    SSL_CTX_set_session_id_context(ctx, sid_ctx, sizeof(sid_ctx) - 1);
    return ctx;
}

static SSL_CTX *create_client_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
        ssl_die(NULL, "SSL_CTX_new(client)");

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, CLIENT_CERT) <= 0)
        ssl_die(NULL, "SSL_CTX_use_certificate_chain_file(client)");
    if (SSL_CTX_use_PrivateKey_file(ctx, CLIENT_KEY, SSL_FILETYPE_PEM) <= 0)
        ssl_die(NULL, "SSL_CTX_use_PrivateKey_file(client)");

    load_trust_anchors(ctx);

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}

/*
 * TLS 1.3 下，服务端在握手完成后会发 NewSessionTicket，但若用阻塞 socket，
 * 服务端的 SSL_accept 返回时票据可能未刷到 socket；客户端 SSL_read_ex 又会
 * 阻塞等待。这里改用哨兵字节方式：服务端 SSL_write 一个 'R'，会把票据
 * 和哨兵一并发出；客户端读到 'R' 即说明票据已全部到达。
 */

static int save_session(SSL *ssl, const char *path)
{
    SSL_SESSION *sess = SSL_get1_session(ssl);
    if (sess == NULL) {
        fprintf(stderr, "[save] SSL_get1_session returned NULL\n");
        return 0;
    }

    unsigned char *der = NULL;
    int len = i2d_SSL_SESSION(sess, &der);
    SSL_SESSION_free(sess);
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

    printf("[client] session saved to %s (%d bytes)\n", path, len);
    return 1;
}

static SSL_SESSION *load_session(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL)
        die("fopen(load)");
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) {
        fprintf(stderr, "[load] session file empty\n");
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
        fprintf(stderr, "[load] d2i_SSL_SESSION failed\n");
    return sess;
}

/*
 * 简单应用协议：
 *   - 服务端握手后写一个哨兵字节 ('R')，强制把 NewSessionTicket 刷到 socket
 *   - 客户端读到哨兵字节即表示握手 + 票据已全部接收
 */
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
    /*
     * 循环读取：可能先收到 NewSessionTicket（内部处理，返回 WANT_READ），
     * 后收到哨兵字节（返回 1）。最多重试 8 次以容忍多张票据。
     */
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

static void print_session_info(SSL *ssl, const char *tag)
{
    SSL_SESSION *s = SSL_get1_session(ssl);
    if (s == NULL) {
        printf("[%s] no session\n", tag);
        return;
    }
    unsigned int idlen = 0;
    const unsigned char *id = SSL_SESSION_get_id(s, &idlen);
    const SSL_CIPHER *cipher = SSL_SESSION_get0_cipher(s);
    printf("[%s] session id (len=%u): ", tag, idlen);
    for (unsigned int i = 0; i < idlen && i < 32; i++)
        printf("%02x", id[i]);
    printf("\n[%s] cipher=%s version=0x%x reused=%d\n",
           tag,
           cipher ? SSL_CIPHER_get_name(cipher) : "(null)",
           SSL_SESSION_get_protocol_version(s),
           SSL_session_reused(ssl));
    SSL_SESSION_free(s);
}

static void print_peer_cert(SSL *ssl, const char *tag)
{
    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (peer == NULL) {
        printf("[%s] peer cert = (null)\n", tag);
        return;
    }
    char subj[256], issuer[256];
    X509_NAME_oneline(X509_get_subject_name(peer), subj, sizeof(subj));
    X509_NAME_oneline(X509_get_issuer_name(peer), issuer, sizeof(issuer));
    printf("[%s] peer subject=%s\n[%s] peer issuer=%s\n",
           tag, subj, tag, issuer);
    X509_free(peer);
}

static int run_server(SSL_CTX *sctx)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0)
        die("socket");
    int yes = 1;
    if (setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) < 0)
        die("setsockopt");

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(PORT);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        die("bind");
    if (listen(lfd, 4) < 0)
        die("listen");

    printf("[server] listening on 127.0.0.1:%d\n", PORT);
    fflush(stdout);

    int conn_idx;
    for (conn_idx = 1; conn_idx <= 2; conn_idx++) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0)
            die("accept");
        printf("[server] connection #%d accepted\n", conn_idx);
        fflush(stdout);

        SSL *ssl = SSL_new(sctx);
        if (ssl == NULL)
            ssl_die(NULL, "SSL_new(server)");
        SSL_set_fd(ssl, cfd);
        SSL_set_accept_state(ssl);

        if (SSL_accept(ssl) <= 0)
            ssl_die(ssl, "SSL_accept");

        printf("[server] conn#%d handshake done, cipher=%s\n",
               conn_idx, SSL_get_cipher_name(ssl));
        print_peer_cert(ssl, "server");
        print_session_info(ssl, "server");
        fflush(stdout);

        /*
         * 发送哨兵字节：触发 NewSessionTicket (TLS 1.3) 刷到 socket；
         * 客户端读到哨兵即说明握手 + 票据已全部到位。
         */
        if (!server_send_sentinel(ssl)) {
            fprintf(stderr, "[server] conn#%d send_sentinel failed\n",
                    conn_idx);
        }

        /* 等待客户端 close_notify */
        unsigned char buf[16];
        size_t n = 0;
        SSL_read_ex(ssl, buf, sizeof(buf), &n);

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
        printf("[server] conn#%d closed\n", conn_idx);
        fflush(stdout);
    }

    close(lfd);
    SSL_CTX_free(sctx);
    return 0;
}

static int run_client(SSL_CTX *cctx, int resume)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        die("socket");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(PORT);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        die("connect");

    SSL *ssl = SSL_new(cctx);
    if (ssl == NULL)
        ssl_die(NULL, "SSL_new(client)");
    SSL_set_fd(ssl, fd);
    SSL_set_connect_state(ssl);

    /* 设置服务器主机名（用于证书 hostname 校验） */
    if (!SSL_set1_host(ssl, "server.example"))
        ssl_die(ssl, "SSL_set1_host");

    if (resume) {
        SSL_SESSION *sess = load_session(SESSION_FILE);
        if (sess == NULL) {
            fprintf(stderr, "[client] resume: no session loaded\n");
            exit(EXIT_FAILURE);
        }
        if (!SSL_set_session(ssl, sess)) {
            fprintf(stderr, "[client] SSL_set_session failed\n");
            SSL_SESSION_free(sess);
            exit(EXIT_FAILURE);
        }
        printf("[client] reconnecting with saved session...\n");
        SSL_SESSION_free(sess);
    }

    if (SSL_connect(ssl) <= 0)
        ssl_die(ssl, "SSL_connect");

    printf("[client] %s handshake done, cipher=%s\n",
           resume ? "second" : "first",
           SSL_get_cipher_name(ssl));
    print_peer_cert(ssl, "client");
    print_session_info(ssl, "client");
    fflush(stdout);

    /*
     * 读哨兵字节：确保服务端的 NewSessionTicket (TLS 1.3) 已被接收处理。
     * 第一次握手成功后保存会话到 session.der，第二次握手直接复用。
     */
    if (!client_recv_sentinel(ssl)) {
        fprintf(stderr, "[client] recv sentinel failed\n");
        exit(EXIT_FAILURE);
    }
    if (!resume) {
        if (!save_session(ssl, SESSION_FILE))
            exit(EXIT_FAILURE);
    }

    int reused = SSL_session_reused(ssl);
    printf("[client] session reused = %s\n", reused ? "YES" : "NO");
    fflush(stdout);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return reused;
}

int main(void)
{
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS, NULL);

    SSL_CTX *sctx = create_server_ctx();
    SSL_CTX *cctx = create_client_ctx();

    pid_t pid = fork();
    if (pid < 0)
        die("fork");
    if (pid == 0) {
        /* 子进程：server */
        run_server(sctx);
        SSL_CTX_free(cctx);
        _exit(EXIT_SUCCESS);
    }

    /* 父进程：client，等 server 起 listen */
    usleep(300 * 1000);

    run_client(cctx, 0);

    /* 短暂等待 server 进入第二次 accept */
    usleep(100 * 1000);

    int reused = run_client(cctx, 1);

    int status = 0;
    waitpid(pid, &status, 0);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    printf("\n[main] server exited status=%d, second-conn reused=%d\n",
           WEXITSTATUS(status), reused);

    if (reused && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("[main] TEST PASS\n");
        return EXIT_SUCCESS;
    }
    printf("[main] TEST FAIL\n");
    return EXIT_FAILURE;
}