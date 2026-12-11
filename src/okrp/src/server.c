/* src/server.c —— okrp_server.py 的 C 版（能力等价精简实现）
 *
 * 提供：TCP 监听 → 服务端侧握手（验签 + 协商加密）→ T_STREAM 多流分发到后端端口。
 * 与 Python 版一致的部分：HELLO/HELLO_ACK 报文与签名消息、X25519+HKDF+ChaCha20 会话密钥、
 * T_STREAM 子帧格式（sid4|flags1|body）。
 * 精简的部分：不做 MAC 白名单、DHT 小流量、反向隧道、BT/UDP 打洞服务（那些已各自有
 * 独立 ctl 命令：dht.* / small.* / symnat.run / hp.* / tstun.*）。
 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SRV_MAXSTREAM 256
#define SRV_PUMP_BUF 16384

enum { SF_OPEN = 1, SF_DATA = 2, SF_CLOSE = 3, SF_OK = 4, SF_FAIL = 5 };

typedef struct {
    ok_link_t *link;
    int sid;
    int bfd;                 /* 后端连接 */
    volatile int stop;
    pthread_t th;
} pump_arg_t;

/* 槽位一旦回收就只置 used=0 并把 arg 摘掉，泵线程自己持 arg 的副本，
   所以不会出现"关一个流、等一个线程"的等待，也不会和下一个流窜 sid。 */
typedef struct {
    int used;
    int sid;
    int bfd;
    ok_link_t *link;
    pump_arg_t *arg;
} srv_stream_t;

static struct {
    int running, stop;
    int lsock, lport;
    pthread_t th;
    pthread_mutex_t lk;
    srv_stream_t st[SRV_MAXSTREAM];
    int conns;
    int64_t bytes;
} S;

static void stream_body(uint8_t *buf, int sid, int flags, size_t *hlen)
{
    buf[0] = (uint8_t)(sid >> 24 & 0xff);
    buf[1] = (uint8_t)(sid >> 16 & 0xff);
    buf[2] = (uint8_t)(sid >> 8 & 0xff);
    buf[3] = (uint8_t)(sid & 0xff);
    buf[4] = (uint8_t)flags;
    *hlen = 5;
}

static int stream_send(ok_link_t *l, int sid, int flags, const uint8_t *body, size_t n)
{
    uint8_t *buf = malloc(n + 5);
    if (!buf) return -1;
    size_t h = 0;
    stream_body(buf, sid, flags, &h);
    if (n) memcpy(buf + 5, body, n);
    int rc = ok_link_send(l, T_STREAM, buf, n + 5);
    free(buf);
    return rc;
}

/* 一条后端流的泵线程：后端 → link */
static void *pump_up(void *p)
{
    pump_arg_t *a = p;
    uint8_t *buf = malloc(SRV_PUMP_BUF);
    if (!buf) { free(a); return NULL; }
    while (!a->stop) {
        ssize_t r = read(a->bfd, buf, SRV_PUMP_BUF);
        if (r <= 0) break;
        if (stream_send(a->link, a->sid, SF_DATA, buf, (size_t)r) != 0) break;
        pthread_mutex_lock(&S.lk);
        S.bytes += r;
        pthread_mutex_unlock(&S.lk);
    }
    if (!a->stop) stream_send(a->link, a->sid, SF_CLOSE, NULL, 0);
    pthread_mutex_lock(&S.lk);
    for (int i = 0; i < SRV_MAXSTREAM; i++)
        if (S.st[i].used && S.st[i].arg == a) {
            S.st[i].used = 0;
            S.st[i].arg = NULL;
            S.st[i].bfd = -1;
        }
    pthread_mutex_unlock(&S.lk);
    shutdown(a->bfd, SHUT_RDWR);
    free(buf);
    free(a);
    return NULL;
}

static void stream_reclaim(ok_link_t *l, int sid)
{
    for (int i = 0; i < SRV_MAXSTREAM; i++) {
        if (S.st[i].used && S.st[i].sid == sid && S.st[i].link == l) {
            if (S.st[i].arg) S.st[i].arg->stop = 1;
            shutdown(S.st[i].bfd, SHUT_RDWR);
            S.st[i].used = 0;
            S.st[i].arg = NULL;
            S.st[i].bfd = -1;
        }
    }
}

static srv_stream_t *stream_find(ok_link_t *l, int sid)
{
    for (int i = 0; i < SRV_MAXSTREAM; i++)
        if (S.st[i].used && S.st[i].sid == sid && S.st[i].link == l) return &S.st[i];
    return NULL;
}

/* 调用方需持有 S.lk */
static int stream_add(ok_link_t *link, int sid, int bfd)
{
    for (int i = 0; i < SRV_MAXSTREAM; i++) {
        if (!S.st[i].used) {
            pump_arg_t *a = calloc(1, sizeof *a);
            if (!a) return -1;
            a->link = link;
            a->sid = sid;
            a->bfd = bfd;
            S.st[i].used = 1;
            S.st[i].sid = sid;
            S.st[i].bfd = bfd;
            S.st[i].link = link;
            S.st[i].arg = a;
            if (pthread_create(&a->th, NULL, pump_up, a) != 0) {
                free(a);
                memset(&S.st[i], 0, sizeof S.st[i]);
            }
            return 0;
        }
    }
    return -1;
}

/* 服务端侧握手（与 okrp_server._do_handshake 对齐） */
static int srv_handshake(ok_link_t *l, int fd, char *peer, size_t pcap)
{
    const ok_key_t *me = ok_ctl_key();
    if (!me) { ok_log("warn", "服务端未加载密钥，拒绝握手"); return -1; }
    uint8_t buf[8192];
    int ft = 0;
    ssize_t n = ok_link_recv(l, &ft, buf, sizeof buf - 1);
    if (n < 0) return -1;
    buf[n] = 0;
    if (ft != T_HELLO) { ok_log("warn", "首帧不是 HELLO（type=%d）", ft); return -1; }

    char v[8] = "1", cpub[64] = "", cnonce[64] = "", cts[32] = "", cxp[64] = "", csig[160] = "";
    char cmac[64] = "";
    ok_jget((char *)buf, "v", v, sizeof v);
    ok_jget((char *)buf, "pub", cpub, sizeof cpub);
    ok_jget((char *)buf, "nonce", cnonce, sizeof cnonce);
    ok_jget((char *)buf, "ts", cts, sizeof cts);
    ok_jget((char *)buf, "xpk", cxp, sizeof cxp);
    ok_jget((char *)buf, "sig", csig, sizeof csig);
    ok_jget((char *)buf, "mac", cmac, sizeof cmac);

    int ver = atoi(v);
    if (ver != 1 && ver != 2) { ok_log("warn", "协议版本不支持 %d", ver); return -1; }
    uint8_t pub[32], nonce[32], xpk_c[32], sig[64];
    if (!cpub[0] || ok_b64_decode(cpub, strlen(cpub), pub) != 32) { ok_log("warn", "hello pub 无效"); return -1; }
    if (!cnonce[0] || ok_b64_decode(cnonce, strlen(cnonce), nonce) != 16) { ok_log("warn", "hello nonce 无效"); return -1; }
    if (!csig[0] || ok_b64_decode(csig, strlen(csig), sig) != 64) { ok_log("warn", "hello sig 无效"); return -1; }

    char msg[320];
    int ml = snprintf(msg, sizeof msg, "okrp-hello%s%s%s%s", cpub, cnonce, cts, cxp);
    if (ok_ed25519_verify(pub, (uint8_t *)msg, (size_t)ml, sig) != 0) {
        ok_log("warn", "客户端签名校验失败");
        return -1;
    }

    uint8_t snonce[16], xsk[32], xpk[32];
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { if (fread(snonce, 1, 16, f) != 16) memset(snonce, 0x3c, 16); fclose(f); }
    else memset(snonce, 0x3c, 16);
    if (ok_x25519_keypair(xpk, xsk) != 0) return -1;
    long long sts = (long long)time(NULL);

    char snb64[32], xb64[64], pubb64[64], ssig[128];
    ok_b64_encode(snonce, 16, snb64);
    ok_b64_encode(xpk, 32, xb64);
    ok_b64_encode(me->pub, 32, pubb64);
    int al = snprintf(msg, sizeof msg, "okrp-ack%s%s%lld%s", pubb64, snb64, sts, xb64);
    uint8_t asig[64];
    if (ok_ed25519_sign(me->seed, (uint8_t *)msg, (size_t)al, asig) != 0) return -1;
    ok_b64_encode(asig, 64, ssig);

    int cry = (ver >= 2 && cxp[0] != 0);
    char ack[800];
    snprintf(ack, sizeof ack,
             "{\"v\":2,\"pub\":\"%s\",\"nonce\":\"%s\",\"ts\":%lld,\"xpk\":\"%s\","
             "\"crypto\":%d,\"mux\":1,\"sig\":\"%s\"}",
             pubb64, snb64, sts, xb64, cry ? 1 : 0, ssig);
    if (ok_link_send(l, T_HELLO_ACK, ack, strlen(ack)) != 0) return -1;

    if (cry) {
        if (ok_b64_decode(cxp, strlen(cxp), xpk_c) != 32) { ok_log("warn", "客户端 xpk 无效"); return -1; }
        uint8_t shared[32], okm[128], salt[32];
        if (ok_x25519(xsk, xpk_c, shared) != 0) return -1;
        memcpy(salt, nonce, 16);
        memcpy(salt + 16, snonce, 16);
        const char *info = "okrp-v1";
        if (ok_hkdf_sha256(shared, 32, salt, 32, (const uint8_t *)info, strlen(info), okm, 128) != 0)
            return -1;
        /* 服务端：发送 s2c，接收 c2s */
        memcpy(l->send_key, okm + 64, 32);
        memcpy(l->send_mac, okm + 96, 32);
        memcpy(l->recv_key, okm, 32);
        memcpy(l->recv_mac, okm + 32, 32);
        l->encrypted = 1;
    }
    ok_log("info", "服务端握手完成 %s 加密=%d", peer, l->encrypted);
    return 0;
}

/* 单连接会话循环：处理 T_STREAM 与 T_OPEN */
static void *srv_conn(void *p)
{
    ok_link_t *l = (ok_link_t *)p;
    uint8_t *buf = malloc(4u * 1024 * 1024);
    ssize_t n;
    int ft;
    if (!buf) { ok_link_close(l); free(l); return NULL; }
    while (S.running && (n = ok_link_recv(l, &ft, buf, 4u * 1024 * 1024 - 1)) >= 0) {
        if (ft == T_PING) { ok_link_send(l, T_PONG, buf, (size_t)n); continue; }
        if (ft == T_STREAM) {
            if (n < 5) continue;
            int sid = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
            int flags = buf[4];
            uint8_t *body = buf + 5;
            size_t blen = (size_t)n - 5;
            if (flags == SF_OPEN) {
                char js[256];
                size_t jl = blen < sizeof js - 1 ? blen : sizeof js - 1;
                memcpy(js, body, jl);
                js[jl] = 0;
                char port_s[64] = "", host_s[64] = "";
                if (ok_jget(js, "port", port_s, sizeof port_s) != 0)
                    ok_jget(js, "lport", port_s, sizeof port_s);   /* 客户端 open_host 用 lport 键 */
                ok_jget(js, "host", host_s, sizeof host_s);
                int port = atoi(port_s);
                const char *host = host_s[0] ? host_s : "127.0.0.1";
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof sa);
                sa.sin_family = AF_INET;
                sa.sin_port = htons((uint16_t)port);
                inet_pton(AF_INET, host, &sa.sin_addr);
                int bfd = socket(AF_INET, SOCK_STREAM, 0);
                int cr = bfd >= 0 ? connect(bfd, (struct sockaddr *)&sa, sizeof sa) : -1;
                if (cr != 0) ok_log("warn", "srv 开流 sid=%d → %s:%d 失败 errno=%d", sid, host, port, errno);
                if (bfd >= 0 && cr == 0) {
                    if (stream_send(l, sid, SF_OK, NULL, 0) == 0) {
                        pthread_mutex_lock(&S.lk);
                        stream_add(l, sid, bfd);
                        pthread_mutex_unlock(&S.lk);
                        continue;
                    }
                    close(bfd);
                }
                if (bfd >= 0) close(bfd);
                stream_send(l, sid, SF_FAIL, (const uint8_t *)"connect", 7);
                continue;
            }
            pthread_mutex_lock(&S.lk);
            srv_stream_t *st = stream_find(l, sid);
            pthread_mutex_unlock(&S.lk);
            if (!st) continue;
            if (flags == SF_DATA) {
                size_t off = 0;
                while (off < blen) {
                    ssize_t w = write(st->bfd, body + off, blen - off);
                    if (w <= 0) break;
                    off += (size_t)w;
                }
                pthread_mutex_lock(&S.lk);
                S.bytes += (int64_t)blen;
                pthread_mutex_unlock(&S.lk);
            } else if (flags == SF_CLOSE) {
                pthread_mutex_lock(&S.lk);
                stream_reclaim(l, sid);
                pthread_mutex_unlock(&S.lk);
            }
            continue;
        }
        if (ft == T_OPEN) {
            char js[256];
            size_t jl = (size_t)n < sizeof js - 1 ? (size_t)n : sizeof js - 1;
            memcpy(js, buf, jl);
            js[jl] = 0;
            char port_s[64] = "";
            ok_jget(js, "port", port_s, sizeof port_s);
            int port = atoi(port_s);
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port = htons((uint16_t)port);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            int bfd = socket(AF_INET, SOCK_STREAM, 0);
            if (bfd >= 0 && connect(bfd, (struct sockaddr *)&sa, sizeof sa) == 0) {
                ok_link_send(l, T_OPEN_OK, NULL, 0);
                uint8_t *t = malloc(SRV_PUMP_BUF);
                while (t && S.running) {
                    ssize_t r = read(bfd, t, SRV_PUMP_BUF);
                    if (r <= 0) break;
                    if (ok_link_send(l, T_DATA, t, (size_t)r) != 0) break;
                }
                free(t);
                close(bfd);
                ok_link_send(l, T_CLOSE, NULL, 0);
                continue;
            }
            if (bfd >= 0) close(bfd);
            char why[64];
            snprintf(why, sizeof why, "{\"err\":\"connect %d\"}", port);
            ok_link_send(l, T_OPEN_FAIL, why, strlen(why));
            continue;
        }
        if (ft == T_DATA) continue;   /* 单流模式由 T_OPEN 分支内的泵处理 */
    }
    free(buf);
    pthread_mutex_lock(&S.lk);
    {
        int *ids = malloc(sizeof(int) * SRV_MAXSTREAM), nid = 0;
        for (int i = 0; i < SRV_MAXSTREAM; i++)
            if (S.st[i].used && S.st[i].link == l && ids) ids[nid++] = S.st[i].sid;
        for (int k = 0; k < nid; k++) stream_reclaim(l, ids[k]);
        free(ids);
    }
    S.conns--;
    pthread_mutex_unlock(&S.lk);
    ok_link_close(l);
    free(l);
    return NULL;
}

static void *srv_accept(void *arg)
{
    (void)arg;
    while (S.running) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        int fd = accept(S.lsock, (struct sockaddr *)&fa, &fl);
        if (fd < 0) {
            if (!S.running) break;
            usleep(20000);
            continue;
        }
        char peer[64];
        char ip[46];
        inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip);
        snprintf(peer, sizeof peer, "%s:%d", ip, ntohs(fa.sin_port));
        ok_link_t *l = calloc(1, sizeof *l);
        ok_link_init(l, fd);
        struct timeval tv = { 10, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (srv_handshake(l, fd, peer, sizeof peer) != 0) {
            ok_link_close(l);
            free(l);
            continue;
        }
        struct timeval zero = { 0, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero, sizeof zero);
        pthread_mutex_lock(&S.lk);
        S.conns++;
        pthread_mutex_unlock(&S.lk);
        pthread_t th;
        if (pthread_create(&th, NULL, srv_conn, l) != 0) {
            ok_link_close(l);
            free(l);
        } else {
            pthread_detach(th);
        }
    }
    return NULL;
}

int ok_srv_start(int lport, const char *bindip)
{
    if (S.running) return -1;
    memset(&S, 0, sizeof S);
    pthread_mutex_init(&S.lk, NULL);
    S.lsock = socket(AF_INET, SOCK_STREAM, 0);
    if (S.lsock < 0) return -1;
    int one = 1;
    setsockopt(S.lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)lport);
    inet_pton(AF_INET, bindip && *bindip ? bindip : "0.0.0.0", &sa.sin_addr);
    if (bind(S.lsock, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(S.lsock, 32) != 0) {
        ok_log("warn", "服务端监听 %d 失败 errno=%d", lport, errno);
        close(S.lsock);
        S.lsock = -1;
        return -2;
    }
    S.lport = lport;
    S.running = 1;
    if (pthread_create(&S.th, NULL, srv_accept, NULL) != 0) {
        close(S.lsock);
        S.lsock = -1;
        S.running = 0;
        return -3;
    }
    ok_log("info", "服务端监听 %s:%d", bindip && *bindip ? bindip : "0.0.0.0", lport);
    return 0;
}

void ok_srv_stop(void)
{
    if (!S.running) return;
    S.running = 0;
    shutdown(S.lsock, SHUT_RDWR);
    close(S.lsock);
    S.lsock = -1;
    pthread_join(S.th, NULL);
    pthread_mutex_lock(&S.lk);
    for (int i = 0; i < SRV_MAXSTREAM; i++) {
        if (S.st[i].used) {
            if (S.st[i].arg) S.st[i].arg->stop = 1;
            shutdown(S.st[i].bfd, SHUT_RDWR);
            S.st[i].used = 0;
            S.st[i].arg = NULL;
        }
    }
    pthread_mutex_unlock(&S.lk);
    usleep(50000);
    pthread_mutex_destroy(&S.lk);
}

int ok_srv_active(void) { return S.running; }

void ok_srv_stat(int *port, int *conns, int64_t *bytes, int *streams)
{
    pthread_mutex_lock(&S.lk);
    if (port) *port = S.lport;
    if (conns) *conns = S.conns;
    if (bytes) *bytes = S.bytes;
    if (streams) {
        int c = 0;
        for (int i = 0; i < SRV_MAXSTREAM; i++) if (S.st[i].used) c++;
        *streams = c;
    }
    pthread_mutex_unlock(&S.lk);
}
