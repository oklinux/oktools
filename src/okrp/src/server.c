/* src/server.c —— okrp_server.py 的 C 版（能力等价精简实现）
 *
 * 提供：TCP 监听 → 服务端侧握手（验签 + 协商加密）→ T_STREAM 多流分发到后端端口。
 * 与 Python 版一致的部分：HELLO/HELLO_ACK 报文与签名消息、X25519+HKDF+ChaCha20 会话密钥、
 * T_STREAM 子帧格式（sid4|flags1|body）。
 * 精简的部分：不做 MAC 白名单、DHT 小流量、反向隧道、BT/UDP 打洞服务（那些已各自有
 * 独立 ctl 命令：dht.* / small.* / symnat.run / hp.*）。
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
    int usock;               /* UDP 侧监听：给打洞用，打通后整条链交 udpstream */
    pthread_t th;
    pthread_t ann_th;
    int ann_run;
    char iid[64];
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
                ok_log("info", "srv 收到开流 sid=%d → %s:%d", sid, host, port);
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
    ok_log("warn", "srv_conn 结束：%s（errno=%d）", n < 0 ? "recv/read 失败" : "服务端停止", n < 0 ? errno : 0);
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
        char pfp[64] = "";
        int cry = 0, mx = 0;
        if (ok_link_server_handshake(l, pfp, sizeof pfp, &cry, &mx) != 0) {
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

/* UDP 侧：等对方打洞包，第一条打通后把 fd 交给 udpstream，整条链路走 UDP 外层
   （内层仍是 TCP 转发）。为免两个 udpstream 抢同一个监听 fd，这里只接一条。 */
static void *srv_udp_accept(void *arg)
{
    (void)arg;
    uint8_t buf[512];
    while (S.running && S.usock >= 0) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        ssize_t n = recvfrom(S.usock, buf, sizeof buf, 0, (struct sockaddr *)&fa, &fl);
        if (n < 5) { usleep(10000); continue; }
        if (memcmp(buf, "OKRP", 4) != 0 || buf[4] != U_PUNCH) continue;
        char ip[46];
        inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip);
        int port = ntohs(fa.sin_port);
        sendto(S.usock, buf, (size_t)n, 0, (struct sockaddr *)&fa, fl);
        ok_log("info", "UDP 打洞包来自 %s:%d，交给 udpstream", ip, port);
        int fd = S.usock;
        S.usock = -1;
        ok_link_t *l = calloc(1, sizeof *l);
        if (!l) { close(fd); break; }
        ok_link_init(l, fd);
        ok_link_use_udp(l);
        if (ok_us_open(fd, ip, port) != 0) { ok_link_close(l); free(l); break; }
        if (ok_link_server_handshake(l, NULL, 0, NULL, NULL) != 0) { ok_link_close(l); free(l); break; }
        srv_conn(l);
        break;
    }
    return NULL;
}

/* 0 端口：在 50000-65000 里随机取一个空闲端口 */
/* 0 端口时用的端口：先读本机 srv-port（重启后沿用，免得对端每次都要重新查），
   没有就随机取一个写进去。 */
static int srv_pick_port(void)
{
    static int seeded = 0;
    if (!seeded) { srand((unsigned)(time(NULL) ^ getpid())); seeded = 1; }
    char base[512];
    if (ok_local_dir(base, sizeof base) == 0) {
        char pth[640];
        snprintf(pth, sizeof pth, "%s/srv-port", base);
        FILE *f = fopen(pth, "r");
        if (f) {
            int p = 0;
            int got = fscanf(f, "%d", &p);
            fclose(f);
            if (got == 1 && p >= 50000 && p <= 65000) return p;
        }
        int p = 50000 + (rand() % 15001);
        f = fopen(pth, "w");
        if (f) { fprintf(f, "%d\n", p); fclose(f); }
        return p;
    }
    return 50000 + (rand() % 15001);
}

int ok_srv_start(int lport, const char *bindip)
{
    if (S.running) return -1;
    char keep_iid[64];
    int keep_ann = S.ann_run;
    snprintf(keep_iid, sizeof keep_iid, "%s", S.iid);
    memset(&S, 0, sizeof S);
    snprintf(S.iid, sizeof S.iid, "%s", keep_iid);
    S.ann_run = keep_ann;
    pthread_mutex_init(&S.lk, NULL);
    S.lsock = socket(AF_INET, SOCK_STREAM, 0);
    if (S.lsock < 0) return -1;
    int one = 1;
    setsockopt(S.lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    int bound = 0;
    int tries = lport <= 0 ? 200 : 1;
    for (int t = 0; t < tries; t++) {
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)(lport > 0 ? lport : srv_pick_port()));
        inet_pton(AF_INET, bindip && *bindip ? bindip : "0.0.0.0", &sa.sin_addr);
        if (bind(S.lsock, (struct sockaddr *)&sa, sizeof sa) == 0) { bound = 1; break; }
    }
    if (!bound) {
        ok_log("warn", "服务端监听 %d 失败 errno=%d", lport, errno);
        close(S.lsock);
        S.lsock = -1;
        return -2;
    }
    /* 0 端口时 bind 由内核确定，统一从 getsockname 取实际值 */
    {
        struct sockaddr_in got;
        unsigned gl = sizeof got;
        if (getsockname(S.lsock, (struct sockaddr *)&got, &gl) == 0)
            lport = ntohs(got.sin_port);
    }
    if (listen(S.lsock, 32) != 0) {
        ok_log("warn", "服务端 listen %d 失败 errno=%d", lport, errno);
        close(S.lsock);
        S.lsock = -1;
        return -2;
    }
    S.lport = lport;
    S.running = 1;
    /* UDP 侧同端口：给打洞用，失败不影响 TCP 监听 */
    S.usock = socket(AF_INET, SOCK_DGRAM, 0);
    if (S.usock >= 0) {
        setsockopt(S.usock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)lport);
        inet_pton(AF_INET, bindip && *bindip ? bindip : "0.0.0.0", &sa.sin_addr);
        if (bind(S.usock, (struct sockaddr *)&sa, sizeof sa) == 0) {
            pthread_t uth;
            if (pthread_create(&uth, NULL, srv_udp_accept, NULL) == 0) pthread_detach(uth);
        } else {
            close(S.usock);
            S.usock = -1;
        }
    }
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
    S.ann_run = 0;
    S.running = 0;
    shutdown(S.lsock, SHUT_RDWR);
    close(S.lsock);
    S.lsock = -1;
    if (S.usock >= 0) { close(S.usock); S.usock = -1; }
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

/* 把"id → 本机地址:入口端口"通告到 tracker，客户端只按 id 查到这一条。
   公共 tracker 的条目有有效期，300 秒重发一次。 */
/* 本机第一个可用的非回环 IPv4，给 tracker 通告和签发用 */
void ok_srv_lan_ip(char *out, size_t cap)
{
    ok_if_t ifs[16];
    int n = ok_netif_list(ifs, 16);
    out[0] = 0;
    for (int i = 0; i < n; i++) {
        if (ifs[i].addr[0] && strncmp(ifs[i].addr, "127.", 4) != 0 &&
            strcmp(ifs[i].addr, "0.0.0.0") != 0) {
            snprintf(out, cap, "%s", ifs[i].addr);
            return;
        }
    }
}

static void *srv_announce(void *arg)
{
    (void)arg;
    uint8_t h[20];
    ok_tracker_hash(S.iid, h);
    while (S.ann_run) {
        int done = 0;
        /* 只报一条地址：优先公网出口，没有就报首块非回环网卡。
           不再逐网卡把内网地址当 IP 提交（公网 tracker 会直接丢掉），
           内网地址以种子 [lan] 段的文本为准。 */
        char myip[64] = "";
        ok_netif_public_ip(myip, sizeof myip);
        if (!myip[0]) ok_srv_lan_ip(myip, sizeof myip);
        for (int i = 0; i < ok_tracker_count() && !done && S.ann_run; i++) {
            int tp = 0;
            const char *th = ok_tracker_default(i, &tp);
            if (!th) continue;
            ok_peer_t peers[8];
            if (ok_tracker_announce(th, tp, h, S.lport, 3000, peers, 8, myip[0] ? myip : NULL) >= 0) {
                ok_log("info", "已通告 tracker %s：iid=%s 端口=%d 地址=%s", th, S.iid, S.lport, myip);
                done = 1;
            }
        }
        if (!done) ok_log("warn", "tracker 通告未成功");
        for (int i = 0; i < 300 && S.ann_run; i++) usleep(1000000);
    }
    return NULL;
}

void ok_srv_track(const char *iid)
{
    if (!iid || !iid[0]) return;
    snprintf(S.iid, sizeof S.iid, "%s", iid);
    if (S.ann_run) return;
    S.ann_run = 1;
    if (pthread_create(&S.ann_th, NULL, srv_announce, NULL) != 0) {
        S.ann_run = 0;
        ok_log("warn", "tracker 通告线程起不来");
    } else pthread_detach(S.ann_th);
}

int ok_srv_lport(void) { return S.lport; }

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
