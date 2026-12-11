#include "okrp.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define RING_CAP  (1u << 20)
#define MAX_STREAM 128

typedef struct {
    uint8_t buf[RING_CAP];
    size_t head, tail, len;
    pthread_mutex_t m;
    pthread_cond_t cv;
} ring_t;

typedef struct {
    int sid;
    int fd;            /* 本机目标连接（服务端侧才用；客户端侧为 -1） */
    int state;         /* 0 未开 1 已开 2 失败 3 已关 */
    ring_t r;
    pthread_t th;
    int running;
} stream_t;

typedef struct { int sid, flags; } wjob_t;

static struct {
    int fd;
    long last_rx_ms;     /* 最近一次从链路收到帧的时刻（CLOCK_MONOTONIC 毫秒） */
    int connected;
    int encrypted, mux_ok;
    ok_link_t link;
    pthread_t reader;
    int reader_run;
    int single_state;    /* 0 空闲 1 已开 2 失败 3 已关 4 已发 OPEN */
    char last_err[128];
    ring_t r;
    stream_t st[MAX_STREAM];
    int latch_ok, latch_fail;
    int stream_ok_sid, stream_fail_sid, stream_close_sid;
    char stream_fail_why[128];
} G;

/* ---------------- ring ---------------- */
static void ring_init(ring_t *r)
{
    r->head = r->tail = r->len = 0;
    pthread_mutex_init(&r->m, NULL);
    pthread_cond_init(&r->cv, NULL);
}

static size_t ring_put(ring_t *r, const uint8_t *d, size_t n)
{
    size_t put = 0;
    pthread_mutex_lock(&r->m);
    while (put < n && r->len < RING_CAP) {
        r->buf[r->tail] = d[put++];
        r->tail = (r->tail + 1) % RING_CAP;
        r->len++;
    }
    pthread_cond_signal(&r->cv);
    pthread_mutex_unlock(&r->m);
    return put;
}

static size_t ring_get(ring_t *r, uint8_t *out, size_t cap, int timeout_ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    size_t got = 0;
    pthread_mutex_lock(&r->m);
    while (r->len == 0 && timeout_ms > 0) {
        if (pthread_cond_timedwait(&r->cv, &r->m, &ts) != 0) break;
    }
    while (got < cap && r->len > 0) {
        out[got++] = r->buf[r->head];
        r->head = (r->head + 1) % RING_CAP;
        r->len--;
    }
    pthread_mutex_unlock(&r->m);
    return got;
}

/* ---------------- 服务端侧：从本地目标读，发到链路 ---------------- */
static void single_pump_loop(stream_t *s);

static void *single_pump(void *arg)
{
    single_pump_loop((stream_t *)arg);
    return NULL;
}

static void single_pump_loop(stream_t *s)
{
    uint8_t buf[16384];
    while (s->state == 1) {
        ssize_t n = read(s->fd, buf, sizeof buf);
        if (n <= 0) break;
        if (ok_link_send(&G.link, T_DATA, buf, (size_t)n) != 0) break;
    }
    ok_link_send(&G.link, T_CLOSE, NULL, 0);
    s->state = 3;
}

static void *stream_pump(void *arg)
{
    stream_t *s = (stream_t *)arg;
    uint8_t buf[16384];
    while (s->state == 1) {
        ssize_t n = read(s->fd, buf, sizeof buf);
        if (n <= 0) break;
        uint8_t hdr[5];
        uint32_t sid = (uint32_t)s->sid;
        hdr[0] = (uint8_t)sid; hdr[1] = 0; hdr[2] = 0; hdr[3] = 0;
        (void)hdr;
        /* T_STREAM 载荷 = sid(4 大端) | flags(1) | body */
        uint8_t pkt[5 + sizeof buf];
        pkt[0] = (uint8_t)(sid >> 24); pkt[1] = (uint8_t)(sid >> 16);
        pkt[2] = (uint8_t)(sid >> 8);  pkt[3] = (uint8_t)sid;
        pkt[4] = 2;
        memcpy(pkt + 5, buf, (size_t)n);
        if (ok_link_send(&G.link, T_STREAM, pkt, 5 + (size_t)n) != 0) break;
    }
    uint8_t cl[5];
    cl[0] = (uint8_t)((uint32_t)s->sid >> 24); cl[1] = (uint8_t)((uint32_t)s->sid >> 16);
    cl[2] = (uint8_t)((uint32_t)s->sid >> 8);  cl[3] = (uint8_t)s->sid;
    cl[4] = 3;
    ok_link_send(&G.link, T_STREAM, cl, 5);
    s->state = 3;
    return NULL;
}

/* ---------------- 读线程 ---------------- */
static stream_t *find_stream(int sid)
{
    for (int i = 0; i < MAX_STREAM; i++)
        if (G.st[i].sid == sid && G.st[i].state != 0) return &G.st[i];
    return NULL;
}

static void *reader_main(void *arg)
{
    (void)arg;
    uint8_t buf[64 * 1024];
    while (G.reader_run) {
        int ft = 0;
        ssize_t n = ok_link_recv(&G.link, &ft, buf, sizeof buf);
        if (n >= 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            G.last_rx_ms = (long)now.tv_sec * 1000L + now.tv_nsec / 1000000L;
        }
        if (n < 0) {
            ok_log("warn", "链路读取结束（%zd）", n);
            break;
        }
        switch (ft) {
        case T_PING:
            ok_link_send(&G.link, T_PONG, NULL, 0);
            break;
        case T_PONG:
            break;
        case T_DATA:
            ring_put(&G.r, buf, (size_t)n);
            break;
        case T_OPEN_OK:
            G.single_state = 1;
            G.latch_ok = 1;
            break;
        case T_OPEN_FAIL: {
            G.single_state = 2;
            G.latch_fail = 1;
            buf[n < (ssize_t)sizeof buf ? n : (ssize_t)sizeof buf - 1] = 0;
            char why[128] = "";
            ok_jget((char *)buf, "why", why, sizeof why);
            snprintf(G.last_err, sizeof G.last_err, "%s", why);
            break;
        }
        case T_CLOSE:
            G.single_state = 3;
            break;
        case T_STREAM: {
            if (n < 5) break;
            int sid = (int)((uint32_t)buf[0] << 24 | (uint32_t)buf[1] << 16 |
                            (uint32_t)buf[2] << 8 | (uint32_t)buf[3]);
            int flags = buf[4];
            uint8_t *body = buf + 5;
            size_t blen = (size_t)n - 5;
            stream_t *s = find_stream(sid);
            if (flags == 2) {
                if (s) ring_put(&s->r, body, blen);
            } else if (flags == 3) {
                ok_log("info", "收到流 %d 关闭帧", sid);
                if (s) s->state = 3;
                G.stream_close_sid = sid;
            } else if (flags == 4) {
                if (s) s->state = 1;
                G.stream_ok_sid = sid;
            } else if (flags == 5) {
                if (s) s->state = 2;
                G.stream_fail_sid = sid;
                body[blen < 127 ? blen : 127] = 0;
                char why[128] = "";
                ok_jget((char *)body, "why", why, sizeof why);
                snprintf(G.stream_fail_why, sizeof G.stream_fail_why, "%s", why);
            } else if (flags == 1) {
                /* 对端要求开流：本端连目标并回 4 或 5 */
                int lport = 0;
                char lp[16] = "";
                body[blen < 127 ? blen : 127] = 0;
                ok_jget((char *)body, "lport", lp, sizeof lp);
                lport = atoi(lp);
                int cfd = -1;
                if (lport > 0) {
                    struct sockaddr_in sa;
                    memset(&sa, 0, sizeof sa);
                    sa.sin_family = AF_INET;
                    sa.sin_port = htons((uint16_t)lport);
                    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    cfd = socket(AF_INET, SOCK_STREAM, 0);
                    if (cfd >= 0 && connect(cfd, (struct sockaddr *)&sa, sizeof sa) != 0) {
                        close(cfd); cfd = -1;
                    }
                }
                uint8_t rp[5 + 64];
                rp[0] = (uint8_t)((uint32_t)sid >> 24); rp[1] = (uint8_t)((uint32_t)sid >> 16);
                rp[2] = (uint8_t)((uint32_t)sid >> 8);  rp[3] = (uint8_t)sid;
                if (cfd < 0) {
                    rp[4] = 5;
                    const char *w = "{\"why\":\"connect failed\"}";
                    memcpy(rp + 5, w, strlen(w));
                    ok_link_send(&G.link, T_STREAM, rp, 5 + strlen(w));
                } else {
                    stream_t *ns = NULL;
                    for (int i = 0; i < MAX_STREAM; i++)
                        if (G.st[i].state == 0) { ns = &G.st[i]; break; }
                    if (!ns) { close(cfd); }
                    else {
                        ns->sid = sid; ns->fd = cfd; ns->state = 1;
                        ring_init(&ns->r);
                        char okj[48];
                        int kl = snprintf(okj, sizeof okj, "{\"lport\":%d}", lport);
                        rp[4] = 4;
                        memcpy(rp + 5, okj, (size_t)kl);
                        ok_link_send(&G.link, T_STREAM, rp, 5 + (size_t)kl);
                        pthread_create(&ns->th, NULL, stream_pump, ns);
                        ns->running = 1;
                    }
                }
            }
            break;
        }
        default:
            break;
        }
    }
    G.reader_run = 0;
    G.connected = 0;
    G.single_state = 3;
    snprintf(G.last_err, sizeof G.last_err, "link closed by peer");
    return NULL;
}

/* ---------------- 对外 ---------------- */
int ok_mux_connect(const char *host, int port, const char *expect_fp,
                   char *fp, size_t cap, int *crypto, int *mux)
{
    ok_mux_disconnect();
    memset(&G, 0, sizeof G);
    G.fd = -1;
    ring_init(&G.r);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
#ifdef TCP_USER_TIMEOUT
    /* 数据发出后 10 秒内没被确认就让内核把这条连接判死：
       链路被 TCP 重传退避卡住时，read/write 会直接报错，不必等默认的十几分钟。 */
    { int uto = 10000; setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, sizeof uto); }
#endif
    { int one = 1;
      setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
#ifdef TCP_KEEPIDLE
      int idle = 20, intv = 5, cnt = 3;
      setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
      setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intv, sizeof intv);
      setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
#endif
    }
    /* 连接与握手阶段给上读写超时：对端半死（进程停了但内核还 ACK）时
       不会把重连线程永久卡在 read 上；握手成功后清掉，读线程恢复无超时阻塞。 */
    { struct timeval tv = { 8, 0 };
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        snprintf(G.last_err, sizeof G.last_err, "connect: %s", strerror(errno));
        close(fd);
        return -1;
    }
    G.fd = fd;
    ok_link_init(&G.link, fd);
    if (!ok_ctl_key()) {
        snprintf(G.last_err, sizeof G.last_err, "no key");
        close(fd); G.fd = -1;
        return -1;
    }
    if (ok_link_client_handshake(&G.link, ok_ctl_key(), "okrpc", expect_fp,
                                 fp, cap, crypto, mux) != 0) {
        close(fd); G.fd = -1;
        return -1;
    }
    G.connected = 1;
    G.encrypted = G.link.encrypted;
    G.mux_ok = *mux;
    { struct timeval tv = { 0, 0 };
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    }
    G.reader_run = 1;
    pthread_create(&G.reader, NULL, reader_main, NULL);
    return 0;
}

static void stop_pumps(void)
{
    for (int i = 0; i < MAX_STREAM; i++) {
        if (G.st[i].running && G.st[i].state == 1) {
            G.st[i].state = 3;
            if (G.st[i].fd >= 0) shutdown(G.st[i].fd, SHUT_RDWR);
        }
    }
    for (int i = 0; i < MAX_STREAM; i++) {
        if (G.st[i].running) {
            pthread_join(G.st[i].th, NULL);
            G.st[i].running = 0;
        }
    }
}

void ok_mux_disconnect(void)
{
    stop_pumps();
    if (G.connected) {
        G.reader_run = 0;
        if (G.fd >= 0) shutdown(G.fd, SHUT_RDWR);
        if (G.reader) pthread_join(G.reader, NULL);
        ok_link_close(&G.link);
        G.connected = 0;
    }
    G.fd = -1;
}

int ok_mux_tunnel_open(int lport, int timeout_ms)
{
    if (!G.connected) return -1;
    char req[64];
    int rl = snprintf(req, sizeof req, "{\"lport\":%d,\"host\":\"127.0.0.1\"}", lport);
    G.single_state = 4;
    G.latch_ok = G.latch_fail = 0;
    if (ok_link_send(&G.link, T_OPEN, req, (size_t)rl) != 0) return -1;
    for (int i = 0; i < timeout_ms / 20; i++) {
        if (G.latch_ok) return 0;
        if (G.latch_fail) return -2;
        usleep(20000);
    }
    return -3;
}

int ok_mux_tunnel_send(const uint8_t *d, size_t n)
{
    if (!G.connected || G.single_state != 1) return -1;
    return ok_link_send(&G.link, T_DATA, d, n);
}

ssize_t ok_mux_tunnel_recv(int timeout_ms, uint8_t *out, size_t cap)
{
    return (ssize_t)ring_get(&G.r, out, cap, timeout_ms);
}

int ok_mux_tunnel_close(void)
{
    if (!G.connected) return -1;
    return ok_link_send(&G.link, T_CLOSE, NULL, 0);
}

int ok_mux_stream_open_host(int sid, const char *host, int lport)
{
    if (!G.connected) return -1;
    stream_t *s = find_stream(sid);
    if (!s) {
        /* 先找从未用的，再回收已关的槽，避免长跑把 128 个槽耗光 */
        for (int i = 0; i < MAX_STREAM && !s; i++)
            if (G.st[i].state == 0) s = &G.st[i];
        for (int i = 0; i < MAX_STREAM && !s; i++)
            if (G.st[i].state == 3 && !G.st[i].running) s = &G.st[i];
    }
    if (!s) return -1;
    s->sid = sid; s->fd = -1; s->state = 4;
    ring_init(&s->r);
    char req[160];
    int rl = snprintf(req, sizeof req, "{\"lport\":%d,\"host\":\"%s\"}",
                      lport, host && *host ? host : "127.0.0.1");
    uint8_t pkt[5 + 48];
    pkt[0] = (uint8_t)((uint32_t)sid >> 24); pkt[1] = (uint8_t)((uint32_t)sid >> 16);
    pkt[2] = (uint8_t)((uint32_t)sid >> 8);  pkt[3] = (uint8_t)sid;
    pkt[4] = 1;
    memcpy(pkt + 5, req, (size_t)rl);
    G.stream_ok_sid = G.stream_fail_sid = 0;
    return ok_link_send(&G.link, T_STREAM, pkt, 5 + (size_t)rl);
}

int ok_mux_stream_open(int sid, int lport)
{
    return ok_mux_stream_open_host(sid, "127.0.0.1", lport);
}

int ok_mux_stream_state(int sid)
{
    stream_t *s = find_stream(sid);
    if (s) return s->state;
    if (G.stream_fail_sid == sid) return 2;
    return 0;
}

int ok_mux_stream_send(int sid, const uint8_t *d, size_t n)
{
    stream_t *s = find_stream(sid);
    if (!s || s->state != 1) return -1;
    uint8_t pkt[5 + 65536];
    pkt[0] = (uint8_t)((uint32_t)sid >> 24); pkt[1] = (uint8_t)((uint32_t)sid >> 16);
    pkt[2] = (uint8_t)((uint32_t)sid >> 8);  pkt[3] = (uint8_t)sid;
    pkt[4] = 2;
    if (n > 65536) n = 65536;
    memcpy(pkt + 5, d, n);
    return ok_link_send(&G.link, T_STREAM, pkt, 5 + n);
}

ssize_t ok_mux_stream_recv(int sid, int timeout_ms, uint8_t *out, size_t cap)
{
    stream_t *s = find_stream(sid);
    if (!s) return -1;
    return (ssize_t)ring_get(&s->r, out, cap, timeout_ms);
}

int ok_mux_stream_close(int sid)
{
    stream_t *s = find_stream(sid);
    if (!s) return -1;
    uint8_t pkt[5];
    pkt[0] = (uint8_t)((uint32_t)sid >> 24); pkt[1] = (uint8_t)((uint32_t)sid >> 16);
    pkt[2] = (uint8_t)((uint32_t)sid >> 8);  pkt[3] = (uint8_t)sid;
    pkt[4] = 3;
    s->state = 3;
    return ok_link_send(&G.link, T_STREAM, pkt, 5);
}

void ok_mux_status(int *connected, int *encrypted, int *mux_ok, int *single_state, char *err, size_t cap)
{
    *connected = G.connected;
    *encrypted = G.encrypted;
    *mux_ok = G.mux_ok;
    *single_state = G.single_state;
    if (err) snprintf(err, cap, "%s", G.last_err);
}

int ok_mux_ping(void)
{
    if (!G.connected) return -1;
    return ok_link_send(&G.link, T_PING, NULL, 0);
}

long ok_mux_last_rx(void)
{
    return G.last_rx_ms;
}
