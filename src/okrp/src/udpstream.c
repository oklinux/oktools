/* udpstream.c —— 建在已打通的 UDP 四元组上的可靠字节流（对齐 okrp_udp.UdpStream）
 *
 * 头 13 字节：magic "OKRP" | type(1) | seq(4) | ack(4)
 *   type 1=PUNCH 2=DATA 3=ACK 4=FIN
 * 发送窗口 64 包、MTU 1186、RTO 250ms、重传 12 次、乱序表 1024、
 * 接收缓冲 4MB、空闲 300s 判死。
 */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define US_MTU       1186
#define US_WINDOW    64
#define US_RTO_MS    250
#define US_MAX_RETRY 12
#define US_BUF_MAX   (4u * 1024 * 1024)
#define US_OOO_MAX   1024
#define US_IDLE_MS   300000
#define US_KEEPALIVE_MS 15000
#define US_HDR       13
#define US_MAXUNA    128

typedef struct {
    uint32_t seq;
    uint8_t data[US_MTU];
    size_t n;
    double ts;
    int tries;
    int used;
} una_t;

typedef struct {
    uint32_t seq;
    uint8_t *d;
    size_t n;
} ooo_t;

static struct {
    int fd;
    struct sockaddr_in peer;
    int inited, running, closed, threads_up;
    char err[128];

    uint32_t base, next_seq, expect;

    una_t un[US_MAXUNA];
    int nun;

    ooo_t ooo[US_OOO_MAX];
    int nooo;

    uint8_t *buf;
    size_t blen, bcap;

    double last_rx, last_tx;
    int mtu, window, rto_ms, max_retry, idle_ms;
    int64_t bytes_in, bytes_out;

    pthread_mutex_t m;
    pthread_cond_t cv;
    pthread_t rxth, txth;
} U;

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static void raw_send(int type, uint32_t seq, uint32_t ack, const uint8_t *d, size_t n)
{
    uint8_t pkt[US_HDR + US_MTU];
    memcpy(pkt, "OKRP", 4);
    pkt[4] = (uint8_t)type;
    put32(pkt + 5, seq);
    put32(pkt + 9, ack);
    if (n) memcpy(pkt + US_HDR, d, n);
    sendto(U.fd, pkt, US_HDR + n, 0, (struct sockaddr *)&U.peer, sizeof U.peer);
    U.last_tx = now_ms();
}

static void ack_now(void) { raw_send(U_ACK, 0, U.expect, NULL, 0); }

static void die(const char *why)
{
    if (U.closed) return;
    U.closed = 1;
    U.running = 0;
    if (why) snprintf(U.err, sizeof U.err, "%s", why);
    pthread_cond_broadcast(&U.cv);
}

/* ---------------- 收 ---------------- */
static void *rx_main(void *arg)
{
    (void)arg;
    uint8_t pkt[4096];
    while (U.running) {
        struct timeval tv = {0, 100000};
        setsockopt(U.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ssize_t n = recvfrom(U.fd, pkt, sizeof pkt, 0, NULL, NULL);
        if (n <= 0) {
            if (U.running && now_ms() - U.last_rx > U.idle_ms) die("UDP 流空闲超时");
            continue;
        }
        if (n < US_HDR || memcmp(pkt, "OKRP", 4) != 0) continue;
        int type = pkt[4];
        uint32_t seq = get32(pkt + 5);
        uint32_t ack = get32(pkt + 9);
        uint8_t *body = pkt + US_HDR;
        size_t blen = (size_t)n - US_HDR;

        pthread_mutex_lock(&U.m);
        U.last_rx = U.last_tx = now_ms();
        if (type == U_ACK) {
            if (ack > U.base) {
                for (int i = 0; i < US_MAXUNA; i++)
                    if (U.un[i].used && U.un[i].seq < ack) { U.un[i].used = 0; U.nun--; }
                U.base = ack;
                pthread_cond_broadcast(&U.cv);
            }
        } else if (type == U_DATA) {
            if (seq < U.expect) {
                ack_now();
            } else if (seq > U.expect) {
                if (U.nooo < US_OOO_MAX) {
                    uint8_t *cp = malloc(blen ? blen : 1);
                    if (cp) {
                        memcpy(cp, body, blen);
                        U.ooo[U.nooo].seq = seq;
                        U.ooo[U.nooo].d = cp;
                        U.ooo[U.nooo].n = blen;
                        U.nooo++;
                    }
                }
                ack_now();
            } else {
                if (U.blen + blen <= U.bcap) {
                    memcpy(U.buf + U.blen, body, blen);
                    U.blen += blen;
                    U.bytes_in += (int64_t)blen;
                }
                U.expect++;
                for (int again = 1; again;) {
                    again = 0;
                    for (int i = 0; i < U.nooo; i++) {
                        if (U.ooo[i].seq == U.expect) {
                            if (U.blen + U.ooo[i].n <= U.bcap) {
                                memcpy(U.buf + U.blen, U.ooo[i].d, U.ooo[i].n);
                                U.blen += U.ooo[i].n;
                                U.bytes_in += (int64_t)U.ooo[i].n;
                            }
                            free(U.ooo[i].d);
                            U.ooo[i] = U.ooo[U.nooo - 1];
                            U.nooo--;
                            U.expect++;
                            again = 1;
                            break;
                        }
                    }
                }
                ack_now();
                pthread_cond_broadcast(&U.cv);
            }
        } else if (type == U_FIN) {
            die(NULL);
        }
        pthread_mutex_unlock(&U.m);
    }
    return NULL;
}

/* ---------------- 重传 ---------------- */
static void *tx_main(void *arg)
{
    (void)arg;
    while (U.running) {
        usleep((useconds_t)(U.rto_ms * 500));
        if (!U.running) break;
        pthread_mutex_lock(&U.m);
        double t = now_ms();
        /* 没有业务数据时也维持 NAT 映射；PUNCH 只让对端刷新 last_rx，
           接收侧不回包，避免保活自身形成乒乓。 */
        if (t - U.last_tx >= US_KEEPALIVE_MS) raw_send(U_PUNCH, 0, U.expect, NULL, 0);
        for (int i = 0; i < US_MAXUNA; i++) {
            if (!U.un[i].used) continue;
            if (t - U.un[i].ts < U.rto_ms) continue;
            if (U.un[i].tries >= U.max_retry) {
                char w[64];
                snprintf(w, sizeof w, "UDP 重传超限 seq=%u", U.un[i].seq);
                die(w);
                break;
            }
            U.un[i].tries++;
            U.un[i].ts = t;
            raw_send(U_DATA, U.un[i].seq, U.expect, U.un[i].data, U.un[i].n);
        }
        pthread_mutex_unlock(&U.m);
    }
    return NULL;
}

/* ---------------- 对外 ---------------- */
int ok_us_open(int fd, const char *host, int port)
{
    if (U.inited) ok_us_close();
    memset(&U, 0, sizeof U);
    /* 打洞后 socket 已 connect 到实际回包地址；它可能与最初的候选端口不同。 */
    socklen_t pl = sizeof U.peer;
    if (getpeername(fd, (struct sockaddr *)&U.peer, &pl) != 0 || U.peer.sin_family != AF_INET) {
        memset(&U.peer, 0, sizeof U.peer);
        if (inet_pton(AF_INET, host, &U.peer.sin_addr) != 1) return -1;
        U.peer.sin_family = AF_INET;
        U.peer.sin_port = htons((uint16_t)port);
    }
    U.fd = fd;
    U.mtu = US_MTU;
    U.window = US_WINDOW;
    U.rto_ms = US_RTO_MS;
    U.max_retry = US_MAX_RETRY;
    U.idle_ms = US_IDLE_MS;
    U.bcap = US_BUF_MAX;
    U.buf = malloc(U.bcap);
    if (!U.buf) return -1;
    U.base = U.next_seq = U.expect = 1;
    U.last_rx = now_ms();
    U.running = 1;
    U.inited = 1;
    pthread_mutex_init(&U.m, NULL);
    pthread_cond_init(&U.cv, NULL);
    pthread_create(&U.rxth, NULL, rx_main, NULL);
    pthread_create(&U.txth, NULL, tx_main, NULL);
    U.threads_up = 1;
    return 0;
}

int ok_us_active(void) { return U.inited; }

int ok_us_send(const uint8_t *d, size_t n)
{
    if (!U.inited || U.closed) return -1;
    size_t off = 0;
    while (off < n) {
        size_t chunk = n - off > (size_t)U.mtu ? (size_t)U.mtu : n - off;
        pthread_mutex_lock(&U.m);
        while (U.running && (int)(U.next_seq - U.base) >= U.window) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 100000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            pthread_cond_timedwait(&U.cv, &U.m, &ts);
        }
        if (U.closed) { pthread_mutex_unlock(&U.m); return -1; }
        int slot = -1;
        for (int i = 0; i < US_MAXUNA; i++) if (!U.un[i].used) { slot = i; break; }
        if (slot < 0) { pthread_mutex_unlock(&U.m); return -1; }
        uint32_t seq = U.next_seq++;
        U.un[slot].seq = seq;
        U.un[slot].n = chunk;
        memcpy(U.un[slot].data, d + off, chunk);
        U.un[slot].ts = now_ms();
        U.un[slot].tries = 0;
        U.un[slot].used = 1;
        U.nun++;
        raw_send(U_DATA, seq, U.expect, d + off, chunk);
        U.bytes_out += (int64_t)chunk;
        pthread_mutex_unlock(&U.m);
        off += chunk;
    }
    return 0;
}

/* 返回取到的字节数；0 表示超时；-1 表示流已关闭且无数据 */
ssize_t ok_us_recv(int timeout_ms, uint8_t *out, size_t cap)
{
    if (!U.inited) return -1;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&U.m);
    while (U.blen == 0 && !U.closed) {
        if (pthread_cond_timedwait(&U.cv, &U.m, &ts) != 0) break;
    }
    if (U.blen == 0) {
        int c = U.closed;
        pthread_mutex_unlock(&U.m);
        return c ? -1 : 0;
    }
    size_t take = U.blen < cap ? U.blen : cap;
    memcpy(out, U.buf, take);
    memmove(U.buf, U.buf + take, U.blen - take);
    U.blen -= take;
    pthread_mutex_unlock(&U.m);
    return (ssize_t)take;
}

void ok_us_close(void)
{
    if (!U.inited) return;
    if (!U.closed) raw_send(U_FIN, 0, U.expect, NULL, 0);
    die(NULL);
    if (U.threads_up) {
        pthread_join(U.rxth, NULL);
        pthread_join(U.txth, NULL);
        U.threads_up = 0;
    }
    for (int i = 0; i < U.nooo; i++) free(U.ooo[i].d);
    U.nooo = 0;
    free(U.buf);
    U.buf = NULL;
    pthread_mutex_destroy(&U.m);
    pthread_cond_destroy(&U.cv);
    U.inited = 0;
}

void ok_us_stat(int64_t *bin, int64_t *bout, int *base, int *expect, int *closed, char *err, size_t cap)
{
    *bin = U.bytes_in;
    *bout = U.bytes_out;
    *base = (int)U.base;
    *expect = (int)U.expect;
    *closed = U.closed;
    snprintf(err, cap, "%s", U.err);
}
