/* okrp small：把 DHT 的 xfer/xferin 包装成可当 socket 用的端点
 * 单包 ≤ MTU、全局限速、空闲断开；对应 Python 版 okrp_small.py。 */
#define _GNU_SOURCE
#include "okrp.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#define SM_MTU 512
#define SM_RATE 65536
#define SM_IDLE 60
#define SM_WINDOW 8
#define SM_MAX_PENDING 256
#define SM_OOO_MAX 512
#define SM_BUF_MAX (4 * 1024 * 1024)

typedef struct {
    uint8_t *p;
    size_t n;
    int seq;
} sm_chunk;

typedef struct {
    uint8_t *p;
    size_t n;
    int seq;
} sm_ooo;

typedef struct {
    char dev[80], peer[80];
    char bhost[64];
    int bport;
    int mtu, rate, idle_s, window;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    sm_chunk q[SM_MAX_PENDING];
    int qh, qt;
    int closed;
    long long next_free_ms;
    int seq;
    int expect;
    uint8_t *rbuf;
    size_t rn, rcap;
    long long last_rx;
    char err[128];
    int64_t sent, got;
    int inflight;
    sm_ooo oo[SM_OOO_MAX];
    int oon;
    pthread_t th[SM_WINDOW];
    int nth;
} ok_small_t;

static ok_small_t g_sm;
static int g_sm_open = 0;

static long long msec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* 预约式限速：按字节排发送时刻，不丢额度 */
static void throttle(ok_small_t *s, size_t n) {
    long long cost = (long long)(n * 1000 / (size_t)(s->rate > 0 ? s->rate : SM_RATE));
    if (cost < 1) cost = 1;
    long long start, now = msec();
    pthread_mutex_lock(&s->lock);
    start = s->next_free_ms > now ? s->next_free_ms : now;
    s->next_free_ms = start + cost;
    pthread_mutex_unlock(&s->lock);
    long long d = start - now;
    if (d > 0) usleep((useconds_t)(d > 1000 ? 1000 : d) * 1000);
}

/* 把一片推给对端：每个候选节点最多试 3 次 */
static int send_chunk(ok_small_t *s, sm_chunk *c) {
    for (int attempt = 0; attempt < 3; attempt++) {
        if (ok_dht_xfer(s->dev, s->peer, c->p, c->n, c->seq, s->bhost, s->bport)) return 0;
    }
    return -1;
}

static void *sender_loop(void *arg) {
    ok_small_t *s = arg;
    for (;;) {
        pthread_mutex_lock(&s->lock);
        while (s->qh == s->qt && !s->closed) pthread_cond_wait(&s->cond, &s->lock);
        if (s->closed) { pthread_mutex_unlock(&s->lock); return NULL; }
        sm_chunk c = s->q[s->qh];
        s->qh = (s->qh + 1) % SM_MAX_PENDING;
        s->inflight++;
        pthread_cond_broadcast(&s->cond);
        pthread_mutex_unlock(&s->lock);

        throttle(s, c.n);
        int rc = send_chunk(s, &c);
        free(c.p);

        pthread_mutex_lock(&s->lock);
        s->inflight--;
        if (rc != 0) {
            snprintf(s->err, sizeof s->err, "分片 %d 转发失败", c.seq);
            s->closed = 1;
        } else {
            s->sent += (int64_t)c.n;
        }
        pthread_cond_broadcast(&s->cond);
        pthread_mutex_unlock(&s->lock);
        if (rc != 0) return NULL;
    }
}

int ok_small_active(void) { return g_sm_open; }

int ok_small_open(const char *peer_dev, const char *dev, const char *bhost, int bport,
                  int mtu, int rate, int idle_s, int window) {
    if (!ok_dht_active()) return -1;
    if (g_sm_open) ok_small_close();
    ok_small_t *s = &g_sm;
    memset(s, 0, sizeof *s);
    snprintf(s->dev, sizeof s->dev, "%s", dev);
    snprintf(s->peer, sizeof s->peer, "%s", peer_dev);
    snprintf(s->bhost, sizeof s->bhost, "%s", bhost);
    s->bport = bport;
    s->mtu = mtu > 0 ? mtu : SM_MTU;
    s->rate = rate > 0 ? rate : SM_RATE;
    s->idle_s = idle_s > 0 ? idle_s : SM_IDLE;
    s->window = window > 0 && window <= SM_WINDOW ? window : SM_WINDOW;
    s->expect = 1;
    s->seq = 0;
    s->last_rx = msec();
    pthread_mutex_init(&s->lock, NULL);
    pthread_cond_init(&s->cond, NULL);
    g_sm_open = 1;
    for (int i = 0; i < s->window; i++) {
        if (pthread_create(&s->th[i], NULL, sender_loop, s) == 0) s->nth++;
    }
    return 0;
}

int ok_small_attach(const char *peer_host, int peer_port) {
    if (!g_sm_open) return -1;
    ok_small_t *s = &g_sm;
    char myhost[64];
    int myport = 0;
    char idh[41], addr[64];
    int nodes = 0, store_n = 0;
    ok_dht_stat(idh, sizeof idh, addr, sizeof addr, &myport, &nodes, &store_n);
    snprintf(myhost, sizeof myhost, "%s", addr);
    if (!strcmp(myhost, "::") || !strcmp(myhost, "0.0.0.0") || !myhost[0])
        snprintf(myhost, sizeof myhost, "127.0.0.1");
    /* 先在本地登记自己：转发节点只有在自己表里能查到目标地址，才会把分片推过来 */
    ok_dht_attach(s->dev, myhost, myport, myhost, myport);
    /* 再登记到对端/引导节点，登记不上对方无法回包 */
    for (int i = 0; i < 5; i++) {
        int okc = 0;
        if (ok_dht_attach(s->dev, myhost, myport, peer_host, peer_port)) okc++;
        if (s->bhost[0] && strcmp(s->bhost, peer_host)) {
            if (ok_dht_attach(s->dev, myhost, myport, s->bhost, s->bport)) okc++;
        }
        if (okc) return okc;
        usleep(300000);
    }
    return -1;
}

int ok_small_send(const uint8_t *d, size_t n) {
    if (!g_sm_open) return -1;
    ok_small_t *s = &g_sm;
    size_t off = 0;
    int pieces = n ? (int)((n + (size_t)s->mtu - 1) / (size_t)s->mtu) : 1;
    for (int i = 0; i < pieces; i++) {
        size_t len = n - off > (size_t)s->mtu ? (size_t)s->mtu : n - off;
        uint8_t *copy = malloc(len ? len : 1);
        if (len) memcpy(copy, d + off, len);
        off += len;
        pthread_mutex_lock(&s->lock);
        while (((s->qt + 1) % SM_MAX_PENDING) == s->qh && !s->closed)
            pthread_cond_wait(&s->cond, &s->lock);
        if (s->closed) {
            pthread_mutex_unlock(&s->lock);
            free(copy);
            return -1;
        }
        s->seq++;
        s->q[s->qt].p = copy;
        s->q[s->qt].n = len;
        s->q[s->qt].seq = s->seq;
        s->qt = (s->qt + 1) % SM_MAX_PENDING;
        pthread_cond_broadcast(&s->cond);
        pthread_mutex_unlock(&s->lock);
    }
    return (int)n;
}

/* 按 seq 落库：乱序先缓存，重复丢弃 */
static void deliver(ok_small_t *s, const uint8_t *p, size_t n, int seq) {
    if (seq <= 0) seq = s->expect;
    pthread_mutex_lock(&s->lock);
    if (seq < s->expect) { pthread_mutex_unlock(&s->lock); return; }
    if (seq > s->expect) {
        if (s->oon < SM_OOO_MAX) {
            s->oo[s->oon].p = malloc(n ? n : 1);
            if (n) memcpy(s->oo[s->oon].p, p, n);
            s->oo[s->oon].n = n;
            s->oo[s->oon].seq = seq;
            s->oon++;
            s->last_rx = msec();
        }
        pthread_mutex_unlock(&s->lock);
        return;
    }
    if (s->rn + n + 1 > s->rcap) {
        size_t nc = s->rcap ? s->rcap * 2 : 65536;
        while (nc < s->rn + n + 1) nc *= 2;
        if (nc > SM_BUF_MAX) nc = SM_BUF_MAX;
        if (s->rn + n + 1 <= nc) {
            s->rbuf = realloc(s->rbuf, nc);
            s->rcap = nc;
        }
    }
    if (s->rn + n <= s->rcap) {
        memcpy(s->rbuf + s->rn, p, n);
        s->rn += n;
        s->got += (int64_t)n;
    }
    s->expect++;
    /* 把接下来连续到达的乱序片接上 */
    for (;;) {
        int idx = -1;
        for (int i = 0; i < s->oon; i++)
            if (s->oo[i].seq == s->expect) { idx = i; break; }
        if (idx < 0) break;
        size_t on = s->oo[idx].n;
        uint8_t *op = s->oo[idx].p;
        if (s->rn + on <= s->rcap) {
            memcpy(s->rbuf + s->rn, op, on);
            s->rn += on;
            s->got += (int64_t)on;
        }
        free(op);
        for (int i = idx; i + 1 < s->oon; i++) s->oo[i] = s->oo[i + 1];
        s->oon--;
        s->expect++;
    }
    s->last_rx = msec();
    pthread_mutex_unlock(&s->lock);
}

/* 拉取 DHT 收件箱，把这一批分片按 seq 处理（顺序到达才交付） */
static void pump(ok_small_t *s) {
    uint8_t *p = NULL;
    size_t n = 0;
    int seq = 0;
    while (ok_dht_inbox_pop(s->peer, &p, &n, &seq) == 0) {
        deliver(s, p, n, seq);
        free(p);
        p = NULL;
        n = 0;
    }
}

ssize_t ok_small_recv(int timeout_ms, uint8_t *out, size_t cap) {
    if (!g_sm_open) return -1;
    ok_small_t *s = &g_sm;
    long long deadline = msec() + timeout_ms;
    for (;;) {
        pump(s);
        pthread_mutex_lock(&s->lock);
        if (s->rn) {
            size_t take = s->rn < cap ? s->rn : cap;
            memcpy(out, s->rbuf, take);
            memmove(s->rbuf, s->rbuf + take, s->rn - take);
            s->rn -= take;
            pthread_mutex_unlock(&s->lock);
            return (ssize_t)take;
        }
        int closed = s->closed;
        long long idle_ms = s->idle_s * 1000LL;
        long long since = msec() - s->last_rx;
        pthread_mutex_unlock(&s->lock);
        if (closed) return 0;
        if (since > idle_ms) {
            pthread_mutex_lock(&s->lock);
            snprintf(s->err, sizeof s->err, "空闲 %ds 断开", s->idle_s);
            s->closed = 1;
            pthread_cond_broadcast(&s->cond);
            pthread_mutex_unlock(&s->lock);
            return 0;
        }
        if (msec() > deadline) return -2;   /* 超时但有输出缓冲以外的情况 */
        usleep(5000);
    }
}

void ok_small_close(void) {
    if (!g_sm_open) return;
    ok_small_t *s = &g_sm;
    pthread_mutex_lock(&s->lock);
    s->closed = 1;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    for (int i = 0; i < s->nth; i++) pthread_join(s->th[i], NULL);
    pthread_mutex_lock(&s->lock);
    while (s->qh != s->qt) {
        free(s->q[s->qh].p);
        s->qh = (s->qh + 1) % SM_MAX_PENDING;
    }
    for (int i = 0; i < s->oon; i++) free(s->oo[i].p);
    s->oon = 0;
    free(s->rbuf);
    s->rbuf = NULL;
    s->rn = s->rcap = 0;
    pthread_mutex_unlock(&s->lock);
    pthread_mutex_destroy(&s->lock);
    pthread_cond_destroy(&s->cond);
    g_sm_open = 0;
}

void ok_small_stat(int64_t *sent, int64_t *got, int *in_flight, int *seq, int *expect,
                   int *closed, char *err, size_t cap) {
    ok_small_t *s = &g_sm;
    if (!g_sm_open) {
        if (sent) *sent = 0;
        if (got) *got = 0;
        if (in_flight) *in_flight = 0;
        if (seq) *seq = 0;
        if (expect) *expect = 0;
        if (closed) *closed = 1;
        if (err && cap) snprintf(err, cap, "未打开");
        return;
    }
    pthread_mutex_lock(&s->lock);
    if (sent) *sent = s->sent;
    if (got) *got = s->got;
    if (in_flight) *in_flight = s->inflight;
    if (seq) *seq = s->seq;
    if (expect) *expect = s->expect;
    if (closed) *closed = s->closed;
    if (err && cap) snprintf(err, cap, "%s", s->err);
    pthread_mutex_unlock(&s->lock);
}
