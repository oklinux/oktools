/* src/btdht.c —— okrp_btdht.py 的 C 版
 * 公共 BitTorrent DHT（BEP5）名字层：bootstrap / get_peers 迭代 / announce / resolve。
 * 自带精简 bencode，不依赖 dht.c 的内部实现。
 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BT_MAXNODE 600
#define BT_MAXPEER 200
#define BT_MAXTOK 64
#define BT_MAXPEND 64

/* ---------------- 精简 bencode ---------------- */
typedef struct bv bv;
struct bv {
    char t;               /* 'i' 整数 / 's' 字节串 / 'l' 列表 / 'd' 字典 */
    long long i;
    char *p;
    size_t n;
    bv **v;
    int cnt, cap;
};

typedef struct { char *p; size_t n, cap; } bb;

static void bb_add(bb *b, const void *d, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n + 1) c *= 2;
        b->p = realloc(b->p, c);
        b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
}

static bv *bv_new(char t) { bv *x = calloc(1, sizeof *x); x->t = t; return x; }
static bv *bv_i(long long i) { bv *x = bv_new('i'); x->i = i; return x; }
static bv *bv_s(const void *p, size_t n)
{
    bv *x = bv_new('s');
    x->p = malloc(n ? n : 1);
    memcpy(x->p, p, n);
    x->n = n;
    return x;
}
static bv *bv_l(void) { return bv_new('l'); }
static bv *bv_d(void) { return bv_new('d'); }

static void bv_put(bv *d, bv *x)
{
    if (d->cnt == d->cap) {
        d->cap = d->cap ? d->cap * 2 : 4;
        d->v = realloc(d->v, (size_t)d->cap * sizeof(bv *));
    }
    d->v[d->cnt++] = x;
}

static void bv_dset(bv *d, const char *k, bv *v)
{
    bv_put(d, bv_s(k, strlen(k)));
    bv_put(d, v);
}

static void bv_free(bv *x)
{
    if (!x) return;
    if (x->t == 's') free(x->p);
    if (x->v) {
        for (int i = 0; i < x->cnt; i++) bv_free(x->v[i]);
        free(x->v);
    }
    free(x);
}

static bv *bv_get(bv *d, const char *k)
{
    if (!d || d->t != 'd') return NULL;
    size_t kl = strlen(k);
    for (int i = 0; i + 1 < d->cnt; i += 2) {
        bv *kk = d->v[i];
        if (kk && kk->t == 's' && kk->n == kl && !memcmp(kk->p, k, kl))
            return d->v[i + 1];
    }
    return NULL;
}

static bv *bv_take(bv *d, const char *k)
{
    if (!d || d->t != 'd') return NULL;
    size_t kl = strlen(k);
    for (int i = 0; i + 1 < d->cnt; i += 2) {
        bv *kk = d->v[i];
        if (kk && kk->t == 's' && kk->n == kl && !memcmp(kk->p, k, kl)) {
            bv *x = d->v[i + 1];
            d->v[i + 1] = NULL;
            return x;
        }
    }
    return NULL;
}

static int kv_cmp(const void *a, const void *b)
{
    const struct { const char *k; size_t kl; bv *v; } *x = a, *y = b;
    size_t m = x->kl < y->kl ? x->kl : y->kl;
    int c = memcmp(x->k, y->k, m);
    if (c) return c;
    return x->kl < y->kl ? -1 : (x->kl > y->kl ? 1 : 0);
}

static void bv_enc(bb *b, bv *x)
{
    char h[40];
    int m;
    if (!x) return;
    if (x->t == 'i') {
        m = snprintf(h, sizeof h, "i%llde", x->i);
        bb_add(b, h, (size_t)m);
    } else if (x->t == 's') {
        m = snprintf(h, sizeof h, "%zu:", x->n);
        bb_add(b, h, (size_t)m);
        bb_add(b, x->p, x->n);
    } else if (x->t == 'l') {
        bb_add(b, "l", 1);
        for (int i = 0; i < x->cnt; i++) bv_enc(b, x->v[i]);
        bb_add(b, "e", 1);
    } else {
        int n = x->cnt / 2;
        struct kvent { const char *k; size_t kl; bv *v; } *kv = malloc(sizeof(*kv) * (size_t)(n ? n : 1));
        bb_add(b, "d", 1);
        for (int i = 0; i < n; i++) {
            bv *k = x->v[2 * i];
            kv[i].k = k->p; kv[i].kl = k->n; kv[i].v = x->v[2 * i + 1];
        }
        qsort(kv, (size_t)n, sizeof(*kv), kv_cmp);
        for (int i = 0; i < n; i++) {
            m = snprintf(h, sizeof h, "%zu:", kv[i].kl);
            bb_add(b, h, (size_t)m);
            bb_add(b, kv[i].k, kv[i].kl);
            bv_enc(b, kv[i].v);
        }
        free(kv);
        bb_add(b, "e", 1);
    }
}

static int bv_parse(const char **pp, const char *e, bv **out)
{
    const char *p = *pp;
    if (p >= e) return -1;
    if (*p == 'i') {
        char *q = NULL;
        p++;
        long long v = strtoll(p, &q, 10);
        if (!q || q >= e || *q != 'e') return -1;
        *out = bv_i(v);
        *pp = q + 1;
        return 0;
    }
    if (*p == 'l') {
        p++;
        bv *l = bv_l();
        while (p < e && *p != 'e') {
            bv *x = NULL;
            if (bv_parse(&p, e, &x)) { bv_free(l); return -1; }
            bv_put(l, x);
        }
        if (p >= e) { bv_free(l); return -1; }
        *out = l;
        *pp = p + 1;
        return 0;
    }
    if (*p == 'd') {
        p++;
        bv *d = bv_d();
        while (p < e && *p != 'e') {
            bv *k = NULL, *v = NULL;
            if (bv_parse(&p, e, &k) || bv_parse(&p, e, &v)) { bv_free(d); return -1; }
            bv_put(d, k);
            bv_put(d, v);
        }
        if (p >= e) { bv_free(d); return -1; }
        *out = d;
        *pp = p + 1;
        return 0;
    }
    if (*p >= '0' && *p <= '9') {
        char *q = NULL;
        size_t n = strtoul(p, &q, 10);
        if (!q || q >= e || *q != ':') return -1;
        p = q + 1;
        if (p + n > e) return -1;
        *out = bv_s(p, n);
        *pp = p + n;
        return 0;
    }
    return -1;
}

/* ---------------- 节点状态 ---------------- */
static struct {
    int fd;
    pthread_t th;
    int running, stop;
    uint8_t id[20];
    int port, family;
    pthread_mutex_t lk;
    struct node { uint8_t nid[20]; char host[46]; int port; time_t last; } nodes[BT_MAXNODE];
    int nnodes;
    struct pend { int used, done; uint16_t tid; bv *r; pthread_cond_t cv; } pend[BT_MAXPEND];
    uint16_t seq;
    struct peer { uint8_t ih[20]; char host[46]; int port; } peers[BT_MAXPEER];
    int npeers;
    struct tok { char host[46]; int port; uint8_t tok[64]; int toklen; } toks[BT_MAXTOK];
    int ntoks;
} g;

static long long bt_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void bt_hex20(const uint8_t *p, char *out)
{
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out[i * 2] = H[p[i] >> 4];
        out[i * 2 + 1] = H[p[i] & 15];
    }
    out[40] = 0;
}

static int bt_unhex(const char *s, uint8_t *out, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        int hi = s[i * 2], lo = s[i * 2 + 1];
        if (!hi || !lo) return -1;
        int a = (hi >= '0' && hi <= '9') ? hi - '0' : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : (hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1;
        int b = (lo >= '0' && lo <= '9') ? lo - '0' : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : (lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1;
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}

/* 节点表（持锁调用） */
static void bt_add_node(const char *host, int port, const uint8_t *nid)
{
    if (!host || !port || port <= 0 || port > 65535) return;
    if (!strcmp(host, "0.0.0.0") || !strcmp(host, "::")) return;
    pthread_mutex_lock(&g.lk);
    int slot = -1, same = -1;
    for (int i = 0; i < g.nnodes; i++) {
        if (nid && !memcmp(g.nodes[i].nid, nid, 20)) { same = i; break; }
        if (!strcmp(g.nodes[i].host, host) && g.nodes[i].port == port) { same = i; break; }
    }
    if (same >= 0) {
        slot = same;
    } else if (g.nnodes < BT_MAXNODE) {
        slot = g.nnodes++;
    } else {
        int oldest = 0;
        for (int i = 1; i < g.nnodes; i++) if (g.nodes[i].last < g.nodes[oldest].last) oldest = i;
        slot = oldest;
    }
    struct node *n = &g.nodes[slot];
    if (nid) memcpy(n->nid, nid, 20);
    else if (same < 0) memset(n->nid, 0, 20);
    snprintf(n->host, sizeof n->host, "%s", host);
    n->port = port;
    n->last = time(NULL);
    pthread_mutex_unlock(&g.lk);
}

static int xor_cmp(const uint8_t *a, const uint8_t *b, const uint8_t *t)
{
    for (int i = 0; i < 20; i++) {
        int x = a[i] ^ t[i], y = b[i] ^ t[i];
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}

/* 取距离 target 最近的 limit 个节点（持锁调用） */
static int bt_closest(const uint8_t *target, int limit, int *idx)
{
    int n = g.nnodes;
    int *a = idx;
    for (int i = 0; i < n; i++) a[i] = i;
    for (int i = 1; i < n; i++) {   /* 插入排序 */
        int x = a[i], j = i - 1;
        while (j >= 0 && xor_cmp(g.nodes[a[j]].nid, g.nodes[x].nid, target) > 0) {
            a[j + 1] = a[j]; j--;
        }
        a[j + 1] = x;
    }
    return n < limit ? n : limit;
}

/* ---------------- 收发 ---------------- */
static void bt_send(bv *msg, const char *host, int port)
{
    if (g.fd < 0 || !host || !port) return;
    bb b = {0};
    bv_enc(&b, msg);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { free(b.p); return; }
    sendto(g.fd, b.p, b.n, 0, (struct sockaddr *)&sa, sizeof sa);
    free(b.p);
}

static bv *bt_call(const char *host, int port, const char *q, bv *args, int timeout_ms);

/* 应答对端查询（loop 线程内） */
static void bt_answer(bv *msg, const char *host, int port)
{
    bv *qb = bv_get(msg, "q");
    bv *a = bv_get(msg, "a");
    bv *tb = bv_get(msg, "t");
    if (!qb || qb->t != 's') return;
    char q[32];
    size_t qn = qb->n < sizeof q - 1 ? qb->n : sizeof q - 1;
    memcpy(q, qb->p, qn); q[qn] = 0;

    bv *r = bv_d();
    bv_dset(r, "id", bv_s(g.id, 20));

    if (!strcmp(q, "ping")) {
        /* 只回 id */
    } else if (!strcmp(q, "find_node")) {
        bv *tgt = bv_get(a, "target");
        const uint8_t *t = (tgt && tgt->t == 's' && tgt->n == 20) ? (const uint8_t *)tgt->p : g.id;
        uint8_t buf[8 * 26];
        int idx[BT_MAXNODE], k;
        pthread_mutex_lock(&g.lk);
        k = bt_closest(t, 8, idx);
        pthread_mutex_unlock(&g.lk);
        for (int i = 0; i < k; i++) {
            struct node *n = &g.nodes[idx[i]];
            uint8_t ip4[4];
            if (inet_pton(AF_INET, n->host, ip4) != 1) continue;
            memcpy(buf + i * 26, n->nid, 20);
            memcpy(buf + i * 26 + 20, ip4, 4);
            uint16_t p = htons((uint16_t)n->port);
            memcpy(buf + i * 26 + 24, &p, 2);
        }
        bv_dset(r, "nodes", bv_s(buf, (size_t)k * 26));
    } else if (!strcmp(q, "get_peers")) {
        bv *ihb = bv_get(a, "info_hash");
        uint8_t ih[20];
        memset(ih, 0, 20);
        if (ihb && ihb->t == 's' && ihb->n == 20) memcpy(ih, ihb->p, 20);
        /* token = sha1(ip || "okrp-btdht")[:8] */
        char ipb[64];
        snprintf(ipb, sizeof ipb, "%s", host);
        uint8_t sh[20];
        char mix[80];
        int ml = snprintf(mix, sizeof mix, "%sokrp-btdht", ipb);
        ok_sha1((const uint8_t *)mix, (size_t)ml, sh);
        bv_dset(r, "token", bv_s(sh, 8));
        pthread_mutex_lock(&g.lk);
        int found = 0;
        bv *vals = bv_l();
        for (int i = 0; i < g.npeers && found < 50; i++) {
            if (memcmp(g.peers[i].ih, ih, 20)) continue;
            uint8_t ip4[4];
            if (inet_pton(AF_INET, g.peers[i].host, ip4) != 1) continue;
            uint8_t pe[6];
            memcpy(pe, ip4, 4);
            uint16_t p = htons((uint16_t)g.peers[i].port);
            memcpy(pe + 4, &p, 2);
            bv_put(vals, bv_s(pe, 6));
            found++;
        }
        pthread_mutex_unlock(&g.lk);
        if (found) {
            bv_dset(r, "values", vals);
        } else {
            bv_free(vals);
            const uint8_t *t = ih;
            uint8_t buf[8 * 26];
            int idx[BT_MAXNODE], k;
            pthread_mutex_lock(&g.lk);
            k = bt_closest(t, 8, idx);
            pthread_mutex_unlock(&g.lk);
            for (int i = 0; i < k; i++) {
                struct node *n = &g.nodes[idx[i]];
                uint8_t ip4[4];
                if (inet_pton(AF_INET, n->host, ip4) != 1) continue;
                memcpy(buf + i * 26, n->nid, 20);
                memcpy(buf + i * 26 + 20, ip4, 4);
                uint16_t p = htons((uint16_t)n->port);
                memcpy(buf + i * 26 + 24, &p, 2);
            }
            bv_dset(r, "nodes", bv_s(buf, (size_t)k * 26));
        }
        /* 记 token 供 announce 校验（简化：不校验） */
    } else if (!strcmp(q, "announce_peer")) {
        bv *ihb = bv_get(a, "info_hash");
        bv *pb = bv_get(a, "port");
        bv *imp = bv_get(a, "implied_port");
        int port2 = pb && pb->t == 'i' ? (int)pb->i : 0;
        if (imp && imp->t == 'i' && imp->i) port2 = port;
        if (ihb && ihb->t == 's' && ihb->n == 20 && port2 > 0) {
            pthread_mutex_lock(&g.lk);
            int cnt = 0;
            for (int i = 0; i < g.npeers; i++) if (!memcmp(g.peers[i].ih, ihb->p, 20)) cnt++;
            if (cnt < 200) {
                int slot = g.npeers < BT_MAXPEER ? g.npeers++ : (g.npeers ? 0 : 0);
                if (slot >= 0 && slot < BT_MAXPEER) {
                    memcpy(g.peers[slot].ih, ihb->p, 20);
                    snprintf(g.peers[slot].host, sizeof g.peers[slot].host, "%s", host);
                    g.peers[slot].port = port2;
                }
            }
            pthread_mutex_unlock(&g.lk);
        }
        /* 回 id 即可 */
    } else {
        bv_free(r);
        return;
    }

    bv *out = bv_d();
    bv_dset(out, "t", bv_s(tb && tb->t == 's' ? tb->p : "", tb && tb->t == 's' ? tb->n : 0));
    bv_dset(out, "y", bv_s("r", 1));
    bv_dset(out, "r", r);
    bt_send(out, host, port);
    bv_free(out);
}

static void *bt_loop(void *arg)
{
    (void)arg;
    uint8_t buf[65536];
    while (!g.stop) {
        struct pollfd pf = { g.fd, POLLIN, 0 };
        int r = poll(&pf, 1, 300);
        if (r <= 0) continue;
        struct sockaddr_in from;
        memset(&from, 0, sizeof from);
        unsigned alen = sizeof from;
        ssize_t n = recvfrom(g.fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &alen);
        if (n <= 0) continue;
        char host[46];
        if (!inet_ntop(AF_INET, &from.sin_addr, host, sizeof host)) continue;
        int port = ntohs(from.sin_port);

        bv *m = NULL;
        const char *p = (const char *)buf, *e = (const char *)buf + n;
        if (bv_parse(&p, e, &m) || !m || m->t != 'd') { bv_free(m); continue; }
        bv *yb = bv_get(m, "y");
        if (yb && yb->t == 's' && yb->n == 1 && yb->p[0] == 'r') {
            bv *tb = bv_get(m, "t");
            bv *rb = bv_get(m, "r");
            bv *idb = rb ? bv_get(rb, "id") : NULL;
            if (idb && idb->t == 's' && idb->n == 20) bt_add_node(host, port, (uint8_t *)idb->p);
            else bt_add_node(host, port, NULL);
            if (tb && tb->t == 's' && tb->n == 2) {
                uint16_t tid = (uint16_t)(((uint8_t)tb->p[0] << 8) | (uint8_t)tb->p[1]);
                pthread_mutex_lock(&g.lk);
                for (int i = 0; i < BT_MAXPEND; i++) {
                    if (g.pend[i].used && g.pend[i].tid == tid && !g.pend[i].done) {
                        g.pend[i].r = bv_take(m, "r");
                        g.pend[i].done = 1;
                        pthread_cond_signal(&g.pend[i].cv);
                        break;
                    }
                }
                pthread_mutex_unlock(&g.lk);
            }
        } else if (yb && yb->t == 's' && yb->n == 1 && yb->p[0] == 'q') {
            bt_answer(m, host, port);
        }
        bv_free(m);
    }
    return NULL;
}

static bv *bt_call(const char *host, int port, const char *q, bv *args, int timeout_ms)
{
    bv *msg = bv_d();
    pthread_mutex_lock(&g.lk);
    uint16_t tid = (uint16_t)(++g.seq);
    pthread_mutex_unlock(&g.lk);
    char tb[2] = { (char)(tid >> 8), (char)(tid & 0xff) };
    bv_dset(msg, "t", bv_s(tb, 2));
    bv_dset(msg, "y", bv_s("q", 1));
    bv_dset(msg, "q", bv_s(q, strlen(q)));
    bv_dset(msg, "a", args);

    int slot = -1;
    pthread_mutex_lock(&g.lk);
    for (int i = 0; i < BT_MAXPEND; i++) if (!g.pend[i].used) { slot = i; break; }
    if (slot >= 0) {
        g.pend[slot].used = 1;
        g.pend[slot].done = 0;
        g.pend[slot].tid = tid;
        g.pend[slot].r = NULL;
    }
    pthread_mutex_unlock(&g.lk);

    bt_send(msg, host, port);
    bv_free(msg);
    if (slot < 0) return NULL;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&g.lk);
    while (!g.pend[slot].done) {
        if (pthread_cond_timedwait(&g.pend[slot].cv, &g.lk, &ts) == ETIMEDOUT) break;
    }
    bv *r = g.pend[slot].r;
    g.pend[slot].r = NULL;
    g.pend[slot].used = 0;
    g.pend[slot].done = 0;
    pthread_mutex_unlock(&g.lk);
    return r;
}

/* ---------------- 对外 ---------------- */
int ok_bt_active(void) { return g.running; }

int ok_bt_open(int port, char *outid, size_t idcap, int *outport)
{
    if (g.running) {
        bt_hex20(g.id, outid);
        if (outport) *outport = g.port;
        return 0;
    }
    memset(&g, 0, sizeof g);
    pthread_mutex_init(&g.lk, NULL);
    for (int i = 0; i < BT_MAXPEND; i++) pthread_cond_init(&g.pend[i].cv, NULL);
    g.family = 4;
    g.fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g.fd < 0) return -1;
    int one = 1;
    setsockopt(g.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)(port > 0 ? port : 0));
    if (bind(g.fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        sa.sin_port = 0;
        if (bind(g.fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
            close(g.fd); g.fd = -1;
            return -2;
        }
    }
    unsigned alen = sizeof sa;
    getsockname(g.fd, (struct sockaddr *)&sa, &alen);
    g.port = ntohs(sa.sin_port);

    /* 20 字节随机 id */
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { fread(g.id, 1, 20, f); fclose(f); }
    else for (int i = 0; i < 20; i++) g.id[i] = (uint8_t)(rand() & 0xff);

    g.stop = 0;
    g.running = 1;
    if (pthread_create(&g.th, NULL, bt_loop, NULL) != 0) {
        close(g.fd); g.fd = -1; g.running = 0;
        return -3;
    }
    if (outid) bt_hex20(g.id, outid);
    if (outport) *outport = g.port;
    return 0;
}

void ok_bt_close(void)
{
    if (!g.running) return;
    g.stop = 1;
    pthread_join(g.th, NULL);
    if (g.fd >= 0) close(g.fd);
    g.fd = -1;
    g.running = 0;
    for (int i = 0; i < BT_MAXPEND; i++) pthread_cond_destroy(&g.pend[i].cv);
    pthread_mutex_destroy(&g.lk);
}

static int bt_seed_parse(const char *csv, char *hosts, int *ports, int max)
{
    int n = 0;
    const char *p = csv;
    while (p && *p && n < max) {
        const char *c = strchr(p, ',');
        size_t len = c ? (size_t)(c - p) : strlen(p);
        char item[128];
        size_t cl = len < sizeof item - 1 ? len : sizeof item - 1;
        memcpy(item, p, cl); item[cl] = 0;
        char *semi = strrchr(item, ':');
        if (semi) {
            *semi = 0;
            snprintf(hosts + n * 64, 64, "%s", item);
            ports[n] = atoi(semi + 1);
            if (ports[n] > 0) n++;
        }
        if (!c) break;
        p = c + 1;
    }
    return n;
}

int ok_bt_bootstrap(const char *seeds_csv, int *ok_nodes)
{
    if (!g.running) return -1;
    static const char *DEF[][2] = {
        { "dht.transmissionbt.com", "6881" },
        { "dht.libtorrent.org", "25401" },
        { "router.bittorrent.com", "6881" },
        { "router.utorrent.com", "6881" },
    };
    char hosts[8 * 64]; int ports[8];
    int nseed = 0;
    if (seeds_csv && *seeds_csv) nseed = bt_seed_parse(seeds_csv, hosts, ports, 8);
    for (int si = 0; si < (nseed ? nseed : 4); si++) {
        const char *h = nseed ? hosts + si * 64 : DEF[si][0];
        int port = nseed ? ports[si] : atoi(DEF[si][1]);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res) continue;
        char ip[46];
        inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, ip, sizeof ip);
        freeaddrinfo(res);

        bv *a = bv_d();
        bv_dset(a, "id", bv_s(g.id, 20));
        bv_dset(a, "target", bv_s(g.id, 20));
        bv *r = bt_call(ip, port, "find_node", a, 8000);
        if (r) {
            bv *idb = bv_get(r, "id");
            if (idb && idb->t == 's' && idb->n == 20) bt_add_node(ip, port, (uint8_t *)idb->p);
            else bt_add_node(ip, port, NULL);
            bv *nb = bv_get(r, "nodes");
            if (nb && nb->t == 's') {
                for (size_t off = 0; off + 26 <= nb->n; off += 26) {
                    char nh[46];
                    if (!inet_ntop(AF_INET, (uint8_t *)nb->p + off + 20, nh, sizeof nh)) continue;
                    uint16_t p;
                    memcpy(&p, nb->p + off + 24, 2);
                    bt_add_node(nh, ntohs(p), (uint8_t *)nb->p + off);
                }
            }
        }
        bv_free(r);
    }
    if (ok_nodes) *ok_nodes = g.nnodes;
    return 0;
}

void ok_bt_stat(char *out, size_t cap, int *nodes, int *peers)
{
    char idh[41];
    bt_hex20(g.id, idh);
    if (nodes) *nodes = g.nnodes;
    if (peers) *peers = g.npeers;
    if (out) snprintf(out, cap, "{\"id\":\"%s\",\"port\":%d,\"nodes\":%d,\"peers\":%d,\"tokens\":%d}",
                      idh, g.port, g.nnodes, g.npeers, g.ntoks);
}

/* 迭代 get_peers，把 peers 写进 out（每行 ip:port），tokens 存 g.toks 供 announce */
int ok_bt_getpeers(const uint8_t ih[20], int timeout_s, char *out, size_t cap, int *nfound)
{
    if (!g.running) return -1;
    long long deadline = bt_ms() + (long long)timeout_s * 1000;
    int nseen_max = BT_MAXNODE;
    char seen_host[BT_MAXNODE][46];
    int seen_port[BT_MAXNODE];
    int nseen = 0;
    int attempts = 0;

    g.ntoks = 0;
    pthread_mutex_lock(&g.lk);
    int idx[BT_MAXNODE], k = bt_closest(ih, g.nnodes, idx);
    pthread_mutex_unlock(&g.lk);

    int found = 0;
    int rounds = 0;
    while (k > 0 && bt_ms() < deadline && attempts < 60) {
        int batch = 0;
        char bh[6][46]; int bp[6];
        for (int i = 0; i < k && batch < 6; i++) {
            struct node *n = &g.nodes[idx[i]];
            int dup = 0;
            for (int j = 0; j < nseen; j++)
                if (!strcmp(seen_host[j], n->host) && seen_port[j] == n->port) { dup = 1; break; }
            if (dup) continue;
            if (nseen < nseen_max) {
                snprintf(seen_host[nseen], 46, "%s", n->host);
                seen_port[nseen] = n->port;
                nseen++;
            }
            snprintf(bh[batch], 46, "%s", n->host);
            bp[batch] = n->port;
            batch++;
        }
        if (!batch) break;

        for (int i = 0; i < batch; i++) {
            long long left = deadline - bt_ms();
            if (left <= 0) break;
            attempts++;
            bv *a = bv_d();
            bv_dset(a, "id", bv_s(g.id, 20));
            bv_dset(a, "info_hash", bv_s(ih, 20));
            bv *r = bt_call(bh[i], bp[i], "get_peers", a, (int)(left < 2000 ? left : 2000));
            if (!r) continue;
            bv *idb = bv_get(r, "id");
            if (idb && idb->t == 's' && idb->n == 20) bt_add_node(bh[i], bp[i], (uint8_t *)idb->p);
            bv *vals = bv_get(r, "values");
            if (vals && vals->t == 'l') {
                for (int vi = 0; vi < vals->cnt; vi++) {
                    bv *v = vals->v[vi];
                    if (!v || v->t != 's' || v->n < 6) continue;
                    if ((v->n % 6) != 0) continue;
                    for (size_t off = 0; off + 6 <= v->n; off += 6) {
                        char ph[46];
                        if (!inet_ntop(AF_INET, (uint8_t *)v->p + off, ph, sizeof ph)) continue;
                        uint16_t p; memcpy(&p, v->p + off + 4, 2);
                        int pp = ntohs(p);
                        if (!pp) continue;
                        /* 去重 */
                        {
                            char needle[64];
                            snprintf(needle, sizeof needle, "%s:%d", ph, pp);
                            int dup = 0;
                            for (size_t si = 0; si < strlen(out); si++) {
                                if ((si == 0 || out[si - 1] == '"') && !strncmp(out + si, needle, strlen(needle)) &&
                                    (out[si + strlen(needle)] == '"' || out[si + strlen(needle)] == 0)) { dup = 1; break; }
                            }
                            if (dup) continue;
                        }
                        if (out && cap > 1) {
                            size_t cur = strlen(out);
                            snprintf(out + cur, cap - cur, "%s\"%s:%d\"", cur ? "," : "", ph, pp);
                        }
                        found++;
                    }
                }
            }
            bv *tok = bv_get(r, "token");
            if (tok && tok->t == 's' && tok->n <= 64 && g.ntoks < BT_MAXTOK) {
                snprintf(g.toks[g.ntoks].host, 46, "%s", bh[i]);
                g.toks[g.ntoks].port = bp[i];
                memcpy(g.toks[g.ntoks].tok, tok->p, tok->n);
                g.toks[g.ntoks].toklen = (int)tok->n;
                g.ntoks++;
            }
            bv *nb = bv_get(r, "nodes");
            if (nb && nb->t == 's') {
                for (size_t off = 0; off + 26 <= nb->n; off += 26) {
                    char nh[46];
                    if (!inet_ntop(AF_INET, (uint8_t *)nb->p + off + 20, nh, sizeof nh)) continue;
                    uint16_t p; memcpy(&p, nb->p + off + 24, 2);
                    bt_add_node(nh, ntohs(p), (uint8_t *)nb->p + off);
                }
            }
            bv_free(r);
        }
        pthread_mutex_lock(&g.lk);
        k = bt_closest(ih, g.nnodes, idx);
        pthread_mutex_unlock(&g.lk);
        if (++rounds > 200) break;
    }
    if (nfound) *nfound = found;
    return found > 0 ? 0 : 1;
}

int ok_bt_announce(const uint8_t ih[20], int port, int *ok_cnt)
{
    if (!g.running) return -1;
    int ok = 0;
    for (int i = 0; i < g.ntoks && i < 40; i++) {
        bv *a = bv_d();
        bv_dset(a, "id", bv_s(g.id, 20));
        bv_dset(a, "info_hash", bv_s(ih, 20));
        bv_dset(a, "port", bv_i(port));
        bv_dset(a, "token", bv_s(g.toks[i].tok, (size_t)g.toks[i].toklen));
        bv_dset(a, "implied_port", bv_i(0));
        bv *r = bt_call(g.toks[i].host, g.toks[i].port, "announce_peer", a, 3000);
        if (r) ok++;
        bv_free(r);
    }
    if (ok_cnt) *ok_cnt = ok;
    return 0;
}

int ok_bt_name_ih(const char *name, const char *salt, uint8_t out[20])
{
    char buf[256];
    int n = snprintf(buf, sizeof buf, "%s:%s", salt && *salt ? salt : "okrp", name);
    ok_sha1((const uint8_t *)buf, (size_t)n, out);
    return 0;
}

int ok_bt_publish(const char *name, int port, int timeout_s, const char *seeds, int *ok_cnt, int *tok_cnt)
{
    uint8_t ih[20];
    ok_bt_name_ih(name, "okrp", ih);
    int was = g.running;
    char idh[41]; int pt = 0;
    if (!was && ok_bt_open(0, idh, sizeof idh, &pt) != 0) return -1;
    ok_bt_bootstrap(seeds, NULL);
    char peers[4096]; peers[0] = 0;
    int nf = 0;
    ok_bt_getpeers(ih, timeout_s, peers, sizeof peers, &nf);
    int ok = 0;
    ok_bt_announce(ih, port, &ok);
    if (ok_cnt) *ok_cnt = ok;
    if (tok_cnt) *tok_cnt = g.ntoks;
    if (!was) ok_bt_close();
    return 0;
}

int ok_bt_resolve(const char *name, int timeout_s, const char *seeds, char *out, size_t cap)
{
    uint8_t ih[20];
    ok_bt_name_ih(name, "okrp", ih);
    int was = g.running;
    char idh[41]; int pt = 0;
    if (!was && ok_bt_open(0, idh, sizeof idh, &pt) != 0) return -1;
    ok_bt_bootstrap(seeds, NULL);
    if (out && cap) out[0] = 0;
    int nf = 0;
    ok_bt_getpeers(ih, timeout_s, out, cap, &nf);
    if (!was) ok_bt_close();
    return nf > 0 ? 0 : 1;
}
