/* okrp DHT：KRPC(bencode) + Kademlia 路由 + Ed25519 签名记录 + 打洞信令 + 小流量转发
 * 对应 Python 版 okrp_dht.py。 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define DHT_K 8
#define DHT_VERSION 1
#define MAX_STORE_TTL 3600
#define SIG_TTL 60
#define MAX_SIGNALS 8
#define PEER_TTL 120
#define INBOX_MAX 256
#define OOO_MAX 512
#define MAX_STORE 4096

/* ============================= bencode ============================= */
typedef struct { uint8_t *p; size_t n, cap; } ok_buf;

static void buf_init(ok_buf *b) { b->p = NULL; b->n = 0; b->cap = 0; }
static void buf_free(ok_buf *b) { free(b->p); b->p = NULL; b->n = b->cap = 0; }
static void buf_grow(ok_buf *b, size_t need) {
    if (b->n + need <= b->cap) return;
    size_t c = b->cap ? b->cap : 512;
    while (c < b->n + need) c *= 2;
    b->p = realloc(b->p, c);
    if (!b->p) abort();
    b->cap = c;
}
static void buf_add(ok_buf *b, const void *d, size_t n) {
    if (!n) return;
    buf_grow(b, n);
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void buf_putc(ok_buf *b, char c) { buf_grow(b, 1); b->p[b->n++] = (uint8_t)c; }
static void buf_puts(ok_buf *b, const char *s) { buf_add(b, s, strlen(s)); }
static void buf_printf(ok_buf *b, const char *fmt, ...) {
    char tmp[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n > 0) buf_add(b, tmp, (size_t)n);
}

/* ---- 值树：0=int 1=str 2=list 3=dict ---- */
typedef struct ok_bv {
    int t;
    long long i;
    uint8_t *s;
    size_t n;
    char **keys;
    struct ok_bv **vals;
    int cnt;
} ok_bv;

static ok_bv *bv_new(int t) {
    ok_bv *v = calloc(1, sizeof *v);
    v->t = t;
    return v;
}
static ok_bv *bvi(long long x) { ok_bv *v = bv_new(0); v->i = x; return v; }
static ok_bv *bvs(const void *d, size_t n) {
    ok_bv *v = bv_new(1);
    v->s = malloc(n + 1);
    if (n && d) memcpy(v->s, d, n);
    v->s[n] = 0;                 /* 便于 bv_str 直接当 C 字符串用 */
    v->n = n;
    return v;
}
static ok_bv *bvss(const char *s) { return bvs(s, strlen(s)); }
static void bv_add(ok_bv *l, ok_bv *v) {
    l->vals = realloc(l->vals, sizeof(ok_bv *) * (l->cnt + 1));
    l->vals[l->cnt++] = v;
}
static void bv_set(ok_bv *d, const char *k, ok_bv *v) {
    int n = d->cnt;
    d->keys = realloc(d->keys, sizeof(char *) * (n + 1));
    d->vals = realloc(d->vals, sizeof(ok_bv *) * (n + 1));
    d->keys[n] = strdup(k);
    d->vals[n] = v;
    d->cnt = n + 1;
}
static ok_bv *bv_get(const ok_bv *d, const char *k) {
    if (!d || d->t != 3) return NULL;
    for (int i = 0; i < d->cnt; i++)
        if (!strcmp(d->keys[i], k)) return d->vals[i];
    return NULL;
}
static long long bv_int(const ok_bv *v, long long dflt) {
    if (!v) return dflt;
    if (v->t == 0) return v->i;
    return dflt;
}
static const char *bv_str(const ok_bv *v) { /* 非 NUL 终止则不可用，调用方用 bv_strn */
    return (v && v->t == 1) ? (const char *)v->s : NULL;
}
static void bv_free(ok_bv *v) {
    if (!v) return;
    if (v->t == 2 || v->t == 3) {
        for (int i = 0; i < v->cnt; i++) {
            if (v->t == 3) free(v->keys[i]);
            bv_free(v->vals[i]);
        }
        free(v->keys);
        free(v->vals);
    }
    free(v->s);
    free(v);
}

static int cmp_key_idx(const void *a, const void *b, void *ctx) {
    ok_bv *d = (ok_bv *)ctx;
    int ia = *(const int *)a, ib = *(const int *)b;
    return strcmp(d->keys[ia], d->keys[ib]);
}

static void bv_encode(ok_buf *b, const ok_bv *v) {
    if (!v) return;
    switch (v->t) {
    case 0: buf_putc(b, 'i'); buf_printf(b, "%lld", v->i); buf_putc(b, 'e'); break;
    case 1: buf_printf(b, "%zu:", v->n); buf_add(b, v->s, v->n); break;
    case 2:
        buf_putc(b, 'l');
        for (int i = 0; i < v->cnt; i++) bv_encode(b, v->vals[i]);
        buf_putc(b, 'e');
        break;
    case 3: {
        buf_putc(b, 'd');
        int idx[64], n = v->cnt > 64 ? 64 : v->cnt;
        for (int i = 0; i < n; i++) idx[i] = i;
        /* 多于 64 个键时退化为逐次找最小 */
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++)
                if (strcmp(v->keys[idx[i]], v->keys[idx[j]]) > 0) {
                    int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
                }
        }
        for (int i = 0; i < n; i++) {
            int k = idx[i];
            buf_printf(b, "%zu:", strlen(v->keys[k]));
            buf_puts(b, v->keys[k]);
            bv_encode(b, v->vals[k]);
        }
        for (int i = 64; i < v->cnt; i++) { /* 极端情况按原序，不常见 */
            buf_printf(b, "%zu:", strlen(v->keys[i]));
            buf_puts(b, v->keys[i]);
            bv_encode(b, v->vals[i]);
        }
        buf_putc(b, 'e');
        break;
    }
    }
}

static int bv_dec(const uint8_t *d, size_t n, size_t *pos, ok_bv **out) {
    if (*pos >= n) return -1;
    uint8_t c = d[*pos];
    if (c == 'i') {
        size_t e = *pos + 1;
        while (e < n && d[e] != 'e') e++;
        if (e >= n) return -1;
        long long v = 0;
        int neg = 0;
        size_t p = *pos + 1;
        if (d[p] == '-') { neg = 1; p++; }
        for (; p < e; p++) v = v * 10 + (d[p] - '0');
        *out = bvi(neg ? -v : v);
        *pos = e + 1;
        return 0;
    }
    if (c == 'l') {
        ok_bv *l = bv_new(2);
        *pos += 1;
        while (*pos < n && d[*pos] != 'e') {
            ok_bv *it = NULL;
            if (bv_dec(d, n, pos, &it) < 0) { bv_free(l); return -1; }
            bv_add(l, it);
        }
        if (*pos >= n) { bv_free(l); return -1; }
        *pos += 1;
        *out = l;
        return 0;
    }
    if (c == 'd') {
        ok_bv *dd = bv_new(3);
        *pos += 1;
        while (*pos < n && d[*pos] != 'e') {
            ok_bv *k = NULL, *v = NULL;
            if (bv_dec(d, n, pos, &k) < 0 || k->t != 1) { bv_free(k); bv_free(dd); return -1; }
            if (bv_dec(d, n, pos, &v) < 0) { bv_free(k); bv_free(dd); return -1; }
            char *ks = malloc(k->n + 1);
            memcpy(ks, k->s, k->n);
            ks[k->n] = 0;
            bv_free(k);
            bv_set(dd, ks, v);
            free(ks);
        }
        if (*pos >= n) { bv_free(dd); return -1; }
        *pos += 1;
        *out = dd;
        return 0;
    }
    if (c >= '0' && c <= '9') {
        size_t colon = *pos;
        while (colon < n && d[colon] != ':') colon++;
        if (colon >= n) return -1;
        size_t ln = 0;
        for (size_t p = *pos; p < colon; p++) ln = ln * 10 + (size_t)(d[p] - '0');
        if (colon + 1 + ln > n) return -1;
        *out = bvs(d + colon + 1, ln);
        *pos = colon + 1 + ln;
        return 0;
    }
    return -1;
}
static ok_bv *bv_parse(const uint8_t *d, size_t n) {
    size_t pos = 0;
    ok_bv *v = NULL;
    if (bv_dec(d, n, &pos, &v) < 0) return NULL;
    return v;
}

/* 深拷贝（走 bencode 往返，避免树间共享） */
static ok_bv *bv_clone(const ok_bv *v) {
    if (!v) return NULL;
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, v);
    ok_bv *c = bv_parse(b.p, b.n);
    buf_free(&b);
    return c;
}

/* ============================= 工具 ============================= */
static void hexs(const uint8_t *in, size_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[n * 2] = 0;
}
static int unhexs(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != n * 2) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi, lo;
        char a = s[i * 2], b = s[i * 2 + 1];
        hi = a >= 'a' ? a - 'a' + 10 : (a >= 'A' ? a - 'A' + 10 : a - '0');
        lo = b >= 'a' ? b - 'a' + 10 : (b >= 'A' ? b - 'A' + 10 : b - '0');
        if (hi < 0 || hi > 15 || lo < 0 || lo > 15) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}
static void sha1_prefixed(const char *prefix, const uint8_t *in, size_t n, uint8_t out[20]) {
    ok_buf b;
    buf_init(&b);
    buf_puts(&b, prefix);
    buf_add(&b, in, n);
    ok_sha1(b.p, b.n, out);
    buf_free(&b);
}
static void node_id_for(const uint8_t pub[32], uint8_t out[20]) { sha1_prefixed("okrp-node:", pub, 32, out); }
static void record_key(const char *dev, uint8_t out[20]) {
    sha1_prefixed("okrp:", (const uint8_t *)dev, strlen(dev), out);
}

static void strip_mapped(char *host) {
    if (!strncmp(host, "::ffff:", 7)) memmove(host, host + 7, strlen(host + 7) + 1);
}

static int is_ip(const char *h) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, h, &a4) == 1 || inet_pton(AF_INET6, h, &a6) == 1;
}

/* 域名解析（仅用于引导节点） */
static int resolve_host(const char *host, int port, char *out, size_t cap) {
    if (is_ip(host)) { snprintf(out, cap, "%s", host); return 0; }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)res->ai_addr;
        inet_ntop(AF_INET6, &s6->sin6_addr, out, cap);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)res->ai_addr;
        inet_ntop(AF_INET, &s4->sin_addr, out, cap);
    }
    freeaddrinfo(res);
    return 0;
}

static long long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* XOR 距离与公共前缀 */
static void xor_dist(const uint8_t *a, const uint8_t *b, uint8_t out[20]) {
    for (int i = 0; i < 20; i++) out[i] = a[i] ^ b[i];
}
static int common_prefix(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < 20; i++) {
        if (a[i] != b[i]) {
            int x = a[i] ^ b[i];
            int lz = 0;
            for (int bit = 7; bit >= 0; bit--) {
                if ((x >> bit) & 1) break;
                lz++;
            }
            return i * 8 + lz;
        }
    }
    return 160;
}
static int dist_less(const uint8_t *t, const uint8_t *a, const uint8_t *b) {
    uint8_t da[20], db[20];
    xor_dist(t, a, da);
    xor_dist(t, b, db);
    return memcmp(da, db, 20) < 0;
}

/* ============================= 结构 ============================= */
typedef struct {
    uint8_t id[20];
    char host[64];
    int port;
} ok_dht_peer;

typedef struct {
    uint8_t own[20];
    ok_dht_peer b[161][DHT_K];
    int bn[161];
    pthread_mutex_t lock;
} ok_tbl;

typedef struct {
    char dev[80], host[64];
    int port;
    long long ts;
} ok_sig;

typedef struct {
    char target[128];
    ok_sig e[MAX_SIGNALS];
    int n;
} ok_sigset;

typedef struct {
    char dev[80], host[64];
    int port;
    long long ts;
} ok_rpeer;

typedef struct {
    char dev[80];
    uint8_t *p[INBOX_MAX];
    size_t n[INBOX_MAX];
    int seq[INBOX_MAX];
    int cnt;
} ok_queue;

typedef struct {
    char tx[16];
    ok_bv *reply;
    int done;
} ok_waiter;

typedef struct {
    uint8_t key[20];
    uint8_t *raw;
    size_t n;
    long long ts;
} ok_store_ent;

typedef struct ok_dht ok_dht;
struct ok_dht {
    uint8_t pub[32], seed[32], id[20];
    char addr[64];
    int port;
    int s4, s6;
    ok_tbl tbl;
    pthread_t rx;
    volatile int running, stop;
    ok_store_ent store[MAX_STORE];
    int nstore;
    ok_sigset *sigs;
    int nsig;
    ok_rpeer *peers;
    int npeer;
    ok_queue *qs;
    int nq;
    ok_waiter waiters[64];
    pthread_mutex_t mlock;
    pthread_mutex_t wlock;
};

static struct ok_dht g_dht;
static int g_dht_bind(int port, const char *bindip);

/* ---------------- 路由表 ---------------- */
static void tbl_init(ok_tbl *t, const uint8_t own[20]) {
    memcpy(t->own, own, 20);
    memset(t->bn, 0, sizeof t->bn);
    pthread_mutex_init(&t->lock, NULL);
}
static void tbl_add(ok_tbl *t, const uint8_t id[20], const char *host, int port) {
    if (!memcmp(id, t->own, 20)) return;
    int idx = common_prefix(t->own, id);
    if (idx > 160) idx = 160;
    pthread_mutex_lock(&t->lock);
    for (int i = 0; i < t->bn[idx]; i++) {
        if (!memcmp(t->b[idx][i].id, id, 20)) {
            snprintf(t->b[idx][i].host, sizeof t->b[idx][i].host, "%s", host);
            t->b[idx][i].port = port;
            pthread_mutex_unlock(&t->lock);
            return;
        }
    }
    if (t->bn[idx] < DHT_K) {
        ok_dht_peer *p = &t->b[idx][t->bn[idx]++];
        memcpy(p->id, id, 20);
        snprintf(p->host, sizeof p->host, "%s", host);
        p->port = port;
    }
    pthread_mutex_unlock(&t->lock);
}
static int tbl_all(ok_tbl *t, ok_dht_peer *out, int max) {
    int n = 0;
    pthread_mutex_lock(&t->lock);
    for (int i = 0; i <= 160 && n < max; i++)
        for (int j = 0; j < t->bn[i] && n < max; j++) out[n++] = t->b[i][j];
    pthread_mutex_unlock(&t->lock);
    return n;
}
static int tbl_closest(ok_tbl *t, const uint8_t target[20], ok_dht_peer *out, int max) {
    ok_dht_peer tmp[2048];
    int n = tbl_all(t, tmp, 2048);
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (dist_less(target, tmp[j].id, tmp[i].id)) {
                ok_dht_peer x = tmp[i]; tmp[i] = tmp[j]; tmp[j] = x;
            }
    if (n > max) n = max;
    memcpy(out, tmp, sizeof(ok_dht_peer) * (size_t)n);
    return n;
}

/* ============================= 收发包 ============================= */
static int sock_for(ok_dht *d, const char *host) {
    if (strchr(host, ':')) return d->s6 >= 0 ? d->s6 : d->s4;
    return d->s4 >= 0 ? d->s4 : d->s6;
}

static int send_to(ok_dht *d, int fd, const char *host, int port, const uint8_t *buf, size_t n) {
    if (strchr(host, ':')) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, host, &a.sin6_addr) != 1) return -1;
        return (int)sendto(fd, buf, n, 0, (struct sockaddr *)&a, sizeof a);
    }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) return -1;
    return (int)sendto(fd, buf, n, 0, (struct sockaddr *)&a, sizeof a);
}

/* ============================= RPC ============================= */
static void txid_make(char out[16]) {
    static const char *h = "0123456789abcdef";
    uint8_t r[4];
    for (int i = 0; i < 4; i++) r[i] = (uint8_t)(rand() & 0xff);
    char full[9];
    hexs(r, 4, full);
    memcpy(out, full, 6);
    out[6] = 0;
}

/* own=1 时用节点自身 socket 并走 waiters（响应由 rx 线程派发） */
static ok_bv *dht_rpc(ok_dht *d, const char *host_in, int port, const char *method,
                      ok_bv *args, int timeout_ms, int own) {
    (void)own;
    if (!d->running) return NULL;
    char host[64];
    if (resolve_host(host_in, port, host, sizeof host) < 0) return NULL;
    char tx[16];
    txid_make(tx);
    ok_bv *q = bv_new(3);
    bv_set(q, "t", bvss(tx));
    bv_set(q, "y", bvss("q"));
    bv_set(q, "q", bvss(method));
    bv_set(q, "v", bvi(DHT_VERSION));
    bv_set(q, "a", args ? bv_clone(args) : bv_new(3));
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, q);
    bv_free(q);

    int wi = -1;
    pthread_mutex_lock(&d->wlock);
    for (int i = 0; i < 64; i++)
        if (!d->waiters[i].tx[0]) { wi = i; break; }
    if (wi >= 0) {
        d->waiters[wi].reply = NULL;
        d->waiters[wi].done = 0;
        snprintf(d->waiters[wi].tx, sizeof d->waiters[0].tx, "%s", tx);
    }
    pthread_mutex_unlock(&d->wlock);
    if (wi < 0) { buf_free(&b); return NULL; }
    /* 统一走节点自身 socket：源端口 = 通告端口，对端路由表才记得对 */
    if (send_to(d, sock_for(d, host), host, port, b.p, b.n) <= 0) {
        pthread_mutex_lock(&d->wlock);
        d->waiters[wi].tx[0] = 0;
        pthread_mutex_unlock(&d->wlock);
        buf_free(&b);
        return NULL;
    }
    buf_free(&b);
    long long deadline = now_ms() + timeout_ms;
    ok_bv *out = NULL;
    while (now_ms() < deadline) {
        pthread_mutex_lock(&d->wlock);
        if (d->waiters[wi].done) {
            out = d->waiters[wi].reply;
            d->waiters[wi].reply = NULL;
            d->waiters[wi].done = 0;
            d->waiters[wi].tx[0] = 0;
            pthread_mutex_unlock(&d->wlock);
            break;
        }
        pthread_mutex_unlock(&d->wlock);
        usleep(3000);
    }
    if (!out) {
        pthread_mutex_lock(&d->wlock);
        d->waiters[wi].tx[0] = 0;
        d->waiters[wi].done = 0;
        pthread_mutex_unlock(&d->wlock);
    }
    return out;
}

/* ============================= 记录 ============================= */
static ok_bv *build_record(ok_dht *d, const char *dev, char **addrs, int naddr, int port,
                           int ttl) {
    ok_bv *rec = bv_new(3);
    bv_set(rec, "dev", bvss(dev));
    char pubb64[64];
    ok_b64_encode(d->pub, 32, pubb64);
    bv_set(rec, "pub", bvss(pubb64));
    ok_bv *la = bv_new(2);
    for (int i = 0; i < naddr; i++)
        if (addrs[i][0]) bv_add(la, bvss(addrs[i]));
    bv_set(rec, "addrs", la);
    bv_set(rec, "port", bvi(port));
    bv_set(rec, "ts", bvi((long long)time(NULL)));
    bv_set(rec, "ttl", bvi(ttl));
    bv_set(rec, "v", bvi(DHT_VERSION));
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, rec);
    uint8_t sig[64];
    if (ok_ed25519_sign(d->seed, b.p, b.n, sig) != 0) { buf_free(&b); bv_free(rec); return NULL; }
    buf_free(&b);
    char sigb64[128];
    ok_b64_encode(sig, 64, sigb64);
    bv_set(rec, "sig", bvss(sigb64));
    return rec;
}

/* 返回 0 表示通过，1 表示失败（why 里写原因） */
static int verify_record(ok_bv *rec, char *why, size_t cap) {
    ok_bv *pubb = bv_get(rec, "pub"), *sigb = bv_get(rec, "sig");
    if (!pubb || !sigb || pubb->t != 1 || sigb->t != 1) { snprintf(why, cap, "字段缺失"); return 1; }
    uint8_t pub[32], sig[64];
    if (ok_b64_decode((const char *)pubb->s, pubb->n, pub) != (ssize_t)32) {
        snprintf(why, cap, "公钥非法"); return 1;
    }
    if (ok_b64_decode((const char *)sigb->s, sigb->n, sig) != (ssize_t)64) {
        snprintf(why, cap, "签名非法"); return 1;
    }
    ok_bv *body = bv_new(3);
    for (int i = 0; i < rec->cnt; i++) {
        if (!strcmp(rec->keys[i], "sig")) continue;
        bv_set(body, rec->keys[i], rec->vals[i]);
    }
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, body);
    int ok = ok_ed25519_verify(pub, b.p, b.n, sig);
    buf_free(&b);
    /* body 的 vals 与 rec 共享，不能 bv_free（会双重释放） */
    for (int i = 0; i < body->cnt; i++) free(body->keys[i]);
    free(body->keys);
    free(body->vals);
    free(body);
    if (ok != 0) { snprintf(why, cap, "签名不符"); return 1; }
    long long ts = bv_int(bv_get(rec, "ts"), 0);
    long long ttl = bv_int(bv_get(rec, "ttl"), MAX_STORE_TTL);
    if (ts + ttl < (long long)time(NULL)) { snprintf(why, cap, "记录已过期"); return 1; }
    return 0;
}

static int store_put(ok_dht *d, const uint8_t key[20], const uint8_t *raw, size_t n,
                     char *why, size_t cap) {
    ok_bv *rec = bv_parse(raw, n);
    if (!rec || rec->t != 3) { bv_free(rec); snprintf(why, cap, "不是 bencode dict"); return 1; }
    if (verify_record(rec, why, cap)) { bv_free(rec); return 1; }
    bv_free(rec);
    pthread_mutex_lock(&d->mlock);
    for (int i = 0; i < d->nstore; i++) {
        if (!memcmp(d->store[i].key, key, 20)) {
            free(d->store[i].raw);
            d->store[i].raw = malloc(n);
            memcpy(d->store[i].raw, raw, n);
            d->store[i].n = n;
            d->store[i].ts = (long long)time(NULL);
            pthread_mutex_unlock(&d->mlock);
            return 0;
        }
    }
    if (d->nstore < MAX_STORE) {
        ok_store_ent *e = &d->store[d->nstore++];
        memcpy(e->key, key, 20);
        e->raw = malloc(n);
        memcpy(e->raw, raw, n);
        e->n = n;
        e->ts = (long long)time(NULL);
    }
    pthread_mutex_unlock(&d->mlock);
    return 0;
}

static int store_get(ok_dht *d, const uint8_t key[20], uint8_t **out, size_t *outn) {
    pthread_mutex_lock(&d->mlock);
    for (int i = 0; i < d->nstore; i++) {
        if (!memcmp(d->store[i].key, key, 20)) {
            ok_bv *rec = bv_parse(d->store[i].raw, d->store[i].n);
            char why[64];
            if (rec && rec->t == 3 && verify_record(rec, why, sizeof why) == 0) {
                *outn = d->store[i].n;
                *out = malloc(*outn);
                memcpy(*out, d->store[i].raw, *outn);
                bv_free(rec);
                pthread_mutex_unlock(&d->mlock);
                return 0;
            }
            bv_free(rec);
            free(d->store[i].raw);
            d->store[i] = d->store[--d->nstore];
            pthread_mutex_unlock(&d->mlock);
            return -1;
        }
    }
    pthread_mutex_unlock(&d->mlock);
    return -1;
}

/* ============================= 信令 / peers ============================= */
static ok_sigset *sigset(ok_dht *d, const char *target, int create) {
    for (int i = 0; i < d->nsig; i++)
        if (!strcmp(d->sigs[i].target, target)) return &d->sigs[i];
    if (!create) return NULL;
    d->sigs = realloc(d->sigs, sizeof(ok_sigset) * (size_t)(d->nsig + 1));
    ok_sigset *s = &d->sigs[d->nsig++];
    memset(s, 0, sizeof *s);
    snprintf(s->target, sizeof s->target, "%s", target);
    return s;
}

static int signal_put(ok_dht *d, const char *target, const char *dev, const char *host, int port) {
    if (!target[0] || !dev[0] || !host[0] || port <= 0) return 0;
    long long now = (long long)time(NULL);
    pthread_mutex_lock(&d->mlock);
    ok_sigset *s = sigset(d, target, 1);
    for (int i = 0; i < s->n; i++) {
        if (!strcmp(s->e[i].dev, dev) && !strcmp(s->e[i].host, host) && s->e[i].port == port) {
            s->e[i].ts = now;
            pthread_mutex_unlock(&d->mlock);
            return 1;
        }
    }
    /* 清过期 */
    int k = 0;
    for (int i = 0; i < s->n; i++)
        if (now - s->e[i].ts <= SIG_TTL) s->e[k++] = s->e[i];
    s->n = k;
    if (s->n >= MAX_SIGNALS) {
        /* 丢最旧 */
        int oldest = 0;
        for (int i = 1; i < s->n; i++)
            if (s->e[i].ts < s->e[oldest].ts) oldest = i;
        for (int i = oldest; i + 1 < s->n; i++) s->e[i] = s->e[i + 1];
        s->n--;
    }
    ok_sig *e = &s->e[s->n++];
    snprintf(e->dev, sizeof e->dev, "%s", dev);
    snprintf(e->host, sizeof e->host, "%s", host);
    e->port = port;
    e->ts = now;
    pthread_mutex_unlock(&d->mlock);
    return 1;
}

/* 输出按新旧排序的 JSON 数组元素 */
static int signal_get(ok_dht *d, const char *target, ok_bv *out_list) {
    long long now = (long long)time(NULL);
    pthread_mutex_lock(&d->mlock);
    ok_sigset *s = sigset(d, target, 0);
    if (s) {
        int k = 0;
        for (int i = 0; i < s->n; i++)
            if (now - s->e[i].ts <= SIG_TTL) s->e[k++] = s->e[i];
        s->n = k;
        for (int i = 0; i < s->n; i++)
            for (int j = i + 1; j < s->n; j++)
                if (s->e[j].ts > s->e[i].ts) {
                    ok_sig x = s->e[i]; s->e[i] = s->e[j]; s->e[j] = x;
                }
        for (int i = 0; i < s->n && i < MAX_SIGNALS; i++) {
            ok_bv *it = bv_new(2);
            bv_add(it, bvss(s->e[i].dev));
            bv_add(it, bvss(s->e[i].host));
            bv_add(it, bvi(s->e[i].port));
            bv_add(it, bvi(s->e[i].ts));
            bv_add(out_list, it);
        }
        int cnt = s->n;
        pthread_mutex_unlock(&d->mlock);
        return cnt;
    }
    pthread_mutex_unlock(&d->mlock);
    return 0;
}

static int attach_peer(ok_dht *d, const char *dev, const char *host, int port) {
    if (!dev[0] || !host[0] || port <= 0) return 0;
    pthread_mutex_lock(&d->mlock);
    int found = -1;
    for (int i = 0; i < d->npeer; i++)
        if (!strcmp(d->peers[i].dev, dev)) { found = i; break; }
    if (found < 0) {
        d->peers = realloc(d->peers, sizeof(ok_rpeer) * (size_t)(d->npeer + 1));
        found = d->npeer++;
    }
    snprintf(d->peers[found].dev, sizeof d->peers[found].dev, "%s", dev);
    snprintf(d->peers[found].host, sizeof d->peers[found].host, "%s", host);
    d->peers[found].port = port;
    d->peers[found].ts = (long long)time(NULL);
    pthread_mutex_unlock(&d->mlock);
    return 1;
}

static int forward_chunk(ok_dht *d, const char *src, const char *to,
                         const uint8_t *payload, size_t n, int seq) {
    if (!to[0] || !n) return 0;
    char host[64];
    int port = 0;
    pthread_mutex_lock(&d->mlock);
    for (int i = 0; i < d->npeer; i++) {
        if (!strcmp(d->peers[i].dev, to)) {
            snprintf(host, sizeof host, "%s", d->peers[i].host);
            port = d->peers[i].port;
            if ((long long)time(NULL) - d->peers[i].ts > PEER_TTL) port = 0;
            break;
        }
    }
    pthread_mutex_unlock(&d->mlock);
    if (port <= 0) return 0;
    ok_bv *args = bv_new(3);
    uint8_t idhex[41];
    hexs(d->id, 20, (char *)idhex);
    bv_set(args, "id", bvs(d->id, 20));
    bv_set(args, "dev", bvss(src));
    bv_set(args, "payload", bvs(payload, n));
    bv_set(args, "seq", bvi(seq));
    ok_bv *r = dht_rpc(d, host, port, "xferin", args, 1500, 1);
    bv_free(args);
    if (!r) return 0;
    int ok = (int)bv_int(bv_get(r, "ok"), 0);
    bv_free(r);
    return ok;
}

static ok_queue *queue_for(ok_dht *d, const char *dev, int create) {
    for (int i = 0; i < d->nq; i++)
        if (!strcmp(d->qs[i].dev, dev)) return &d->qs[i];
    if (!create) return NULL;
    d->qs = realloc(d->qs, sizeof(ok_queue) * (size_t)(d->nq + 1));
    ok_queue *q = &d->qs[d->nq++];
    memset(q, 0, sizeof *q);
    snprintf(q->dev, sizeof q->dev, "%s", dev);
    return q;
}

static int push_inbox(ok_dht *d, const char *dev, const uint8_t *payload, size_t n, int seq) {
    pthread_mutex_lock(&d->mlock);
    ok_queue *q = queue_for(d, dev, 1);
    int ok = 0;
    if (q->cnt < INBOX_MAX) {
        q->p[q->cnt] = malloc(n ? n : 1);
        if (n) memcpy(q->p[q->cnt], payload, n);
        q->n[q->cnt] = n;
        q->seq[q->cnt] = seq;
        q->cnt++;
        ok = 1;
    }
    pthread_mutex_unlock(&d->mlock);
    return ok;
}

/* ============================= 服务端 ============================= */
static void *handle_query(void *arg);

typedef struct {
    ok_dht *d;
    uint8_t *data;
    size_t n;
    char host[64];
    int port;
    int sk;
} qctx;

static void send_rep(ok_dht *d, int sk, const char *host, int port, ok_bv *rep) {
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, rep);
    send_to(d, sock_for(d, host), host, port, b.p, b.n);
    (void)sk;
    buf_free(&b);
}

static void do_query(qctx *c) {
    ok_dht *d = c->d;
    ok_bv *msg = bv_parse(c->data, c->n);
    if (!msg || msg->t != 3) { bv_free(msg); return; }
    const char *y = bv_str(bv_get(msg, "y"));
    if (!y || strcmp(y, "q")) { bv_free(msg); return; }
    ok_bv *tx = bv_get(msg, "t");
    const char *q = bv_str(bv_get(msg, "q"));
    ok_bv *a = bv_get(msg, "a");
    ok_bv *idv = bv_get(a, "id");
    if (idv && idv->t == 1 && idv->n == 20) tbl_add(&d->tbl, idv->s, c->host, c->port);
    ok_bv *rep = bv_new(3);
    bv_set(rep, "id", bvs(d->id, 20));
    int err = 0;
    if (!q) err = 1;
    else if (!strcmp(q, "ping")) { }
    else if (!strcmp(q, "observe")) {
        ok_bv *seen = bv_new(2);
        bv_add(seen, bvss(c->host));
        bv_add(seen, bvi(c->port));
        bv_set(rep, "seen", seen);
    } else if (!strcmp(q, "find_node")) {
        ok_bv *tg = bv_get(a, "target");
        uint8_t target[20];
        if (tg && tg->t == 1 && tg->n == 20) memcpy(target, tg->s, 20);
        else memset(target, 0, 20);
        ok_dht_peer ps[DHT_K];
        int n = tbl_closest(&d->tbl, target, ps, DHT_K);
        ok_bv *list = bv_new(2);
        for (int i = 0; i < n; i++) {
            ok_bv *it = bv_new(2);
            bv_add(it, bvs(ps[i].id, 20));
            bv_add(it, bvss(ps[i].host));
            bv_add(it, bvi(ps[i].port));
            bv_add(list, it);
        }
        bv_set(rep, "nodes", list);
    } else if (!strcmp(q, "sget")) {
        const char *tg = bv_str(bv_get(a, "target"));
        ok_bv *list = bv_new(2);
        int cnt = tg ? signal_get(d, tg, list) : 0;
        bv_set(rep, "signals", list);
        (void)cnt;
    } else if (!strcmp(q, "sput")) {
        const char *tg = bv_str(bv_get(a, "target"));
        const char *dev = bv_str(bv_get(a, "dev"));
        const char *host = bv_str(bv_get(a, "host"));
        int port = (int)bv_int(bv_get(a, "port"), 0);
        bv_set(rep, "ok", bvi(tg && dev && host && signal_put(d, tg, dev, host, port) ? 1 : 0));
    } else if (!strcmp(q, "attach")) {
        const char *dev = bv_str(bv_get(a, "dev"));
        const char *host = bv_str(bv_get(a, "host"));
        int port = (int)bv_int(bv_get(a, "port"), 0);
        bv_set(rep, "ok", bvi(dev && host && attach_peer(d, dev, host, port) ? 1 : 0));
    } else if (!strcmp(q, "xfer")) {
        const char *dev = bv_str(bv_get(a, "dev"));
        const char *to = bv_str(bv_get(a, "to"));
        ok_bv *pl = bv_get(a, "payload");
        int seq = (int)bv_int(bv_get(a, "seq"), 0);
        bv_set(rep, "ok", bvi((dev && to && pl && pl->t == 1)
                                  ? forward_chunk(d, dev, to, pl->s, pl->n, seq) : 0));
    } else if (!strcmp(q, "xferin")) {
        const char *dev = bv_str(bv_get(a, "dev"));
        ok_bv *pl = bv_get(a, "payload");
        int seq = (int)bv_int(bv_get(a, "seq"), 0);
        bv_set(rep, "ok", bvi((dev && pl && pl->t == 1) ? push_inbox(d, dev, pl->s, pl->n, seq) : 0));
    } else if (!strcmp(q, "get")) {
        ok_bv *key = bv_get(a, "key");
        ok_bv *vals = bv_new(2);
        uint8_t *raw = NULL;
        size_t rn = 0;
        if (key && key->t == 1 && key->n == 20 && store_get(d, key->s, &raw, &rn) == 0) {
            bv_add(vals, bvs(raw, rn));
            free(raw);
        }
        bv_set(rep, "values", vals);
    } else if (!strcmp(q, "put")) {
        ok_bv *key = bv_get(a, "key"), *val = bv_get(a, "value");
        char why[80] = "";
        int ok = 0;
        if (key && key->t == 1 && key->n == 20 && val && val->t == 1)
            ok = store_put(d, key->s, val->s, val->n, why, sizeof why) == 0;
        bv_set(rep, "ok", bvi(ok));
        bv_set(rep, "err", bvss(why));
        /* 继续向更近节点推（最多 3 跳） */
        /* 简化：单跳，避免风暴 */
    } else {
        err = 1;
    }
    ok_bv *resp = bv_new(3);
    bv_set(resp, "t", tx ? bvs(tx->s, tx->n) : bvss(""));
    if (err) {
        bv_set(resp, "y", bvss("e"));
        ok_bv *e = bv_new(2);
        bv_add(e, bvi(203));
        bv_add(e, bvss("unknown method"));
        bv_set(resp, "e", e);
    } else {
        bv_set(resp, "y", bvss("r"));
        bv_set(resp, "r", rep);
    }
    send_rep(d, c->sk, c->host, c->port, resp);
    bv_free(resp);
    bv_free(msg);
}

static void *handle_query(void *arg) {
    qctx *c = arg;
    do_query(c);
    free(c->data);
    free(c);
    return NULL;
}

static void *rx_loop(void *arg) {
    ok_dht *d = arg;
    struct pollfd pfd[2];
    int nfd = 0;
    if (d->s4 >= 0) { pfd[nfd].fd = d->s4; pfd[nfd].events = POLLIN; nfd++; }
    if (d->s6 >= 0) { pfd[nfd].fd = d->s6; pfd[nfd].events = POLLIN; nfd++; }
    while (!d->stop) {
        int r = poll(pfd, (nfds_t)nfd, 500);
        if (r <= 0) continue;
        for (int i = 0; i < nfd; i++) {
            if (!(pfd[i].revents & POLLIN)) continue;
            uint8_t buf[65536];
            struct sockaddr_storage ss;
            struct sockaddr *sa = (struct sockaddr *)&ss;
            socklen_t sl = sizeof ss;
            ssize_t n = recvfrom(pfd[i].fd, buf, sizeof buf, 0, sa, &sl);
            if (n <= 0) continue;
            char host[64] = "";
            int port = 0;
            if (sa->sa_family == AF_INET) {
                struct sockaddr_in *a = (struct sockaddr_in *)sa;
                inet_ntop(AF_INET, &a->sin_addr, host, sizeof host);
                port = ntohs(a->sin_port);
            } else if (sa->sa_family == AF_INET6) {
                struct sockaddr_in6 *a = (struct sockaddr_in6 *)sa;
                inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof host);
                port = ntohs(a->sin6_port);
            }
            strip_mapped(host);
            ok_bv *msg = bv_parse(buf, (size_t)n);
            if (!msg || msg->t != 3) { bv_free(msg); continue; }
            const char *y = bv_str(bv_get(msg, "y"));
            if (y && (!strcmp(y, "r") || !strcmp(y, "e"))) {
                const char *tx = bv_str(bv_get(msg, "t"));
                if (tx) {
                    pthread_mutex_lock(&d->wlock);
                    for (int k = 0; k < 64; k++)
                        if (d->waiters[k].tx[0] && !strcmp(d->waiters[k].tx, tx)) {
                            ok_bv *r = bv_get(msg, "r");
                            if (r) {
                                ok_buf tb;
                                buf_init(&tb);
                                bv_encode(&tb, r);
                                d->waiters[k].reply = bv_parse(tb.p, tb.n);
                                buf_free(&tb);
                            }
                            d->waiters[k].done = 1;
                            break;
                        }
                    pthread_mutex_unlock(&d->wlock);
                }
                bv_free(msg);
                continue;
            }
            qctx *c = calloc(1, sizeof *c);
            c->d = d;
            c->data = malloc((size_t)n);
            memcpy(c->data, buf, (size_t)n);
            c->n = (size_t)n;
            snprintf(c->host, sizeof c->host, "%s", host);
            c->port = port;
            c->sk = pfd[i].fd;
            pthread_t th;
            if (pthread_create(&th, NULL, handle_query, c) == 0) pthread_detach(th);
            else { free(c->data); free(c); }
            bv_free(msg);
        }
    }
    return NULL;
}

/* ============================= 绑定 ============================= */
static int g_dht_bind(int port, const char *bip) {
    ok_dht *d = &g_dht;
    int want6 = (strchr(bip, ':') != NULL) || !bip[0] || !strcmp(bip, "0.0.0.0");
    int want4 = (strchr(bip, ':') == NULL) || !bip[0] || !strcmp(bip, "::");
    d->s4 = d->s6 = -1;
    if (want6) {
        d->s6 = socket(AF_INET6, SOCK_DGRAM, 0);
        if (d->s6 >= 0) {
            int one = 1, zero = 0;
            setsockopt(d->s6, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            setsockopt(d->s6, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
            struct sockaddr_in6 a;
            memset(&a, 0, sizeof a);
            a.sin6_family = AF_INET6;
            a.sin6_port = htons((uint16_t)port);
            const char *h = strchr(bip, ':') ? bip : "::";
            if (inet_pton(AF_INET6, h, &a.sin6_addr) != 1) memset(&a.sin6_addr, 0, 16);
            if (bind(d->s6, (struct sockaddr *)&a, sizeof a) != 0) {
                close(d->s6);
                d->s6 = -1;
            }
        }
    }
    if (want4) {
        if (port == 0 && d->s6 >= 0) {
            struct sockaddr_in6 a;
            socklen_t l = sizeof a;
            getsockname(d->s6, (struct sockaddr *)&a, &l);
            port = ntohs(a.sin6_port);
        }
        d->s4 = socket(AF_INET, SOCK_DGRAM, 0);
        if (d->s4 >= 0) {
            int one = 1;
            setsockopt(d->s4, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in a;
            memset(&a, 0, sizeof a);
            a.sin_family = AF_INET;
            a.sin_port = htons((uint16_t)port);
            const char *h = (strchr(bip, ':')) ? "0.0.0.0" : (bip[0] ? bip : "0.0.0.0");
            if (inet_pton(AF_INET, h, &a.sin_addr) != 1) a.sin_addr.s_addr = 0;
            if (bind(d->s4, (struct sockaddr *)&a, sizeof a) != 0) {
                close(d->s4);
                d->s4 = -1;
            }
        }
    }
    if (d->s4 < 0 && d->s6 < 0) return -1;
    if (d->s6 >= 0) {
        struct sockaddr_in6 a;
        socklen_t l = sizeof a;
        getsockname(d->s6, (struct sockaddr *)&a, &l);
        inet_ntop(AF_INET6, &a.sin6_addr, d->addr, sizeof d->addr);
        d->port = ntohs(a.sin6_port);
    } else {
        struct sockaddr_in a;
        socklen_t l = sizeof a;
        getsockname(d->s4, (struct sockaddr *)&a, &l);
        inet_ntop(AF_INET, &a.sin_addr, d->addr, sizeof d->addr);
        d->port = ntohs(a.sin_port);
    }
    d->stop = 0;
    pthread_mutex_init(&d->mlock, NULL);
    pthread_mutex_init(&d->wlock, NULL);
    tbl_init(&d->tbl, d->id);
    d->running = 1;
    pthread_create(&d->rx, NULL, rx_loop, d);
    return 0;
}

/* ============================= 对外接口 ============================= */
int ok_dht_open(int port, const char *bind) {
    memset(&g_dht, 0, sizeof g_dht);
    const ok_key_t *cur = ok_ctl_key();
    if (!cur) return -1;
    ok_key_t k;
    k = *cur;
    memcpy(g_dht.pub, k.pub, 32);
    memcpy(g_dht.seed, k.seed, 32);
    node_id_for(g_dht.pub, g_dht.id);
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    return g_dht_bind(port, bind ? bind : "::");
}

void ok_dht_close(void) {
    if (!g_dht.running) return;
    g_dht.stop = 1;
    pthread_join(g_dht.rx, NULL);
    if (g_dht.s4 >= 0) close(g_dht.s4);
    if (g_dht.s6 >= 0) close(g_dht.s6);
    g_dht.running = 0;
}

int ok_dht_active(void) { return g_dht.running; }

void ok_dht_stat(char *idhex, size_t idcap, char *addr, size_t acap, int *port, int *nodes,
                 int *store_n) {
    hexs(g_dht.id, 20, idhex);
    snprintf(addr, acap, "%s", g_dht.addr);
    *port = g_dht.port;
    ok_dht_peer tmp[2048];
    *nodes = tbl_all(&g_dht.tbl, tmp, 2048);
    pthread_mutex_lock(&g_dht.mlock);
    *store_n = g_dht.nstore;
    pthread_mutex_unlock(&g_dht.mlock);
}

int ok_dht_ping(const char *host, int port, char *out_id, size_t cap) {
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    ok_bv *r = dht_rpc(&g_dht, host, port, "ping", a, 3000, 0);
    bv_free(a);
    if (!r) return -1;
    ok_bv *id = bv_get(r, "id");
    int ok = 0;
    if (id && id->t == 1 && id->n == 20) {
        hexs(id->s, 20, out_id);
        tbl_add(&g_dht.tbl, id->s, host, port);
        ok = 1;
    }
    bv_free(r);
    (void)cap;
    return ok ? 0 : -1;
}

int ok_dht_observe(const char *host, int port, char *out_host, size_t cap, int *out_port) {
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    ok_bv *r = dht_rpc(&g_dht, host, port, "observe", a, 2000, 1);
    bv_free(a);
    if (!r) return -1;
    ok_bv *seen = bv_get(r, "seen");
    int ok = 0;
    if (seen && seen->t == 2 && seen->cnt >= 2) {
        const char *h = bv_str(seen->vals[0]);
        if (h) {
            snprintf(out_host, cap, "%s", h);
            *out_port = (int)bv_int(seen->vals[1], 0);
            ok = 1;
        }
    }
    bv_free(r);
    return ok ? 0 : -1;
}

int ok_dht_find_node(const char *host, int port, const char *target_hex, int *found) {
    uint8_t target[20];
    if (unhexs(target_hex, target, 20) < 0) return -1;
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    bv_set(a, "target", bvs(target, 20));
    ok_bv *r = dht_rpc(&g_dht, host, port, "find_node", a, 3000, 0);
    bv_free(a);
    if (!r) return -1;
    ok_bv *nodes = bv_get(r, "nodes");
    int n = 0;
    if (nodes && nodes->t == 2) {
        for (int i = 0; i < nodes->cnt; i++) {
            ok_bv *it = nodes->vals[i];
            if (it->t != 2 || it->cnt < 3) continue;
            ok_bv *id = it->vals[0], *h = it->vals[1];
            if (id->t != 1 || id->n != 20 || h->t != 1) continue;
            char hs[64];
            size_t hl = h->n < sizeof hs - 1 ? h->n : sizeof hs - 1;
            memcpy(hs, h->s, hl);
            hs[hl] = 0;
            tbl_add(&g_dht.tbl, id->s, hs, (int)bv_int(it->vals[2], 0));
            n++;
        }
    }
    bv_free(r);
    if (found) *found = n;
    return 0;
}

int ok_dht_peers_dump(char *out, size_t cap) {
    ok_dht_peer tmp[2048];
    int n = tbl_all(&g_dht.tbl, tmp, 2048);
    size_t used = 0;
    used += (size_t)snprintf(out + used, cap - used, "[");
    for (int i = 0; i < n && used < cap - 60; i++) {
        char idh[41];
        hexs(tmp[i].id, 20, idh);
        used += (size_t)snprintf(out + used, cap - used, "%s{\"id\":\"%s\",\"host\":\"%s\",\"port\":%d}",
                                 i ? "," : "", idh, tmp[i].host, tmp[i].port);
    }
    snprintf(out + used, cap - used, "]");
    return n;
}

int ok_dht_bootstrap(const char *host, int port, int *ok_count) {
    char id[41];
    int ok = 0;
    if (ok_dht_ping(host, port, id, sizeof id) == 0) {
        ok = 1;
        ok_dht_find_node(host, port, (char *)id, NULL);
    }
    if (ok_count) *ok_count = ok;
    return ok ? 0 : -1;
}

int ok_dht_publish(const char *dev, char **addrs, int naddr, int port, int ttl,
                   int *stored, int *failed) {
    ok_bv *rec = build_record(&g_dht, dev, addrs, naddr, port, ttl);
    if (!rec) return -1;
    uint8_t key[20];
    record_key(dev, key);
    ok_buf b;
    buf_init(&b);
    bv_encode(&b, rec);
    bv_free(rec);
    char why[80];
    if (store_put(&g_dht, key, b.p, b.n, why, sizeof why) != 0) {
        buf_free(&b);
        return -1;
    }
    ok_dht_peer ps[DHT_K];
    int np = tbl_closest(&g_dht.tbl, key, ps, DHT_K);
    int s = 1, f = 0;
    for (int i = 0; i < np; i++) {
        if (!memcmp(ps[i].id, g_dht.id, 20)) continue;
        ok_bv *a = bv_new(3);
        bv_set(a, "id", bvs(g_dht.id, 20));
        bv_set(a, "key", bvs(key, 20));
        bv_set(a, "value", bvs(b.p, b.n));
        bv_set(a, "hops", bvi(1));
        ok_bv *r = dht_rpc(&g_dht, ps[i].host, ps[i].port, "put", a, 2000, 0);
        bv_free(a);
        if (r) { s++; bv_free(r); } else f++;
    }
    buf_free(&b);
    if (stored) *stored = s;
    if (failed) *failed = f;
    return 0;
}

int ok_dht_lookup(const char *dev, char *out, size_t cap) {
    uint8_t key[20];
    record_key(dev, key);
    ok_bv *vals = bv_new(2);
    ok_dht_peer cand[DHT_K * 2];
    int nc = tbl_closest(&g_dht.tbl, key, cand, DHT_K);
    for (int i = 0; i < nc; i++) {
        ok_bv *a = bv_new(3);
        bv_set(a, "id", bvs(g_dht.id, 20));
        bv_set(a, "key", bvs(key, 20));
        ok_bv *r = dht_rpc(&g_dht, cand[i].host, cand[i].port, "get", a, 2500, 0);
        bv_free(a);
        if (!r) continue;
        ok_bv *v = bv_get(r, "values");
        if (v && v->t == 2)
            for (int j = 0; j < v->cnt; j++) {
                if (v->vals[j]->t != 1) continue;
                int dup = 0;
                for (int k = 0; k < vals->cnt; k++)
                    if (vals->vals[k]->n == v->vals[j]->n &&
                        !memcmp(vals->vals[k]->s, v->vals[j]->s, v->vals[j]->n)) { dup = 1; break; }
                if (!dup) bv_add(vals, bvs(v->vals[j]->s, v->vals[j]->n));
            }
        bv_free(r);
    }
    /* 本地 */
    uint8_t *raw = NULL;
    size_t rn = 0;
    if (store_get(&g_dht, key, &raw, &rn) == 0) {
        int dup = 0;
        for (int k = 0; k < vals->cnt; k++)
            if (vals->vals[k]->n == rn && !memcmp(vals->vals[k]->s, raw, rn)) { dup = 1; break; }
        if (!dup) bv_add(vals, bvs(raw, rn));
        free(raw);
    }
    /* 输出为 base64 数组，再由调用方解码 */
    size_t used = 0;
    used += (size_t)snprintf(out + used, cap - used, "[");
    int cnt = 0;
    for (int i = 0; i < vals->cnt && used < cap - 8; i++) {
        char b64[8192];
        ok_b64_encode(vals->vals[i]->s, vals->vals[i]->n, b64);
        used += (size_t)snprintf(out + used, cap - used, "%s\"%s\"", cnt ? "," : "", b64);
        cnt++;
    }
    snprintf(out + used, cap - used, "]");
    bv_free(vals);
    return cnt;
}

int ok_dht_signal_announce(const char *target, const char *dev, const char *host, int port,
                           int *sent) {
    char keyed[160];
    snprintf(keyed, sizeof keyed, "punch:%s", target);
    uint8_t key[20];
    record_key(keyed, key);
    ok_dht_peer ps[DHT_K];
    int n = tbl_closest(&g_dht.tbl, key, ps, DHT_K);
    int c = 0;
    for (int i = 0; i < n; i++) {
        ok_bv *a = bv_new(3);
        bv_set(a, "id", bvs(g_dht.id, 20));
        bv_set(a, "target", bvss(target));
        bv_set(a, "dev", bvss(dev));
        bv_set(a, "host", bvss(host));
        bv_set(a, "port", bvi(port));
        ok_bv *r = dht_rpc(&g_dht, ps[i].host, ps[i].port, "sput", a, 2000, 0);
        bv_free(a);
        if (r) { c++; bv_free(r); }
    }
    if (sent) *sent = c;
    return c;
}

int ok_dht_signal_announce_peer(const char *target, const char *dev, const char *host, int port,
                                const char *peer_host, int peer_port, int *sent) {
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    bv_set(a, "target", bvss(target));
    bv_set(a, "dev", bvss(dev));
    bv_set(a, "host", bvss(host));
    bv_set(a, "port", bvi(port));
    ok_bv *r = dht_rpc(&g_dht, peer_host, peer_port, "sput", a, 2000, 0);
    bv_free(a);
    int ok = 0;
    if (r) {
        ok = (int)bv_int(bv_get(r, "ok"), 0);
        bv_free(r);
    }
    if (sent) *sent = ok;
    return ok;
}

int ok_dht_signal_fetch(const char *target, char *out, size_t cap) {
    char keyed[160];
    struct { char dev[80], host[64]; int port; } seen[64];
    int nseen = 0;
    snprintf(keyed, sizeof keyed, "punch:%s", target);
    uint8_t key[20];
    record_key(keyed, key);
    ok_dht_peer ps[DHT_K];
    int n = tbl_closest(&g_dht.tbl, key, ps, DHT_K);
    size_t used = 0;
    int cnt = 0;
    used += (size_t)snprintf(out + used, cap - used, "[");
    /* 先给本地存过的那份 */
    {
        ok_bv *lo = bv_new(2);
        int ln = signal_get(&g_dht, target, lo);
        for (int i = 0; i < ln && nseen < 64; i++) {
            ok_bv *it = lo->vals[i];
            const char *dv = bv_str(it->vals[0]);
            const char *hs = bv_str(it->vals[1]);
            int pt = (int)bv_int(it->vals[2], 0);
            if (!dv || !hs) continue;
            int dup = 0;
            for (int k = 0; k < nseen; k++)
                if (!strcmp(seen[k].dev, dv) && !strcmp(seen[k].host, hs) && seen[k].port == pt) { dup = 1; break; }
            if (dup) continue;
            if (nseen < 64) {
                snprintf(seen[nseen].dev, sizeof seen[0].dev, "%s", dv);
                snprintf(seen[nseen].host, sizeof seen[0].host, "%s", hs);
                seen[nseen].port = pt;
                nseen++;
            }
            used += (size_t)snprintf(out + used, cap - used,
                                     "%s{\"dev\":\"%s\",\"host\":\"%s\",\"port\":%d}",
                                     cnt ? "," : "", dv, hs, pt);
            cnt++;
            snprintf(seen[nseen].dev, sizeof seen[0].dev, "%s", dv);
            snprintf(seen[nseen].host, sizeof seen[0].host, "%s", hs);
            seen[nseen].port = (int)bv_int(it->vals[2], 0);
            nseen++;
        }
        bv_free(lo);
    }
    for (int i = 0; i < n && used < cap - 90; i++) {
        ok_bv *a = bv_new(3);
        bv_set(a, "id", bvs(g_dht.id, 20));
        bv_set(a, "target", bvss(target));
        ok_bv *r = dht_rpc(&g_dht, ps[i].host, ps[i].port, "sget", a, 2000, 0);
        bv_free(a);
        if (!r) continue;
        ok_bv *items = bv_get(r, "signals");
        for (int j = 0; items && items->t == 2 && j < items->cnt && used < cap - 90; j++) {
            ok_bv *it = items->vals[j];
            if (it->t != 2 || it->cnt < 3) continue;
            const char *dv = bv_str(it->vals[0]);
            const char *hs = bv_str(it->vals[1]);
            int pt = (int)bv_int(it->vals[2], 0);
            if (!dv || !hs) continue;
            int dup = 0;
            for (int k = 0; k < nseen; k++)
                if (!strcmp(seen[k].dev, dv) && !strcmp(seen[k].host, hs) && seen[k].port == pt) { dup = 1; break; }
            if (dup) continue;
            if (nseen < 64) {
                snprintf(seen[nseen].dev, sizeof seen[0].dev, "%s", dv);
                snprintf(seen[nseen].host, sizeof seen[0].host, "%s", hs);
                seen[nseen].port = pt;
                nseen++;
            }
            used += (size_t)snprintf(out + used, cap - used,
                                     "%s{\"dev\":\"%s\",\"host\":\"%s\",\"port\":%d}",
                                     cnt ? "," : "", dv, hs, pt);
            cnt++;
        }
        bv_free(r);
    }
    snprintf(out + used, cap - used, "]");
    return cnt;
}

int ok_dht_attach(const char *dev, const char *host, int port, const char *peer_host,
                  int peer_port) {
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    bv_set(a, "dev", bvss(dev));
    bv_set(a, "host", bvss(host));
    bv_set(a, "port", bvi(port));
    ok_bv *r = dht_rpc(&g_dht, peer_host, peer_port, "attach", a, 2000, 0);
    bv_free(a);
    int ok = 0;
    if (r) {
        ok = (int)bv_int(bv_get(r, "ok"), 0);
        bv_free(r);
    }
    return ok;
}

/* 小流量转发：把一片数据推给目标设备（经 DHT 节点） */
int ok_dht_xfer(const char *from_dev, const char *to_dev, const uint8_t *payload, size_t n,
                int seq, const char *peer_host, int peer_port) {
    ok_bv *a = bv_new(3);
    bv_set(a, "id", bvs(g_dht.id, 20));
    bv_set(a, "dev", bvss(from_dev));
    bv_set(a, "to", bvss(to_dev));
    bv_set(a, "payload", bvs(payload, n));
    bv_set(a, "seq", bvi(seq));
    ok_bv *r = dht_rpc(&g_dht, peer_host, peer_port, "xfer", a, 2000, 0);
    bv_free(a);
    int ok = 0;
    if (r) {
        ok = (int)bv_int(bv_get(r, "ok"), 0);
        bv_free(r);
    }
    return ok;
}

/* 取本节点收到的分片：返回 0 成功，输出 payload 与 seq */
int ok_dht_inbox_pop(const char *dev, uint8_t **payload, size_t *n, int *seq) {
    int ok = -1;
    pthread_mutex_lock(&g_dht.mlock);
    ok_queue *q = queue_for(&g_dht, dev, 0);
    if (q && q->cnt > 0) {
        *payload = q->p[0];
        *n = q->n[0];
        *seq = q->seq[0];
        for (int i = 0; i + 1 < q->cnt; i++) {
            q->p[i] = q->p[i + 1];
            q->n[i] = q->n[i + 1];
            q->seq[i] = q->seq[i + 1];
        }
        q->cnt--;
        ok = 0;
    }
    pthread_mutex_unlock(&g_dht.mlock);
    return ok;
}

/* 本地状态文件 */
static void state_path(char *out, size_t cap) {
    const char *v = getenv("OKRP_VAR");
    if (v && v[0]) { snprintf(out, cap, "%s/dht-state.bin", v); return; }
    snprintf(out, cap, "%s/.okrp/dht-state.bin", getenv("HOME") ? getenv("HOME") : "/tmp");
}

int ok_dht_save_state(void) {
    char path[256];
    state_path(path, sizeof path);
    ok_dht_peer tmp[2048];
    int n = tbl_all(&g_dht.tbl, tmp, 2048);
    if (n > 400) n = 400;
    ok_buf b;
    buf_init(&b);
    buf_puts(&b, "OKRPDHT1");
    { uint8_t nn = (uint8_t)n; buf_add(&b, &nn, 1); }
    for (int i = 0; i < n; i++) {
        buf_add(&b, tmp[i].id, 20);
        uint8_t pl = (uint8_t)strlen(tmp[i].host);
        buf_add(&b, &pl, 1);
        buf_add(&b, tmp[i].host, pl);
        uint16_t pt = (uint16_t)tmp[i].port;
        buf_add(&b, &pt, 2);
    }
    char dir[256];
    snprintf(dir, sizeof dir, "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = 0; mkdir(dir, 0755); }
    FILE *f = fopen(path, "wb");
    int ok = 0;
    if (f) {
        fwrite(b.p, 1, b.n, f);
        fclose(f);
        ok = 1;
    }
    buf_free(&b);
    return ok;
}

int ok_dht_load_state(int *loaded) {
    char path[256];
    state_path(path, sizeof path);
    FILE *f = fopen(path, "rb");
    if (loaded) *loaded = 0;
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 10) { fclose(f); return -1; }
    uint8_t *buf = malloc((size_t)sz);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return -1; }
    fclose(f);
    if (memcmp(buf, "OKRPDHT1", 8) != 0) { free(buf); return -1; }
    int n = buf[8];
    size_t pos = 9;
    int cnt = 0;
    for (int i = 0; i < n && pos + 21 <= (size_t)sz; i++) {
        uint8_t id[20], hl;
        memcpy(id, buf + pos, 20);
        pos += 20;
        hl = buf[pos++];
        if (pos + hl + 2 > (size_t)sz) break;
        char host[64];
        memcpy(host, buf + pos, hl);
        host[hl] = 0;
        pos += hl;
        uint16_t pt;
        memcpy(&pt, buf + pos, 2);
        pos += 2;
        tbl_add(&g_dht.tbl, id, host, pt);
        cnt++;
    }
    free(buf);
    if (loaded) *loaded = cnt;
    return 0;
}

/* 取回对端上报的内网地址：记录里 addrs 的每项是 `网卡:地址` 文本，
   顺带把 record 的 port（对端隧道口）返回。验签 + uid 比对，防伪造。 */
int ok_dht_fetch_lan(const char *dev, char out[][64], int max, int *port)
{
    if (port) *port = 0;
    char vals[16384] = "";
    int nc = ok_dht_lookup(dev, vals, sizeof vals);
    if (nc <= 0) return 0;
    int n = 0;
    char *p = vals;
    while (*p && n < max) {
        char *q = strchr(p, '"');
        if (!q) break;
        char *e = strchr(q + 1, '"');
        if (!e) break;
        size_t bl = (size_t)(e - q - 1);
        *e = 0;
        uint8_t raw[8192];
        ssize_t rn = ok_b64_decode(q + 1, bl, raw);
        p = e + 1;
        if (rn <= 0) continue;
        size_t pos = 0;
        ok_bv *rec = NULL;
        if (bv_dec(raw, (size_t)rn, &pos, &rec) != 0 || !rec) continue;
        char why[128] = "";
        int bad = verify_record(rec, why, sizeof why);
        if (!bad) {
            ok_bv *pubb = bv_get(rec, "pub");
            uint8_t pub[32];
            char uid[64] = "";
            if (pubb && pubb->t == 1 && ok_b64_decode((const char *)pubb->s, pubb->n, pub) == 32 &&
                ok_uid_from_pub(pub, uid, sizeof uid) == 0 && strcmp(uid, dev)) bad = 1;
        }
        if (!bad) {
            ok_bv *la = bv_get(rec, "addrs");
            ok_bv *pt = bv_get(rec, "port");
            if (port && !*port && pt) *port = (int)bv_int(pt, 0);
            if (la && la->t == 2)
                for (int i = 0; i < la->cnt && n < max; i++) {
                    if (la->vals[i]->t != 1) continue;
                    const char *a = (const char *)la->vals[i]->s;
                    const char *c = strchr(a, ':');
                    if (c) a = c + 1;              /* 去掉网卡前缀 */
                    if (!a[0] || !strncmp(a, "127.", 4) || !strcmp(a, "::1")) continue;
                    snprintf(out[n], 64, "%s", a);
                    n++;
                }
        }
        bv_free(rec);
    }
    return n;
}
