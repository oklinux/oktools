/* okrp symnat：用户态 UDP NAT 模拟器，用来量化锥形/对称 NAT 下的打洞成功率
 * 对应 Python 版 okrp_symnat.py。全部本机回环，不需要外网。 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define SN_HOST "127.0.0.1"
#define SN_MODE_CONE 0
#define SN_MODE_SYM 1

typedef struct udpnat udpnat;

typedef struct {
    int sp, dp;            /* 内网源端口（对称模式还看目标端口） */
    int pubfd, pubport;
    int allow[128];
    int nallow;
    udpnat *nat;
    pthread_t th;
    int started;
} natmap;

struct udpnat {
    char name[16];
    int mode;
    int infd;
    int iport;
    volatile int stop;
    natmap *maps;
    int nmaps;
    pthread_mutex_t lock;
    pthread_t th;
};

typedef struct {
    int fd, port, got;
    volatile int stop;
    udpnat *nat;
    pthread_t th;
} snpeer;

static long long msec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void set_timeout(int fd, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

/* ---------------- NAT 公网口回程 ---------------- */
static void *back_loop(void *arg) {
    natmap *m = arg;
    uint8_t buf[65536];
    while (!m->nat->stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(m->pubfd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) continue;
        if (from.sin_family != AF_INET) continue;
        int sport = ntohs(from.sin_port);
        int ok = 0;
        pthread_mutex_lock(&m->nat->lock);
        for (int i = 0; i < m->nallow; i++)
            if (m->allow[i] == sport) { ok = 1; break; }
        int sp = m->sp;
        pthread_mutex_unlock(&m->nat->lock);
        if (!ok) continue;               /* 内网没先访问过的来源一律丢 */
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons((uint16_t)sp);
        inet_pton(AF_INET, SN_HOST, &to.sin_addr);
        sendto(m->nat->infd, buf, (size_t)n, 0, (struct sockaddr *)&to, sizeof to);
    }
    return NULL;
}

/* 取/建映射：锥形按源端口，对称按源端口+目标端口 */
static natmap *public_for(udpnat *nat, int sp, int dp) {
    pthread_mutex_lock(&nat->lock);
    for (int i = 0; i < nat->nmaps; i++) {
        natmap *m = &nat->maps[i];
        int same = (m->sp == sp) && (nat->mode == SN_MODE_CONE || m->dp == dp);
        if (same) {
            int seen = 0;
            for (int k = 0; k < m->nallow; k++) if (m->allow[k] == dp) { seen = 1; break; }
            if (!seen && m->nallow < 128) m->allow[m->nallow++] = dp;
            pthread_mutex_unlock(&nat->lock);
            return m;
        }
    }
    if (nat->nmaps >= 256) { pthread_mutex_unlock(&nat->lock); return NULL; }
    natmap *m = &nat->maps[nat->nmaps++];
    memset(m, 0, sizeof *m);
    m->sp = sp;
    m->dp = dp;
    m->nat = nat;
    m->pubfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (m->pubfd >= 0) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = 0;
        inet_pton(AF_INET, SN_HOST, &a.sin_addr);
        bind(m->pubfd, (struct sockaddr *)&a, sizeof a);
        struct sockaddr_in got;
        socklen_t l = sizeof got;
        getsockname(m->pubfd, (struct sockaddr *)&got, &l);
        m->pubport = ntohs(got.sin_port);
        set_timeout(m->pubfd, 300);
        m->allow[m->nallow++] = dp;
        if (pthread_create(&m->th, NULL, back_loop, m) == 0) m->started = 1;
    }
    pthread_mutex_unlock(&nat->lock);
    return m;
}

static void *nat_loop(void *arg) {
    udpnat *nat = arg;
    uint8_t buf[65536];
    while (!nat->stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(nat->infd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) continue;
        if (n < 2) continue;
        int dp = (buf[0] << 8) | buf[1];
        int sp = ntohs(from.sin_port);
        natmap *m = public_for(nat, sp, dp);
        if (!m) continue;
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons((uint16_t)dp);
        inet_pton(AF_INET, SN_HOST, &to.sin_addr);
        sendto(m->pubfd, buf + 2, (size_t)(n - 2), 0, (struct sockaddr *)&to, sizeof to);
    }
    return NULL;
}

static int nat_open(udpnat *nat, const char *name, int mode) {
    memset(nat, 0, sizeof *nat);
    snprintf(nat->name, sizeof nat->name, "%s", name);
    nat->mode = mode;
    nat->infd = socket(AF_INET, SOCK_DGRAM, 0);
    if (nat->infd < 0) return -1;
    int one = 1;
    setsockopt(nat->infd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = 0;
    inet_pton(AF_INET, SN_HOST, &a.sin_addr);
    if (bind(nat->infd, (struct sockaddr *)&a, sizeof a) != 0) { close(nat->infd); return -1; }
    struct sockaddr_in got;
    socklen_t l = sizeof got;
    getsockname(nat->infd, (struct sockaddr *)&got, &l);
    nat->iport = ntohs(got.sin_port);
    set_timeout(nat->infd, 300);
    nat->maps = calloc(256, sizeof(natmap));
    pthread_mutex_init(&nat->lock, NULL);
    pthread_create(&nat->th, NULL, nat_loop, nat);
    return 0;
}

static void nat_close(udpnat *nat) {
    nat->stop = 1;
    close(nat->infd);
    pthread_join(nat->th, NULL);
    for (int i = 0; i < nat->nmaps; i++) {
        if (nat->maps[i].pubfd >= 0) close(nat->maps[i].pubfd);
        if (nat->maps[i].started) pthread_join(nat->maps[i].th, NULL);
    }
    free(nat->maps);
    pthread_mutex_destroy(&nat->lock);
}

/* ---------------- 内网主机 ---------------- */
static void *peer_loop(void *arg) {
    snpeer *p = arg;
    uint8_t buf[65536];
    while (!p->stop) {
        ssize_t n = recv(p->fd, buf, sizeof buf, 0);
        if (n <= 0) continue;
        p->got++;
    }
    return NULL;
}

static int peer_open(snpeer *p, udpnat *nat) {
    memset(p, 0, sizeof *p);
    p->nat = nat;
    p->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (p->fd < 0) return -1;
    int one = 1;
    setsockopt(p->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = 0;
    inet_pton(AF_INET, SN_HOST, &a.sin_addr);
    if (bind(p->fd, (struct sockaddr *)&a, sizeof a) != 0) { close(p->fd); return -1; }
    struct sockaddr_in got;
    socklen_t l = sizeof got;
    getsockname(p->fd, (struct sockaddr *)&got, &l);
    p->port = ntohs(got.sin_port);
    set_timeout(p->fd, 300);
    pthread_create(&p->th, NULL, peer_loop, p);
    return 0;
}

static void peer_close(snpeer *p) {
    p->stop = 1;
    close(p->fd);
    pthread_join(p->th, NULL);
}

static void peer_send(snpeer *p, int dport, const char *tag, int idx) {
    char body[32];
    snprintf(body, sizeof body, "%s%d", tag, idx);
    uint8_t buf[64];
    buf[0] = (uint8_t)(dport >> 8);
    buf[1] = (uint8_t)(dport & 0xff);
    size_t bn = strlen(body);
    memcpy(buf + 2, body, bn);
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)p->nat->iport);
    inet_pton(AF_INET, SN_HOST, &to.sin_addr);
    sendto(p->fd, buf, bn + 2, 0, (struct sockaddr *)&to, sizeof to);
}

/* ---------------- 一轮验证 ---------------- */
static int run_case(int mode, int rounds, char *detail, size_t detcap, double *elapsed) {
    int rv = socket(AF_INET, SOCK_DGRAM, 0);
    if (rv < 0) return -1;
    int one = 1;
    setsockopt(rv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = 0;
    inet_pton(AF_INET, SN_HOST, &a.sin_addr);
    bind(rv, (struct sockaddr *)&a, sizeof a);
    struct sockaddr_in got;
    socklen_t l = sizeof got;
    getsockname(rv, (struct sockaddr *)&got, &l);
    int rv_port = ntohs(got.sin_port);
    set_timeout(rv, 300);

    udpnat na, nb;
    snpeer pa, pb;
    if (nat_open(&na, "nat-a", mode) != 0 || nat_open(&nb, "nat-b", mode) != 0) return -1;
    if (peer_open(&pa, &na) != 0 || peer_open(&pb, &nb) != 0) return -1;

    long long t0 = msec();
    int ok = 0;
    detail[0] = 0;
    size_t du = 0;
    int shown = 0;

    for (int i = 0; i < rounds; i++) {
        pa.got = pb.got = 0;
        peer_send(&pa, rv_port, "a", i);
        peer_send(&pb, rv_port, "b", i);
        int pub_a = 0, pub_b = 0, ha = 0, hb = 0;
        long long deadline = msec() + 1000;
        while ((!ha || !hb) && msec() < deadline) {
            uint8_t b[128];
            struct sockaddr_in from;
            socklen_t fl = sizeof from;
            ssize_t n = recvfrom(rv, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
            if (n <= 0) break;
            int sport = ntohs(from.sin_port);
            if (b[0] == 'a') { pub_a = sport; ha = 1; }
            else if (b[0] == 'b') { pub_b = sport; hb = 1; }
        }
        if (!ha || !hb) {
            if (shown < 3) {
                du += (size_t)snprintf(detail + du, detcap - du, "%s[%d,\"rendezvous 未收到\"]", shown ? "," : "", i);
                shown++;
            }
            continue;
        }
        peer_send(&pa, pub_b, "hole-a", i);
        peer_send(&pb, pub_a, "hole-b", i);
        for (int k = 0; k < 3; k++) {
            usleep(50000);
            peer_send(&pa, pub_b, "retry-a", i);
            peer_send(&pb, pub_a, "retry-b", i);
        }
        usleep(200000);
        if (pa.got > 0 && pb.got > 0) ok++;
        else if (shown < 3) {
            du += (size_t)snprintf(detail + du, detcap - du, "%s[%d,\"A 收到 %d，B 收到 %d\"]",
                                   shown ? "," : "", i, pa.got, pb.got);
            shown++;
        }
    }
    if (elapsed) *elapsed = (double)(msec() - t0) / 1000.0;

    peer_close(&pa);
    peer_close(&pb);
    nat_close(&na);
    nat_close(&nb);
    close(rv);
    return ok;
}

/* 返回 {"cone":{...},"symmetric":{...}} 的片段；调用方拼整包 */
int ok_symnat_run(int rounds, const char *mode, char *out, size_t cap) {
    if (rounds <= 0) rounds = 10;
    int do_cone = 1, do_sym = 1;
    if (mode && !strcmp(mode, "cone")) do_sym = 0;
    else if (mode && !strcmp(mode, "symmetric")) do_cone = 0;
    size_t used = 0;
    int first = 1;
    used += (size_t)snprintf(out + used, cap - used, "{");
    if (do_cone) {
        char det[512] = "";
        double el = 0;
        int ok = run_case(SN_MODE_CONE, rounds, det, sizeof det, &el);
        used += (size_t)snprintf(out + used, cap - used,
                                 "\"cone\":{\"ok\":%d,\"total\":%d,\"secs\":%.1f,\"fail\":[%s]}",
                                 ok, rounds, el, det);
        first = 0;
    }
    if (do_sym) {
        char det[512] = "";
        double el = 0;
        int ok = run_case(SN_MODE_SYM, rounds, det, sizeof det, &el);
        used += (size_t)snprintf(out + used, cap - used,
                                 "%s\"symmetric\":{\"ok\":%d,\"total\":%d,\"secs\":%.1f,\"fail\":[%s]}",
                                 first ? "" : ",", ok, rounds, el, det);
    }
    snprintf(out + used, cap - used, "}");
    return 0;
}
