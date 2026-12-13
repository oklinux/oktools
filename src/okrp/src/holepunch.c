/* okrp holepunch：TCP 打洞真实链路验证（relay + 两个 NAT 后 peer）
 * 对应 Python 版 okrp_holepunch.py。 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define HP_CONNECT_TIMEOUT 8
#define HP_HOLE_TIMEOUT 8
#define HP_LOG_LINES 48

/* ---------------- 小工具 ---------------- */
static void set_rcv(int fd, int sec) {
    struct timeval tv;
    tv.tv_sec = sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}
static void reuse_addr(int fd) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
}
static void reuse_port(int fd) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
}
static long long hp_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int readline(int fd, int sec, char *out, size_t cap) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);   /* 非阻塞 connect 的 socket 要切回阻塞 */
    set_rcv(fd, sec);
    size_t n = 0;
    out[0] = 0;
    while (n + 1 < cap) {
        char c;
        ssize_t r = recv(fd, &c, 1, 0);
        if (r <= 0) return -1;
        if (c == '\n') {
            out[n] = 0;
            /* 去掉尾部空白 */
            while (n > 0 && (out[n - 1] == '\r' || out[n - 1] == ' ')) out[--n] = 0;
            return (int)n;
        }
        out[n++] = c;
    }
    out[n] = 0;
    return (int)n;
}

static int sendline(int fd, const char *s) {
    size_t n = strlen(s);
    char *buf = malloc(n + 2);
    memcpy(buf, s, n);
    buf[n] = '\n';
    ssize_t r = send(fd, buf, n + 1, 0);
    free(buf);
    return r > 0 ? 0 : -1;
}

/* ---------------- relay ---------------- */
typedef struct {
    char id[32];
    int fd;
    char host[64];
    int port;
} hp_peer_ent;

static struct {
    int running;
    volatile int stop;
    int port, probe_port;
    int sigfd, probefd;
    hp_peer_ent peers[8];
    int npeers;
    char order[8][32];
    int norder;
    pthread_mutex_t lock;
    char log[HP_LOG_LINES][200];
    int logn, loghead;
    int done_ok, done_fail;
} g_hp;

static void hp_log(const char *fmt, ...) {
    char *line = malloc(220);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, 200, fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&g_hp.lock);
    snprintf(g_hp.log[g_hp.loghead], sizeof g_hp.log[0], "%s", line);
    g_hp.loghead = (g_hp.loghead + 1) % HP_LOG_LINES;
    if (g_hp.logn < HP_LOG_LINES) g_hp.logn++;
    pthread_mutex_unlock(&g_hp.lock);
    ok_log("info", "hp: %s", line);
    free(line);
}

typedef struct {
    int fd;
    char host[64];
    int port;
} hp_conn;

static void *hp_handle(void *arg);

static void *hp_probe_loop(void *arg) {
    (void)arg;
    while (!g_hp.stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        int c = accept(g_hp.probefd, (struct sockaddr *)&from, &fl);
        if (c < 0) {
            if (g_hp.stop) break;
            usleep(20000);
            continue;
        }
        char host[64];
        inet_ntop(AF_INET, &from.sin_addr, host, sizeof host);
        char line[128];
        snprintf(line, sizeof line, "PROBE %s %d", host, ntohs(from.sin_port));
        sendline(c, line);
        usleep(300000);
        close(c);
    }
    return NULL;
}

static void *hp_sig_loop(void *arg) {
    (void)arg;
    while (!g_hp.stop) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        int c = accept(g_hp.sigfd, (struct sockaddr *)&from, &fl);
        if (c < 0) {
            if (g_hp.stop) break;
            usleep(20000);
            continue;
        }
        hp_conn *hc = calloc(1, sizeof *hc);
        hc->fd = c;
        inet_ntop(AF_INET, &from.sin_addr, hc->host, sizeof hc->host);
        hc->port = ntohs(from.sin_port);
        pthread_t th;
        if (pthread_create(&th, NULL, hp_handle, hc) == 0) pthread_detach(th);
        else free(hc);
    }
    return NULL;
}

static void *hp_handle(void *arg) {
    hp_conn *hc = arg;
    char line[256];
    if (readline(hc->fd, 15, line, sizeof line) < 0) { close(hc->fd); free(hc); return NULL; }
    char cmd[32], pid[32];
    pid[0] = 0;
    sscanf(line, "%31s %31s", cmd, pid);
    if (strcmp(cmd, "HELLO") || !pid[0]) { close(hc->fd); free(hc); return NULL; }
    char my[128];
    snprintf(my, sizeof my, "MY %s %d", hc->host, hc->port);
    sendline(hc->fd, my);

    pthread_mutex_lock(&g_hp.lock);
    int slot = -1;
    for (int i = 0; i < g_hp.npeers; i++) if (!strcmp(g_hp.peers[i].id, pid)) { slot = i; break; }
    if (slot < 0 && g_hp.npeers < 8) {
        slot = g_hp.npeers++;
        snprintf(g_hp.peers[slot].id, sizeof g_hp.peers[0].id, "%s", pid);
        g_hp.peers[slot].fd = hc->fd;
        snprintf(g_hp.peers[slot].host, sizeof g_hp.peers[0].host, "%s", hc->host);
        g_hp.peers[slot].port = hc->port;
    }
    int first = 0, second = 0;
    if (slot >= 0) {
        first = 0;
        second = 1;
        if (g_hp.norder < 8) {
            int seen = 0;
            for (int i = 0; i < g_hp.norder; i++) if (!strcmp(g_hp.order[i], pid)) seen = 1;
            if (!seen) snprintf(g_hp.order[g_hp.norder++], sizeof g_hp.order[0], "%s", pid);
        }
    }
    pthread_mutex_unlock(&g_hp.lock);
    hp_log("[%s] 接入 %s:%d", pid, hc->host, hc->port);

    if (second && g_hp.norder >= 2) {
        pthread_mutex_lock(&g_hp.lock);
        hp_peer_ent a = { 0 }, b = { 0 };
        for (int i = 0; i < g_hp.npeers; i++) {
            if (!strcmp(g_hp.peers[i].id, g_hp.order[0])) a = g_hp.peers[i];
            if (!strcmp(g_hp.peers[i].id, g_hp.order[1])) b = g_hp.peers[i];
        }
        pthread_mutex_unlock(&g_hp.lock);
        if (a.fd > 0 && b.fd > 0) {
            char l1[160], l2[160];
            snprintf(l1, sizeof l1, "PEER %s %d", b.host, b.port);
            snprintf(l2, sizeof l2, "PEER %s %d", a.host, a.port);
            sendline(a.fd, l1);
            sendline(b.fd, l2);
            hp_log("已交换映射: %s=%s:%d %s=%s:%d", a.id, a.host, a.port, b.id, b.host, b.port);
        }
    }
    (void)first;

    /* 等结果 */
    for (;;) {
        if (readline(hc->fd, 120, line, sizeof line) < 0) break;
        if (!line[0]) break;
        hp_log("[%s] %s", pid, line);
        pthread_mutex_lock(&g_hp.lock);
        if (!strncmp(line, "DONE ok", 7)) g_hp.done_ok++;
        else if (!strncmp(line, "DONE", 4)) g_hp.done_fail++;
        pthread_mutex_unlock(&g_hp.lock);
        if (!strncmp(line, "DONE", 4)) break;
    }
    close(hc->fd);
    pthread_mutex_lock(&g_hp.lock);
    for (int i = 0; i < g_hp.npeers; i++) {
        if (g_hp.peers[i].fd == hc->fd) {
            int k = 0;
            for (int j = 0; j < g_hp.norder; j++)
                if (strcmp(g_hp.order[j], g_hp.peers[i].id)) snprintf(g_hp.order[k++], sizeof g_hp.order[0], "%s", g_hp.order[j]);
            g_hp.norder = k;
            for (int j = i; j + 1 < g_hp.npeers; j++) g_hp.peers[j] = g_hp.peers[j + 1];
            g_hp.npeers--;
            break;
        }
    }
    pthread_mutex_unlock(&g_hp.lock);
    free(hc);
    return NULL;
}

int ok_hp_relay_start(int port, int probe_port) {
    if (g_hp.running) return 0;
    memset(&g_hp, 0, sizeof g_hp);
    g_hp.port = port;
    g_hp.probe_port = probe_port;
    g_hp.sigfd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_hp.sigfd < 0) return -1;
    reuse_addr(g_hp.sigfd);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = 0;
    if (bind(g_hp.sigfd, (struct sockaddr *)&a, sizeof a) != 0) { close(g_hp.sigfd); return -2; }
    listen(g_hp.sigfd, 16);

    g_hp.probefd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_hp.probefd < 0) { close(g_hp.sigfd); return -1; }
    reuse_addr(g_hp.probefd);
    struct sockaddr_in pa;
    memset(&pa, 0, sizeof pa);
    pa.sin_family = AF_INET;
    pa.sin_port = htons((uint16_t)probe_port);
    if (bind(g_hp.probefd, (struct sockaddr *)&pa, sizeof pa) != 0) {
        close(g_hp.probefd); close(g_hp.sigfd); return -2;
    }
    listen(g_hp.probefd, 16);

    pthread_mutex_init(&g_hp.lock, NULL);
    g_hp.running = 1;
    pthread_t t1, t2;
    pthread_create(&t1, NULL, hp_sig_loop, NULL);
    pthread_detach(t1);
    pthread_create(&t2, NULL, hp_probe_loop, NULL);
    pthread_detach(t2);
    hp_log("relay 信令 %d / 探测 %d 就绪", port, probe_port);
    return 0;
}

void ok_hp_relay_stop(void) {
    if (!g_hp.running) return;
    g_hp.stop = 1;
    close(g_hp.sigfd);
    close(g_hp.probefd);
    g_hp.running = 0;
}

int ok_hp_relay_stat(char *last_log, size_t cap) {
    pthread_mutex_lock(&g_hp.lock);
    int n = g_hp.npeers, okc = g_hp.done_ok, failc = g_hp.done_fail;
    size_t used = 0;
    last_log[0] = 0;
    for (int i = 0; i < g_hp.logn && used < cap - 220; i++) {
        int idx = (g_hp.loghead - g_hp.logn + i + HP_LOG_LINES) % HP_LOG_LINES;
        used += (size_t)snprintf(last_log + used, cap - used, "%s\\n", g_hp.log[idx]);
    }
    pthread_mutex_unlock(&g_hp.lock);
    (void)okc; (void)failc;
    return n;
}

/* ---------------- peer ---------------- */
typedef struct {
    int running, done, rc;
    char id[32];
    char nat[16];
    char via[16];
    char peer_addr[64];
    char err[128];
    long long ms;
} hp_peer_state;

static hp_peer_state g_hpp;

static int hp_established(int s, int *err) {
    int e = 0;
    socklen_t l = sizeof e;
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l) != 0) { if (err) *err = -1; return 0; }
    if (e != 0) { if (err) *err = e; return 0; }
    struct sockaddr_in p;
    socklen_t pl = sizeof p;
    if (getpeername(s, (struct sockaddr *)&p, &pl) != 0) { if (err) *err = 0; return 0; }
    return 1;
}

static int hp_bind_connect(int lport, const char *host, int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    reuse_port(s);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)lport);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
        ok_log("info", "hp: 绑定本地 %d 失败 errno=%d %s", lport, errno, strerror(errno));
        close(s);
        return -1;
    }
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &to.sin_addr);
    connect(s, (struct sockaddr *)&to, sizeof to);
    return s;
}

typedef struct {
    char id[32], rh[64], ph[64];
    int rport, pport, lport;
} hp_job;

static void *hp_peer_main(void *arg) {
    hp_job *j = arg;
    hp_peer_state *st = &g_hpp;
    long long t0 = hp_ms();
    snprintf(st->id, sizeof st->id, "%s", j->id);
    snprintf(st->nat, sizeof st->nat, "unknown");

    /* 1. 信令连接，拿到自己的映射 */
    int p0 = socket(AF_INET, SOCK_STREAM, 0);
    reuse_port(p0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)j->lport);
    if (bind(p0, (struct sockaddr *)&a, sizeof a) != 0) {
        snprintf(st->err, sizeof st->err, "绑定本地 %d 失败: %s", j->lport, strerror(errno));
        st->rc = 2; goto out;
    }
    struct sockaddr_in rv;
    memset(&rv, 0, sizeof rv);
    rv.sin_family = AF_INET;
    rv.sin_port = htons((uint16_t)j->rport);
    inet_pton(AF_INET, j->rh, &rv.sin_addr);
    if (connect(p0, (struct sockaddr *)&rv, sizeof rv) != 0) {
        snprintf(st->err, sizeof st->err, "连 relay 失败: %s", strerror(errno));
        st->rc = 2; close(p0); goto out;
    }
    hp_log("[%s] 信令连接 %s:%d，本地端口 %d", j->id, j->rh, j->rport, j->lport);
    {
        char hello[128];
        snprintf(hello, sizeof hello, "HELLO %s %d", j->id, j->lport);
        sendline(p0, hello);
    }
    char line[256];
    if (readline(p0, 10, line, sizeof line) < 0 || strncmp(line, "MY ", 3)) {
        snprintf(st->err, sizeof st->err, "没拿到自己的映射: %s", line);
        st->rc = 2; close(p0); goto out;
    }
    char myip[64];
    int myport = 0;
    sscanf(line, "MY %63s %d", myip, &myport);
    hp_log("[%s] relay 看到的映射 %s:%d", j->id, myip, myport);

    /* 2. 同端口连探测端口，判断是否对称 NAT */
    {
        int p1 = hp_bind_connect(j->lport, j->ph, j->pport);
        if (p1 >= 0) {
            long long deadline = hp_ms() + HP_CONNECT_TIMEOUT * 1000;
            int ok = 0;
            int lasterr = 0;
            while (hp_ms() < deadline) {
                int err = 0;
                if (hp_established(p1, &err)) { ok = 1; break; }
                if (err) { lasterr = err; break; }
                usleep(50000);
            }
            if (ok) {
                if (readline(p1, 5, line, sizeof line) >= 0 && !strncmp(line, "PROBE ", 6)) {
                    char ph[64];
                    int pp = 0;
                    sscanf(line, "PROBE %63s %d", ph, &pp);
                    snprintf(st->nat, sizeof st->nat, "%s", pp == myport ? "cone" : "symmetric");
                    hp_log("[%s] 探测映射 %s:%d → NAT %s", j->id, ph, pp, st->nat);
                }
            } else {
                snprintf(st->err, sizeof st->err, "探测端口未连通（不影响打洞判定）");
            }
            close(p1);
        }
    }

    /* 3. 等对端映射 */
    if (readline(p0, 45, line, sizeof line) < 0 || strncmp(line, "PEER ", 5)) {
        snprintf(st->err, sizeof st->err, "没等到对端: %s", line);
        st->rc = 3; close(p0); goto out;
    }
    char phost[64];
    int pport = 0;
    sscanf(line, "PEER %63s %d", phost, &pport);
    snprintf(st->peer_addr, sizeof st->peer_addr, "%s:%d", phost, pport);
    hp_log("[%s] 对端映射 %s:%d，开始打洞（本地 %d）", j->id, phost, pport, j->lport);

    /* 4. 同时 listen + connect */
    int lst = socket(AF_INET, SOCK_STREAM, 0);
    reuse_port(lst);
    int lst_ok = 0;
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    la.sin_port = htons((uint16_t)j->lport);
    if (bind(lst, (struct sockaddr *)&la, sizeof la) == 0 && listen(lst, 4) == 0) lst_ok = 1;
    else snprintf(st->err, sizeof st->err, "listen 绑定 %d 失败", j->lport);

    int dial = hp_bind_connect(j->lport, phost, pport);

    int chosen = -1;
    char via[16] = "";
    long long deadline = hp_ms() + HP_HOLE_TIMEOUT * 1000;
    while (hp_ms() < deadline) {
        if (lst_ok) {
            struct timeval tv = { 0, 200000 };
            setsockopt(lst, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            struct sockaddr_in from;
            socklen_t fl = sizeof from;
            int c = accept(lst, (struct sockaddr *)&from, &fl);
            if (c >= 0) {
                char fh[64];
                inet_ntop(AF_INET, &from.sin_addr, fh, sizeof fh);
                hp_log("[%s] 入向 SYN 到达（来自 %s:%d），accept 成功", j->id, fh, ntohs(from.sin_port));
                chosen = c;
                snprintf(via, sizeof via, "accept");
                break;
            }
        }
        if (dial >= 0) {
            int err = 0;
            if (hp_established(dial, &err)) {
                hp_log("[%s] 出向 connect 转 ESTABLISHED，同时打开成立", j->id);
                chosen = dial;
                snprintf(via, sizeof via, "dial");
                break;
            }
        }
        usleep(50000);
    }
    if (chosen < 0) {
        snprintf(st->err, sizeof st->err, "%d 秒内既无入向 SYN 也不通（NAT %s）", HP_HOLE_TIMEOUT, st->nat);
        st->rc = 4;
        if (dial >= 0) close(dial);
        if (lst_ok) close(lst);
        close(p0);
        goto out;
    }
    /* 清掉另一条 */
    if (chosen != dial && dial >= 0) close(dial);
    if (lst_ok) close(lst);
    snprintf(st->via, sizeof st->via, "%s", via);

    /* 5. 双向确认 */
    {
        int fl = fcntl(chosen, F_GETFL, 0);
        fcntl(chosen, F_SETFL, fl & ~O_NONBLOCK);
        char ping[64];
        snprintf(ping, sizeof ping, "PING %s", j->id);
        sendline(chosen, ping);
        set_rcv(chosen, 5);
        if (readline(chosen, 5, line, sizeof line) >= 0 && !strncmp(line, "PING", 4)) {
            hp_log("[%s] 双向确认成功：收到 %s", j->id, line);
            char done[160];
            snprintf(done, sizeof done, "DONE ok nat=%s via=%s peer=%s", st->nat, st->via, st->peer_addr);
            sendline(p0, done);
            st->rc = 0;
        } else {
            char done[128];
            snprintf(done, sizeof done, "DONE half nat=%s", st->nat);
            sendline(p0, done);
            snprintf(st->err, sizeof st->err, "连接已建立但没收到对端数据");
            st->rc = 5;
        }
        close(chosen);
    }
    close(p0);

out:
    st->ms = hp_ms() - t0;
    st->done = 1;
    st->running = 0;
    free(j);
    return NULL;
}

int ok_hp_peer_start(const char *id, const char *rh, int rport, const char *ph, int pport, int lport) {
    if (g_hpp.running) return -1;
    memset(&g_hpp, 0, sizeof g_hpp);
    g_hpp.running = 1;
    hp_job *j = calloc(1, sizeof *j);
    snprintf(j->id, sizeof j->id, "%s", id);
    snprintf(j->rh, sizeof j->rh, "%s", rh);
    snprintf(j->ph, sizeof j->ph, "%s", ph);
    j->rport = rport;
    j->pport = pport;
    j->lport = lport;
    pthread_t th;
    if (pthread_create(&th, NULL, hp_peer_main, j) != 0) { free(j); g_hpp.running = 0; return -1; }
    pthread_detach(th);
    return 0;
}

int ok_hp_peer_state(char *out, size_t cap) {
    size_t used = 0;
    used += (size_t)snprintf(out + used, cap - used,
                             "{\"running\":%s,\"done\":%s,\"rc\":%d,\"nat\":\"%s\",\"via\":\"%s\",\"peer\":\"%s\",\"ms\":%lld,\"err\":\"%s\"}",
                             g_hpp.running ? "true" : "false", g_hpp.done ? "true" : "false",
                             g_hpp.rc, g_hpp.nat, g_hpp.via, g_hpp.peer_addr, g_hpp.ms, g_hpp.err);
    return g_hpp.done;
}
