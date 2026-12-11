/* src/client.c —— okrp_client.py 的 C 版（能力等价精简实现）
 *
 * 作用：本地监听一个端口，把进来的连接用 T_STREAM 多路复用转发到对端
 * （对端由 server.c / okrp_server.py 承接，再连到真正的后端端口）。
 *
 * 与 Python 版的差别：不做 vhost SNI 分派、反向隧道、HTTP 代理（这些各自有
 * 独立命令：proxy.start / vhost.*），也不做打洞（hp.* / tstun.* 单独验证）。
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

static struct {
    int running, stop;
    int lsock, lport;
    char bhost[64];
    int bport;
    int sid;
    pthread_t th;
    pthread_mutex_t lk;
    int conns;
    int64_t bytes;
    int connected, encrypted, mux_ok;
    char mhost[64];             /* 服务端地址，断链重连用 */
    int msport;
    pthread_t wd;
    int wdrun;
} C;

/* 活跃本地连接 fd：重连前要能把阻塞在 read 上的上行线程打断 */
static int g_act[64];
static pthread_mutex_t g_actlk = PTHREAD_MUTEX_INITIALIZER;

/* 同一时刻只允许一处发起重连 */
static pthread_mutex_t g_recon = PTHREAD_MUTEX_INITIALIZER;

static void act_add(int fd)
{
    pthread_mutex_lock(&g_actlk);
    for (int i = 0; i < 64; i++) if (g_act[i] == 0) { g_act[i] = fd; break; }
    pthread_mutex_unlock(&g_actlk);
}

static void act_del(int fd)
{
    pthread_mutex_lock(&g_actlk);
    for (int i = 0; i < 64; i++) if (g_act[i] == fd) g_act[i] = 0;
    pthread_mutex_unlock(&g_actlk);
}

static void act_shutdown_all(void)
{
    pthread_mutex_lock(&g_actlk);
    for (int i = 0; i < 64; i++) if (g_act[i] > 0) shutdown(g_act[i], SHUT_RDWR);
    pthread_mutex_unlock(&g_actlk);
}

static long mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* 链路断开时就地重建一条 mux 链路；监听端口不动，新连接照常进来。
   force=1 表示"已判定卡死"：此时 G.connected 还挂着旧链路，必须强制重建。 */
static int cli_reconnect(int force)
{
    int rc;
    pthread_mutex_lock(&g_recon);
    if (!force) {
        int c = 0, e = 0, m = 0, s = 0;
        ok_mux_status(&c, &e, &m, &s, NULL, 0);
        if (c) { pthread_mutex_unlock(&g_recon); return 0; }   /* 别人已经接上了 */
    }
    ok_log("warn", force ? "链路卡死，强制重建 %s:%d" : "链路已断，重连 %s:%d", C.mhost, C.msport);
    act_shutdown_all();
    C.stop = 1;                       /* 让已有的流线程先退 */
    usleep(700000);
    ok_mux_disconnect();
    char fp[64] = "";
    int cry = 0, mx = 0;
    rc = ok_mux_connect(C.mhost, C.msport, "", fp, sizeof fp, &cry, &mx);
    C.stop = 0;
    if (rc == 0) {
        ok_log("info", "链路重连成功 %s:%d（加密=%d 多路=%d 指纹=%s）", C.mhost, C.msport, cry, mx, fp);
        C.connected = 1;
        return 0;
    }
    ok_log("warn", "链路重连失败 %s:%d", C.mhost, C.msport);
    C.connected = 0;
    pthread_mutex_unlock(&g_recon);
    return -1;
}

typedef struct { int sid; int fd; } cli_flow_t;

/* 每次 start 换一段 sid 基址，避免 mux 表里上一轮残留的同号流打架 */
static int g_sid_next = 1000;

static void *flow_up(void *p)
{
    cli_flow_t *f = p;
    uint8_t *buf = malloc(16384);
    while (buf && !C.stop) {
        ssize_t r = read(f->fd, buf, 16384);
        if (r <= 0) break;
        if (ok_mux_stream_send(f->sid, buf, (size_t)r) != 0) break;
        pthread_mutex_lock(&C.lk);
        C.bytes += r;
        pthread_mutex_unlock(&C.lk);
    }
    free(buf);
    act_del(f->fd);
    ok_mux_stream_close(f->sid);
    shutdown(f->fd, SHUT_RDWR);
    return NULL;
}

static void *flow_down(void *p)
{
    cli_flow_t *f = p;
    uint8_t *buf = malloc(16384);
    while (buf && !C.stop) {
        ssize_t r = ok_mux_stream_recv(f->sid, 300, buf, 16384);
        if (r < 0) break;
        if (r == 0) continue;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(f->fd, buf + off, (size_t)r - off);
            if (w <= 0) { off = (size_t)r; break; }
            off += (size_t)w;
        }
        pthread_mutex_lock(&C.lk);
        C.bytes += r;
        pthread_mutex_unlock(&C.lk);
    }
    free(buf);
    act_del(f->fd);
    shutdown(f->fd, SHUT_RDWR);
    return NULL;
}

/* 链路看门狗：发心跳、发现链路卡死就重连 */
static void *cli_watchdog(void *arg)
{
    (void)arg;
    int poke = 0, backoff = 0;
    while (C.running) {
        usleep(1000000);
        if (!C.running) break;
        int c = 0, e = 0, m = 0, s = 0;
        ok_mux_status(&c, &e, &m, &s, NULL, 0);
        if (!c) {
            if (backoff > 0) { backoff--; continue; }   /* 重连失败后退避 5 秒再试 */
            if (cli_reconnect(0) != 0) backoff = 5;
            poke = 0;
            continue;
        }
        backoff = 0;
        long now = mono_ms(), last = ok_mux_last_rx();
        long quiet = now - last;
        if (quiet > 8000) {
            if (poke++ >= 2) {
                ok_log("warn", "链路 %ld 秒收不到任何帧，判定卡死，主动重连", quiet / 1000);
                if (cli_reconnect(1) != 0) backoff = 5;
                poke = 0;
            } else {
                ok_mux_ping();
            }
        } else if (quiet > 4000) {
            ok_mux_ping();          /* 空闲保活，服务端回 PONG 就刷新 last_rx */
            poke = 0;
        } else {
            poke = 0;
        }
    }
    return NULL;
}

static void *cli_accept(void *arg)
{
    (void)arg;
    while (C.running) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        int cfd = accept(C.lsock, (struct sockaddr *)&fa, &fl);
        if (cfd < 0) {
            if (!C.running) break;
            usleep(20000);
            continue;
        }
        /* 链路断了就不再接受新连接（对应 Python 隧道挂掉时的行为） */
        int conn = 0, enc = 0, mux = 0, single = 0;
        ok_mux_status(&conn, &enc, &mux, &single, NULL, 0);
        if (!conn) {
            /* 链路断了就地重连一次；连上就把这条连接正常服务掉 */
            if (cli_reconnect(0) == 0) ok_mux_status(&conn, &enc, &mux, &single, NULL, 0);
        }
        if (!conn) {
            ok_log("warn", "客户端链路已断，拒掉新连接（监听保留）");
            C.connected = 0;
            close(cfd);
            usleep(20000);
            continue;
        }
        pthread_mutex_lock(&C.lk);
        int sid = C.sid++;
        C.conns++;
        pthread_mutex_unlock(&C.lk);
        act_add(cfd);
        if (ok_mux_stream_open_host(sid, C.bhost, C.bport) != 0) {
            close(cfd);
            continue;
        }
        /* 等 OPEN_OK（最多 2 秒） */
        int ok = 0;
        for (int i = 0; i < 40; i++) {
            int st = ok_mux_stream_state(sid);
            if (st == 1) { ok = 1; break; }
            if (st < 0) break;
            usleep(50000);
        }
        if (!ok) {
            ok_mux_stream_close(sid);
            close(cfd);
            continue;
        }
        cli_flow_t *f1 = malloc(sizeof *f1), *f2 = malloc(sizeof *f2);
        f1->sid = sid; f1->fd = cfd;
        f2->sid = sid; f2->fd = cfd;
        pthread_t t1, t2;
        pthread_create(&t1, NULL, flow_up, f1);
        pthread_create(&t2, NULL, flow_down, f2);
        pthread_detach(t1);
        pthread_detach(t2);
    }
    return NULL;
}

int ok_cli_start(const char *host, int sport, const char *link_name, int lport,
                 const char *bhost, int bport, const char *expect_fp)
{
    if (C.running) return -1;
    memset(&C, 0, sizeof C);
    pthread_mutex_init(&C.lk, NULL);
    char fp[64] = "";
    int crypto = 0, mux = 0;
    if (ok_mux_connect(host, sport, expect_fp, fp, sizeof fp, &crypto, &mux) != 0) {
        ok_log("warn", "客户端连 %s:%d 失败", host, sport);
        return -2;
    }
    snprintf(C.bhost, sizeof C.bhost, "%s", bhost && *bhost ? bhost : "127.0.0.1");
    snprintf(C.mhost, sizeof C.mhost, "%s", host);
    C.msport = sport;
    C.bport = bport;
    C.sid = g_sid_next;
    g_sid_next += 1000;
    if (g_sid_next > 0x7f000000) g_sid_next = 1000;
    C.connected = 1;

    C.lsock = socket(AF_INET, SOCK_STREAM, 0);
    if (C.lsock < 0) return -3;
    int one = 1;
    setsockopt(C.lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)lport);
    if (bind(C.lsock, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(C.lsock, 32) != 0) {
        ok_log("warn", "客户端本地监听 %d 失败 errno=%d", lport, errno);
        close(C.lsock);
        return -4;
    }
    C.lport = lport;
    C.running = 1;
    if (pthread_create(&C.th, NULL, cli_accept, NULL) != 0) {
        C.running = 0;
        close(C.lsock);
        return -5;
    }
    if (pthread_create(&C.wd, NULL, cli_watchdog, NULL) == 0) C.wdrun = 1;
    ok_log("info", "客户端就绪 本地 127.0.0.1:%d → %s:%d（经 %s:%d，加密=%d 多路=%d 指纹=%s）",
           lport, C.bhost, bport, host, sport, crypto, mux, fp);
    (void)link_name;
    return 0;
}

void ok_cli_stop(void)
{
    if (!C.running) return;
    C.running = 0;
    C.stop = 1;
    act_shutdown_all();
    shutdown(C.lsock, SHUT_RDWR);
    close(C.lsock);
    pthread_join(C.th, NULL);
    if (C.wdrun) { pthread_join(C.wd, NULL); C.wdrun = 0; }
    usleep(200000);
    ok_mux_disconnect();
    pthread_mutex_destroy(&C.lk);
}

int ok_cli_active(void) { return C.running; }

void ok_cli_stat(int *lport, int *conns, int64_t *bytes, int *connected, int *enc, int *mux)
{
    pthread_mutex_lock(&C.lk);
    if (lport) *lport = C.lport;
    if (conns) *conns = C.conns;
    if (bytes) *bytes = C.bytes;
    pthread_mutex_unlock(&C.lk);
    int c = 0, e = 0, m = 0, s = 0;
    ok_mux_status(&c, &e, &m, &s, NULL, 0);
    if (connected) *connected = c;
    if (enc) *enc = e;
    if (mux) *mux = m;
}
