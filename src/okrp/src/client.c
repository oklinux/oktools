/* src/client.c —— okrp_client.py 的 C 版（能力等价精简实现）
 *
 * 作用：本地监听一个端口，把进来的连接用 T_STREAM 多路复用转发到对端
 * （对端由 server.c / okrp_server.py 承接，再连到真正的后端端口）。
 *
 * 与 Python 版的差别：不做 vhost SNI 分派、反向隧道、HTTP 代理（这些各自有
 * 独立命令：proxy.start / vhost.*）；打洞只走 UDP，由本文件接入 udpstream。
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
    int lsock2, lport2;          /* 第二处监听：选定出口网卡的地址 */
    int tlsock, tlport;          /* [link] lport：接对端隧道连接的监听口 */
    int usock;                   /* 同 tlport 的 UDP 打洞口 */
    int active;                  /* 1 = 主动发起；0 = 只监听等对端连入 */
    char link_name[64];
    char bhost[64];
    int bport;
    int sid;
    pthread_t th, th2;
    pthread_mutex_t lk;
    int conns;
    int64_t bytes;
    int connected, encrypted, mux_ok;
    char mhost[64];             /* 服务端地址，断链重连用 */
    int msport;
    pthread_t wd;
    int wdrun;
    pthread_t ann_th;
    int ann_run;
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

static int cli_link_open(const char *host, int sport, const char *expect_fp,
                         char *fp, size_t cap, int *crypto, int *mux);

/* 链路断开时就地重建一条 mux 链路；监听端口不动，新连接照常进来。
   force=1 表示"已判定卡死"：此时 G.connected 还挂着旧链路，必须强制重建。 */
static int cli_reconnect(int force)
{
    int rc;
    pthread_mutex_lock(&g_recon);
    /* 公网侧只听不发：链路由对端连入，这里不做主动发起 */
    if (!C.active || !C.mhost[0] || C.msport <= 0) {
        ok_log("info", "只监听/未连上：链路等对端连入，不主动发起");
        pthread_mutex_unlock(&g_recon);
        return -1;
    }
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
    pthread_mutex_unlock(&g_recon);   /* 拨号可能耗时（直连+打洞），不持锁做 */
    char fp[64] = "";
    int cry = 0, mx = 0;
    rc = cli_link_open(C.mhost, C.msport, "", fp, sizeof fp, &cry, &mx);
    pthread_mutex_lock(&g_recon);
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

/* 建链：TCP 直连优先（公网侧、公网对公网本来就可达），直连全不通才进 UDP 打洞。
   顺序见方案第九节；打洞只用于两端都拿不到可达地址的情况。 */
static int cli_link_open(const char *host, int sport, const char *expect_fp,
                         char *fp, size_t cap, int *crypto, int *mux)
{
    if (ok_mux_connect(host, sport, expect_fp, fp, cap, crypto, mux) == 0) {
        ok_log("info", "链路经 TCP 直连建立 %s:%d", host, sport);
        return 0;
    }
    int ufd = ok_udp_punch_fd(0, host, sport, 2500);
    if (ufd > 0) {
        if (ok_mux_connect_udp(ufd, host, sport, expect_fp, fp, cap, crypto, mux) == 0) {
            ok_log("info", "TCP 直连不通，改用 UDP 打洞 %s:%d", host, sport);
            return 0;
        }
        close(ufd);
    }
    return -1;
}

/* 按本链路配置设定期望对端 uid：接受方握手后比对，连错隧道口的直接拒 */
static void cli_expect_peers(void)
{
    const char *dir = ok_ctl_keydir();
    if (!dir || !dir[0] || !C.link_name[0]) return;
    char p[700];
    ok_seed_t sd;
    snprintf(p, sizeof p, "%s/%s.okr", dir, C.link_name);
    if (ok_seed_load(p, &sd) != 0) {
        snprintf(p, sizeof p, "%s/%s.seed", dir, C.link_name);
        if (ok_seed_load(p, &sd) != 0) {
            snprintf(p, sizeof p, "%s/%s", dir, C.link_name);
            if (ok_seed_load(p, &sd) != 0) return;
        }
    }
    char ids[520] = "";
    size_t o = 0;
    for (int i = 0; i < sd.npeer && o < sizeof ids; i++)
        o += (size_t)snprintf(ids + o, sizeof ids - o, "%s%s", i ? "," : "", sd.peers[i]);
    if (ids[0]) ok_mux_expect_peers(ids);
}

/* 对端（服务端）主动连进 [link] lport：本端做接受方握手，接管为隧道。
   已有活隧道时拒第二条（哪条先通哪条生效）；旧隧道静默超阈值则替换。 */
static void *cli_tunnel_accept(void *arg)
{
    (void)arg;
    cli_expect_peers();
    while (C.running) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        int fd = accept(C.tlsock, (struct sockaddr *)&fa, &fl);
        if (fd < 0) {
            if (!C.running) break;
            usleep(20000);
            continue;
        }
        char ip[46];
        inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip);
        char peer[64];
        snprintf(peer, sizeof peer, "%s:%d", ip, ntohs(fa.sin_port));
        int c = 0, e = 0, m = 0, s = 0;
        ok_mux_reap();                  /* 先收掉读线程已退出的死隧道，别拿它拒新连接 */
        ok_mux_status(&c, &e, &m, &s, NULL, 0);
        if (c) {
            /* 现有隧道还活着才拒第二条；已静默超过看门狗阈值说明是死隧道
               （对端先断旧再拨新时旧 fd 可能还没被读线程判死），放行让
               ok_mux_accept_tcp 内部断开旧隧道接管新连接，避免抱着死隧道
               把对端的新连接拒掉、数据进黑洞。 */
            long idle = mono_ms() - ok_mux_last_rx();
            if (idle <= 8000) {
                ok_log("info", "已有隧道，拒绝第二条来自 %s", peer);
                close(fd);
                continue;
            }
            ok_log("info", "旧隧道静默 %ld 秒，替换为来自 %s 的新隧道", idle / 1000, peer);
        }
        struct timeval tv = { 8, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char fp[64] = "";
        int cry = 0, mx = 0;
        if (ok_mux_accept_tcp(fd, peer, fp, sizeof fp, &cry, &mx) != 0) {
            ok_log("warn", "接受对端隧道失败 %s", peer);
            close(fd);
            continue;
        }
        C.connected = 1;
        C.encrypted = cry;
        C.mux_ok = mx;
        snprintf(C.mhost, sizeof C.mhost, "%s", ip);
        ok_log("info", "对端隧道已接入 %s（加密=%d 多路=%d 指纹=%s）", peer, cry, mx, fp);
    }
    return NULL;
}

/* 同 tlport 的 UDP：对端打洞包一到就回、并把这条 socket 交给 udpstream */
static void *cli_tunnel_udp(void *arg)
{
    (void)arg;
    cli_expect_peers();
    uint8_t buf[512];
    while (C.running && C.usock >= 0) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        ssize_t n = recvfrom(C.usock, buf, sizeof buf, 0, (struct sockaddr *)&fa, &fl);
        if (n < 5) { usleep(10000); continue; }
        if (memcmp(buf, "OKRP", 4) != 0 || buf[4] != U_PUNCH) continue;
        char ip[46];
        inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip);
        int port = ntohs(fa.sin_port);
        sendto(C.usock, buf, (size_t)n, 0, (struct sockaddr *)&fa, fl);
        int c = 0, e = 0, m = 0, s = 0;
        ok_mux_status(&c, &e, &m, &s, NULL, 0);
        if (c) continue;
        ok_log("info", "收到 UDP 打洞包 %s:%d，交给 udpstream", ip, port);
        int fd = C.usock;
        C.usock = -1;
        char fp[64] = "";
        int cry = 0, mx = 0;
        if (ok_mux_accept_udp(fd, ip, fp, sizeof fp, &cry, &mx) != 0) {
            ok_log("warn", "UDP 隧道接受失败 %s:%d", ip, port);
            close(fd);
            return NULL;
        }
        C.connected = 1;
        C.encrypted = cry;
        C.mux_ok = mx;
        ok_log("info", "UDP 打洞隧道已接入 %s:%d（加密=%d 多路=%d）", ip, port, cry, mx);
        return NULL;
    }
    return NULL;
}

/* 客户端自身 announce：用 uid 登记自己的 tlport。
   缺这条，服务端查不到客户端，反向发起和 UDP 打洞都做不了。 */
/* DHT 上报：把 <key_dir>/lan.list 的文本按 uid 存一条，TTL 15 分钟。
   tracker 只认公网地址，内网地址走这条通道给对端取。 */
static void cli_dht_publish(const char *uid, int port)
{
    static int opened = 0;
    if (!opened) {
        if (!ok_dht_active() && ok_dht_open(0, NULL) != 0) {
            ok_log("warn", "DHT 打不开，内网地址本轮不上报");
            return;
        }
        int n = 0;
        ok_dht_bootstrap("dht.transmissionbt.com", 6881, &n);
        ok_dht_bootstrap("router.bittorrent.com", 6881, &n);
        ok_dht_bootstrap("router.utorrent.com", 6881, &n);
        ok_log("info", "DHT 引导完成（应答 %d 个节点）", n);
        opened = 1;
    }
    static char ln[16][64];
    int nl = ok_lanlist_lines(ln, 16);
    if (nl <= 0) return;
    char addrs[16][64];
    char *ap[16];
    for (int i = 0; i < nl && i < 16; i++) {
        snprintf(addrs[i], sizeof addrs[i], "%s", ln[i]);
        ap[i] = addrs[i];
    }
    int st = 0, fa = 0;
    int rc = ok_dht_publish(uid, ap, nl, port, 900, &st, &fa);
    if (rc == 0)
        ok_log("info", "DHT 已上报内网地址 %d 条（存入 %d 节点，失败 %d）", nl, st, fa);
    else
        ok_log("warn", "DHT 上报未成 rc=%d（节点表未建起来，下轮再试）", rc);
}

static void *cli_announce(void *arg)
{
    (void)arg;
    char uid[64] = "";
    if (ok_uid(uid, sizeof uid) != 0 || !uid[0]) {
        ok_log("warn", "客户端 announce：拿不到 uid");
        return NULL;
    }
    /* 通告名字用本链路的 iid（两端同一条链路共用），不能用 uid：
       同一台机器多条链路 uid 相同，按 uid 通告会把几个隧道口混在一个 swarm 里，
       对端按 uid 解析会拿到别的链路的口。iid 缺失才回落 uid。 */
    char aname[64] = "";
    {
        const char *dir = ok_ctl_keydir();
        ok_seed_t sd;
        char pp[700];
        if (dir && dir[0] && C.link_name[0]) {
            snprintf(pp, sizeof pp, "%s/%s.okr", dir, C.link_name);
            if (ok_seed_load(pp, &sd) != 0) {
                snprintf(pp, sizeof pp, "%s/%s.seed", dir, C.link_name);
                if (ok_seed_load(pp, &sd) != 0) ok_seed_load(pp, &sd);
            }
            if (sd.iid[0]) snprintf(aname, sizeof aname, "%s", sd.iid);
        }
    }
    if (!aname[0]) snprintf(aname, sizeof aname, "%s", uid);
    uint8_t h[20];
    ok_tracker_hash(aname, h);
    char myip[64] = "";
    ok_netif_public_ip(myip, sizeof myip);
    while (C.ann_run) {
        int done = 0;
        for (int i = 0; i < ok_tracker_count() && C.ann_run; i++) {
            int tp = 0;
            const char *th = ok_tracker_default(i, &tp);
            if (!th) continue;
            ok_peer_t ps[8];
            /* 每个 tracker 都报：只报第一个成功的，别的 tracker 上就查不到本机 */
            if (ok_tracker_announce(th, tp, h, C.tlport, 3000, ps, 8, myip[0] ? myip : NULL) >= 0) {
                ok_log("info", "客户端已通告 tracker %s：名字=%s 隧道口=%d", th, aname, C.tlport);
                done++;
            }
        }
        if (!done) ok_log("warn", "客户端 announce 未成功（名字=%s 隧道口=%d）", aname, C.tlport);
        cli_dht_publish(aname, C.tlport);
        for (int i = 0; i < 300 && C.ann_run; i++) usleep(1000000);
    }
    return NULL;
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
/* 纯反向拨号 oneshot：没有入口、没有隧道监听口，只负责一条已建链路。
   它断链后必须退出，不能在原地永久重拨旧候选；父进程会按 iid 重解析。 */
static int cli_reverse_only(void)
{
    return C.active && C.lsock < 0 && C.tlsock < 0;
}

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
            if (cli_reverse_only()) {
                ok_log("info", "反向链路已断，退出后由守护进程重新解析候选");
                exit(0);
            }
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
                if (cli_reverse_only()) exit(0);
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
    int lfd = (int)(long)arg;
    while (C.running) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        int cfd = accept(lfd, (struct sockaddr *)&fa, &fl);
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
        for (int w = 0; !conn && w < 15; w++) {   /* 重连/对端重拨需要几秒，别立即拒 */
            usleep(200000);
            ok_mux_status(&conn, &enc, &mux, &single, NULL, 0);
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
        ok_log("info", "入口接入 sid=%d，开流到 %s:%d", sid, C.bhost, C.bport);
        if (ok_mux_stream_open_host(sid, C.bhost, C.bport) != 0) {
            ok_log("warn", "开流失败 sid=%d（链路未连或无空槽）", sid);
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
            ok_log("warn", "对端没回 OPEN_OK sid=%d state=%d", sid, ok_mux_stream_state(sid));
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

/* 建一个本地监听 fd：ip 为 NULL/空 就绑回环，否则绑该地址。失败返回 -1。 */
static int cli_listen_on(const char *ip, int cport)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)cport);
    if (ip && *ip) {
        if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }
    } else {
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 32) != 0) {
        ok_log("warn", "客户端本地监听 %s:%d 失败 errno=%d", ip && *ip ? ip : "127.0.0.1", cport, errno);
        close(fd);
        return -1;
    }
    return fd;
}

int ok_cli_start(const char *host, int sport, const char *link_name, int cport,
                 int tlport, const char *bhost, int bport, const char *expect_fp, int active)
{
    if (C.running) return -1;
    memset(&C, 0, sizeof C);
    C.lsock = C.lsock2 = C.tlsock = C.usock = -1;
    pthread_mutex_init(&C.lk, NULL);
    snprintf(C.link_name, sizeof C.link_name, "%s", link_name && *link_name ? link_name : "c");
    C.active = active;
    C.sid = g_sid_next;
    g_sid_next += 1000;
    if (g_sid_next > 0x7f000000) g_sid_next = 1000;

    char fp[64] = "";
    int crypto = 0, mux = 0;
    if (active && host && host[0] && sport > 0) {
        if (cli_link_open(host, sport, expect_fp, fp, sizeof fp, &crypto, &mux) != 0) {
            /* 发起失败不等于整条链路失败：监听口照起，等对端主动连入 */
            ok_log("warn", "客户端发起连 %s:%d 失败，先起监听等对端连入", host, sport);
        } else if (ok_mux_auth_begin() != 0) {
            /* 服务端发起时对方身份没在握手校验过：建链后立刻要求它自证 */
            ok_log("warn", "对方未通过连接后认证，断开 %s:%d", host, sport);
            ok_mux_disconnect();
        } else {
            snprintf(C.mhost, sizeof C.mhost, "%s", host);
            C.msport = sport;
            C.connected = 1;
            C.encrypted = crypto;
            C.mux_ok = mux;
        }
        /* 纯反向拨号没有本地入口可守：首拨失败必须返回失败，让父进程
           继续尝试下一个候选；父进程的周期补拨负责后续重试。 */
        if (!C.connected && cport <= 0) {
            ok_mux_disconnect();
            return -2;
        }
    }
    snprintf(C.bhost, sizeof C.bhost, "%s", bhost && *bhost ? bhost : "127.0.0.1");
    C.bport = bport;

    /* 1) 隧道监听口 [link] lport：TCP 与同口 UDP 都开，等对端连入或打洞 */
    if (tlport >= 0) {
        C.tlsock = socket(AF_INET, SOCK_STREAM, 0);
        if (C.tlsock >= 0) {
            int one = 1;
            setsockopt(C.tlsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in ta;
            memset(&ta, 0, sizeof ta);
            ta.sin_family = AF_INET;
            ta.sin_addr.s_addr = htonl(INADDR_ANY);
            ta.sin_port = htons((uint16_t)tlport);
            if (bind(C.tlsock, (struct sockaddr *)&ta, sizeof ta) != 0 || listen(C.tlsock, 32) != 0) {
                ok_log("warn", "隧道监听口 %d 失败 errno=%d", tlport, errno);
                close(C.tlsock);
                C.tlsock = -1;
            } else {
                struct sockaddr_in got;
                unsigned gl = sizeof got;
                if (getsockname(C.tlsock, (struct sockaddr *)&got, &gl) == 0)
                    C.tlport = ntohs(got.sin_port);
            }
        }
        C.usock = socket(AF_INET, SOCK_DGRAM, 0);
        if (C.usock >= 0) {
            int one = 1;
            setsockopt(C.usock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in ua;
            memset(&ua, 0, sizeof ua);
            ua.sin_family = AF_INET;
            ua.sin_addr.s_addr = htonl(INADDR_ANY);
            ua.sin_port = htons((uint16_t)C.tlport);
            if (bind(C.usock, (struct sockaddr *)&ua, sizeof ua) != 0) {
                close(C.usock);
                C.usock = -1;
            }
        }
    }

    /* 2) 本地用户入口 cport：默认两处监听——回环 + 本机选定出口网卡的地址。
          回环给自己/同机用，网卡地址给 LAN、VPC 内其它机器用；都不绑 INADDR_ANY。 */
    if (cport > 0) {
        C.lsock = cli_listen_on(NULL, cport);
        if (C.lsock < 0) return -4;
        C.lport = cport;
        char en[32] = "", eip[32] = "";
        if (ok_netif_egress(en, sizeof en, eip, sizeof eip) == 0 && eip[0] &&
            strcmp(eip, "127.0.0.1") != 0) {
            C.lsock2 = cli_listen_on(eip, cport);
            if (C.lsock2 >= 0) C.lport2 = cport;
        }
    }

    C.running = 1;
    if (C.lsock >= 0 && pthread_create(&C.th, NULL, cli_accept, (void *)(long)C.lsock) != 0) {
        C.running = 0;
        close(C.lsock);
        return -5;
    }
    if (C.lsock2 >= 0 && pthread_create(&C.th2, NULL, cli_accept, (void *)(long)C.lsock2) != 0) {
        close(C.lsock2);
        C.lsock2 = -1;
    }
    if (C.tlsock >= 0) {
        pthread_t tt;
        if (pthread_create(&tt, NULL, cli_tunnel_accept, NULL) == 0) pthread_detach(tt);
    }
    if (C.usock >= 0) {
        pthread_t ut;
        if (pthread_create(&ut, NULL, cli_tunnel_udp, NULL) == 0) pthread_detach(ut);
    }
    if (C.tlport > 0) {
        C.ann_run = 1;
        if (pthread_create(&C.ann_th, NULL, cli_announce, NULL) == 0) pthread_detach(C.ann_th);
        else C.ann_run = 0;
    }
    if (pthread_create(&C.wd, NULL, cli_watchdog, NULL) == 0) C.wdrun = 1;
    ok_log("info", "客户端就绪：入口 127.0.0.1:%d → %s:%d，隧道口 0.0.0.0:%d，发起=%d（加密=%d 多路=%d 指纹=%s）",
           cport, C.bhost, bport, C.tlport, C.active, crypto, mux, fp);
    return 0;
}

int ok_cli_tlport(void) { return C.tlport; }

void ok_cli_stop(void)
{
    if (!C.running) return;
    C.running = 0;
    C.stop = 1;
    C.ann_run = 0;
    act_shutdown_all();
    if (C.lsock2 >= 0) { shutdown(C.lsock2, SHUT_RDWR); close(C.lsock2); }
    if (C.lsock >= 0) { shutdown(C.lsock, SHUT_RDWR); close(C.lsock); }
    if (C.tlsock >= 0) { shutdown(C.tlsock, SHUT_RDWR); close(C.tlsock); C.tlsock = -1; }
    if (C.usock >= 0) { close(C.usock); C.usock = -1; }
    if (C.lsock >= 0) pthread_join(C.th, NULL);
    if (C.lsock2 >= 0) pthread_join(C.th2, NULL);
    C.lsock = C.lsock2 = -1;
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
