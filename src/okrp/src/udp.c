/* udp.c —— UDP 传输地基：STUN 发现、自动打洞、可靠流使用的数据帧
 *
 * 包格式与 okrp_udp.py 对齐：
 *   magic "OKRP" | type(1) | seq(4) | ack(4)   （13 字节）
 *   type: 1=PUNCH 2=DATA 3=ACK 4=FIN
 *
 * 打洞只走 UDP：固定本地 socket，向发现层给出的对端映射持续互发，
 * 收到有效回包后锁定实际来源四元组；内层 TCP 转发由 udpstream/mux 承载。
 */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define UHDR 13
#define UDP_PUNCH_WAIT     20    /* 收包切片，毫秒 */
#define UDP_PUNCH_GAP_US   5000  /* 同一端口上各 socket 之间的间隔 */
#define UDP_PUNCH_SOCKS    5     /* 主路径 + 4 条辅助路径，各自独立 NAT 映射 */
#define UDP_PUNCH_SPAN     128   /* 对端映射端口窗口 ±128 */

static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static long long udp_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int parse_host(const char *s, struct sockaddr_in *sa, uint16_t port)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    if (inet_pton(AF_INET, s, &sa->sin_addr) == 1) return 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(s, NULL, &hints, &res) != 0) return -1;
    sa->sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    return 0;
}

static int udp_connected_peer(int fd, struct sockaddr_in *peer)
{
    socklen_t sl = sizeof *peer;
    memset(peer, 0, sizeof *peer);
    return getpeername(fd, (struct sockaddr *)peer, &sl) == 0 &&
           peer->sin_family == AF_INET ? 0 : -1;
}

static void make_punch(uint8_t pkt[UHDR])
{
    memcpy(pkt, "OKRP", 4);
    pkt[4] = U_PUNCH;
    put32(pkt + 5, 0);
    put32(pkt + 9, 0);
}

/* 有效回包证明的真实来源才是后续 DATA/udpstream 应使用的地址。
   多发几个回包提高对端也收到响应的概率，再 connect 锁定四元组。 */
static int udp_lock_peer(int fd, const struct sockaddr_in *from)
{
    uint8_t pkt[UHDR];
    make_punch(pkt);
    for (int i = 0; i < 3; i++) {
        sendto(fd, pkt, sizeof pkt, 0, (const struct sockaddr *)from, sizeof *from);
        usleep(20000);
    }
    return connect(fd, (const struct sockaddr *)from, sizeof *from);
}

/* 建一条按端口收发的 UDP socket。出口先铆到本机选出的网卡（物理口/公网 ppp），
   铆不上就退到把 socket 绑在该卡的源地址上，避免多默认路由时打洞包走错出口。 */
int ok_udp_bind(int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int locked = ok_net_lock_fd(fd);
    char name[32] = "", ip[32] = "";
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (!locked && ok_netif_egress_public() &&
        ok_netif_egress(name, sizeof name, ip, sizeof ip) == 0 && ip[0])
        inet_pton(AF_INET, ip, &sa.sin_addr);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        /* 缓存里的地址已经失效（拨号断开、地址变了）：放开重来，交给系统路由 */
        memset(&sa.sin_addr, 0, sizeof sa.sin_addr);
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    }
    return fd;
}

/* 解析 STUN 应答里的 XOR-MAPPED-ADDRESS（0x0020）或 MAPPED-ADDRESS（0x0001） */
static int stun_parse(const uint8_t *p, size_t n, char *ip, size_t cap, uint16_t *port)
{
    if (n < 20 || p[0] != 0x01 || p[1] != 0x01) return -1;
    uint16_t alen = (uint16_t)((p[2] << 8) | p[3]);
    size_t off = 20;
    while (off + 4 <= 20 + alen && off + 4 <= n) {
        uint16_t t = (uint16_t)((p[off] << 8) | p[off + 1]);
        uint16_t l = (uint16_t)((p[off + 2] << 8) | p[off + 3]);
        const uint8_t *v = p + off + 4;
        if (off + 4 + l > n) break;
        if (t == 0x0020 && l >= 8) {
            uint16_t xport = (uint16_t)((v[2] << 8) | v[3]);
            *port = xport ^ 0x2112;
            uint32_t xip = ((uint32_t)v[4] << 24) | (v[5] << 16) | (v[6] << 8) | (v[7]);
            xip ^= 0x2112A442u;
            struct in_addr a;
            a.s_addr = htonl(xip);
            inet_ntop(AF_INET, &a, ip, (int)cap);
            return 0;
        }
        if (t == 0x0001 && l >= 8) {
            *port = (uint16_t)((v[2] << 8) | v[3]);
            struct in_addr a;
            memcpy(&a, v + 4, 4);
            inet_ntop(AF_INET, &a, ip, (int)cap);
            return 0;
        }
        off += 4 + ((l + 3) & ~3);
    }
    return -1;
}

/* STUN 发现：返回公网 ip:port；失败返回 -1 */
int ok_udp_stun(int fd, const char *server, int port, char *ip, size_t cap, uint16_t *outport)
{
    struct sockaddr_in peer;
    if (udp_connected_peer(fd, &peer) == 0) return -1;   /* 已锁定对端后不再做 STUN */
    struct sockaddr_in sa;
    if (parse_host(server, &sa, (uint16_t)port) != 0) return -1;

    uint8_t req[20];
    memset(req, 0, sizeof req);
    req[0] = 0x00; req[1] = 0x01;
    put32(req + 4, 0x2112A442u);
    for (int i = 8; i < 20; i++) req[i] = (uint8_t)(rand() & 0xff);

    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t buf[512];
    for (int attempt = 0; attempt < 4; attempt++) {
        if (sendto(fd, req, sizeof req, 0, (struct sockaddr *)&sa, sizeof sa) < 0) return -1;
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 20 || memcmp(buf + 8, req + 8, 12) != 0) continue;
        if (stun_parse(buf, (size_t)n, ip, cap, outport) == 0) return 0;
    }
    return -1;
}

/* 多路径探测：同一个对端候选，经若干本地 socket 各发一份。
   对称 NAT 下每条 socket 的映射互不相同，只要有一条被对端看见就能回包锁定；
   这是 GNB 里真正起作用的部分，帧、地址列表、签名仍用本工程自己的实现。 */
int ok_udp_punch_multi(int *fdp, const char *host, int port, int timeout_ms)
{
    struct sockaddr_in base;
    if (!fdp || parse_host(host, &base, (uint16_t)port) != 0 || port <= 0) return -1;

    int owned_main = 0;
    if (*fdp < 0) {
        *fdp = ok_udp_bind(0);
        if (*fdp < 0) return -1;
        owned_main = 1;
    }
    struct sockaddr_in peer;
    if (udp_connected_peer(*fdp, &peer) == 0) return 0;

    int fds[UDP_PUNCH_SOCKS], n = 0;
    fds[n++] = *fdp;
    for (int i = 1; i < UDP_PUNCH_SOCKS; i++) {
        int f = ok_udp_bind(0);
        if (f >= 0) fds[n++] = f;
    }

    /* 先打公告端口，再按 ±1、±2… 推进。对端若是对称 NAT，公告端口往往只
       对 STUN 服务器有效，真实映射落在相邻端口上；多条本地 socket 各自
       开一个映射，与端口窗口组合起来才有命中机会。 */
    int ports[1 + UDP_PUNCH_SPAN * 2], np = 0;
    ports[np++] = port;
    for (int d = 1; d <= UDP_PUNCH_SPAN; d++) {
        if (port + d <= 65535) ports[np++] = port + d;
        if (port - d > 0) ports[np++] = port - d;
    }

    uint8_t pkt[UHDR];
    make_punch(pkt);
    long long deadline = udp_ms() + timeout_ms;
    int hit = -1, pidx = 0;

    while (udp_ms() < deadline && hit < 0) {
        struct sockaddr_in to = base;
        to.sin_port = htons((uint16_t)ports[pidx]);
        pidx = (pidx + 1) % np;

        for (int i = 0; i < n && udp_ms() < deadline; i++) {
            sendto(fds[i], pkt, sizeof pkt, 0, (struct sockaddr *)&to, sizeof to);
            usleep(UDP_PUNCH_GAP_US);
        }

        struct pollfd pf[UDP_PUNCH_SOCKS];
        for (int i = 0; i < n; i++) { pf[i].fd = fds[i]; pf[i].events = POLLIN; pf[i].revents = 0; }
        if (poll(pf, (nfds_t)n, UDP_PUNCH_WAIT) <= 0) continue;

        for (int i = 0; i < n && hit < 0; i++) {
            if (!(pf[i].revents & (POLLIN | POLLERR))) continue;
            for (;;) {
                uint8_t buf[512];
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                ssize_t r = recvfrom(fds[i], buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                if (r < 0) break;
                if (r < UHDR || memcmp(buf, "OKRP", 4) != 0) continue;
                /* 扫描窗口内回包的源端口不一定等于刚打的端口，只校验源 IP。 */
                if (from.sin_addr.s_addr != base.sin_addr.s_addr) continue;
                int type = buf[4];
                if (type != U_PUNCH && type != U_DATA && type != U_ACK) continue;
                if (udp_lock_peer(fds[i], &from) == 0) { hit = i; break; }
            }
        }
    }

    if (hit < 0) {
        for (int i = 1; i < n; i++) close(fds[i]);
        return -1;
    }
    if (hit != 0) {
        if (owned_main) close(*fdp);
        *fdp = fds[hit];
    }
    for (int i = 1; i < n; i++) if (i != hit) close(fds[i]);

    /* 先锁住的一侧继续短时回包，否则对端还在扫描循环里收不到确认。 */
    for (int k = 0; k < 10; k++) { send(*fdp, pkt, sizeof pkt, 0); usleep(50000); }
    return 0;
}

int ok_udp_punch(int fd, const char *host, int port, int timeout_ms)
{
    int f = fd;
    return ok_udp_punch_multi(&f, host, port, timeout_ms);
}

/* 打洞并返回已锁定真实对端的 fd：外层 UDP，内层仍由上层做 TCP 转发。 */
int ok_udp_punch_fd(int lport, const char *host, int port, int timeout_ms)
{
    int fd = lport > 0 ? ok_udp_bind(lport) : -1;
    if (lport > 0 && fd < 0) return -1;
    if (ok_udp_punch_multi(&fd, host, port, timeout_ms) != 0) {
        if (fd >= 0) close(fd);
        return -2;
    }
    return fd;
}

int ok_udp_send_frame(int fd, const char *host, int port, int type, uint32_t seq, const uint8_t *data, size_t n)
{
    uint8_t *buf = malloc(UHDR + n);
    if (!buf) return -1;
    memcpy(buf, "OKRP", 4);
    buf[4] = (uint8_t)type;
    put32(buf + 5, seq);
    put32(buf + 9, 0);
    if (n) memcpy(buf + UHDR, data, n);

    /* 已打洞的 socket 必须发往实际回包地址，不能再用最初的预测端口。 */
    struct sockaddr_in peer;
    int rc;
    if (udp_connected_peer(fd, &peer) == 0) {
        rc = (int)send(fd, buf, UHDR + n, 0);
    } else {
        struct sockaddr_in sa;
        if (parse_host(host, &sa, (uint16_t)port) != 0) { free(buf); return -1; }
        rc = (int)sendto(fd, buf, UHDR + n, 0, (struct sockaddr *)&sa, sizeof sa);
    }
    free(buf);
    return rc;
}

/* 收一个帧，返回载荷长度；被动方收到 PUNCH/DATA 也会回包并锁定真实对端。 */
ssize_t ok_udp_recv_frame(int fd, int timeout_ms, int *type, uint32_t *seq, uint8_t *out, size_t cap)
{
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t buf[2048];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    if (n < UHDR || memcmp(buf, "OKRP", 4) != 0) return -1;
    int t = buf[4];
    if (t == U_PUNCH || t == U_DATA || t == U_ACK) {
        struct sockaddr_in peer;
        if (udp_connected_peer(fd, &peer) != 0) {
            udp_lock_peer(fd, &from);
        } else if (t == U_PUNCH) {
            uint8_t pkt[UHDR];
            make_punch(pkt);
            for (int i = 0; i < 3; i++) send(fd, pkt, sizeof pkt, 0);
        }
    }
    if (type) *type = t;
    if (seq) *seq = get32(buf + 5);
    size_t pl = (size_t)n - UHDR;
    if (pl > cap) pl = cap;
    memcpy(out, buf + UHDR, pl);
    return (ssize_t)pl;
}
