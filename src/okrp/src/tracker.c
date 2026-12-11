/* tracker.c —— BEP15 UDP tracker announce（对齐 okrp_tracker.py） */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <unistd.h>

#define BT_PROTO 0x41727101980ULL

static void put64(uint8_t *p, uint64_t v) { for (int i = 7; i >= 0; i--) { p[7 - i] = (uint8_t)(v >> (i * 8)); } }
static uint64_t get64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[i]; return v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static uint32_t now_rand(void)
{
    static int seeded = 0;
    if (!seeded) { srand((unsigned)time(NULL)); seeded = 1; }
    return (uint32_t)((rand() << 16) ^ rand());
}

static int resolve_ipv4(const char *host, int port, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa->sin_addr) == 1) return 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
    memcpy(sa, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    return 0;
}

/* 一个 UDP tracker 一次 announce；成功返回对端数，失败 -1 */
int ok_tracker_announce(const char *host, int port, const uint8_t info_hash[20],
                        int my_port, int timeout_ms, ok_peer_t *out, int max)
{
    struct sockaddr_in sa;
    if (resolve_ipv4(host, port, &sa) != 0) return -2;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    /* connect */
    uint32_t tid = (uint32_t)(now_rand() & 0x7fffffff);
    uint8_t pkt[128];
    put64(pkt, BT_PROTO);
    put32(pkt + 8, 0);
    put32(pkt + 12, tid);
    if (sendto(fd, pkt, 16, 0, (struct sockaddr *)&sa, sizeof sa) != 16) { close(fd); return -1; }
    uint8_t buf[4096];
    ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n < 16) { close(fd); return -1; }
    if (get32(buf) != 0 || get32(buf + 4) != tid) { close(fd); return -1; }
    uint64_t conn = get64(buf + 8);

    /* announce: started */
    uint8_t ap[128];
    size_t o = 0;
    put64(ap + o, conn); o += 8;
    put32(ap + o, 1); o += 4;
    uint32_t atid = (uint32_t)(now_rand() & 0x7fffffff);
    put32(ap + o, atid); o += 4;
    memcpy(ap + o, info_hash, 20); o += 20;
    /* peer_id -OK0001- 随机 12 */
    memcpy(ap + o, "-OK0001-", 8); o += 8;
    for (int i = 0; i < 12; i++) ap[o++] = (uint8_t)(now_rand() & 0xff);
    put64(ap + o, 0); o += 8;          /* downloaded */
    put64(ap + o, 0); o += 8;          /* left */
    put64(ap + o, 0); o += 8;          /* uploaded */
    put32(ap + o, 2); o += 4;          /* event=started */
    put32(ap + o, 0); o += 4;          /* ip */
    put32(ap + o, (uint32_t)(now_rand() & 0xffff)); o += 4;   /* key */
    put32(ap + o, (uint32_t)0xffffffff); o += 4;              /* num_want=-1 */
    uint8_t pb[2] = {(uint8_t)(my_port >> 8), (uint8_t)my_port};
    memcpy(ap + o, pb, 2); o += 2;

    if (sendto(fd, ap, o, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)o) { close(fd); return -1; }
    n = recv(fd, buf, sizeof buf, 0);
    if (n < 20) { close(fd); return -1; }
    if (get32(buf) != 1 || get32(buf + 4) != atid) { close(fd); return -1; }

    int cnt = 0;
    for (int i = 20; i + 6 <= (int)n && cnt < max; i += 6) {
        struct in_addr a;
        a.s_addr = (uint32_t)buf[i] | ((uint32_t)buf[i + 1] << 8) |
                   ((uint32_t)buf[i + 2] << 16) | ((uint32_t)buf[i + 3] << 24);
        inet_ntop(AF_INET, &a, out[cnt].ip, sizeof out[cnt].ip);
        out[cnt].port = (uint16_t)((buf[i + 4] << 8) | buf[i + 5]);
        cnt++;
    }
    close(fd);
    return cnt;
}

/* swarm 名 → 20 字节 info_hash（sha1，与 BEP 惯例一致） */
int ok_tracker_hash(const char *swarm, uint8_t out[20])
{
    extern int ok_sha1(const uint8_t *, size_t, uint8_t *);
    return ok_sha1((const uint8_t *)swarm, strlen(swarm), out);
}

/* 五个最知名的公共 UDP tracker，与 okrp_tracker.py 的 TRACKERS 一一对应 */
typedef struct { const char *host; int port; } ok_tracker_srv_t;

static const ok_tracker_srv_t OK_TRACKERS[] = {
    { "tracker.opentrackr.org", 1337 },
    { "open.stealth.si", 80 },
    { "tracker.qu.ax", 6969 },
    { "open.demonii.com", 1337 },
    { "tracker.dler.org", 6969 },
};

int ok_tracker_count(void) { return (int)(sizeof OK_TRACKERS / sizeof OK_TRACKERS[0]); }

const char *ok_tracker_default(int i, int *port)
{
    if (i < 0 || i >= ok_tracker_count()) return NULL;
    if (port) *port = OK_TRACKERS[i].port;
    return OK_TRACKERS[i].host;
}

/* 按顺序试内置 tracker，第一个成功就返回它拿到的 peers（与 Python swarm_peers 同语义） */
int ok_tracker_any(const uint8_t info_hash[20], int my_port, int timeout_ms,
                   ok_peer_t *out, int max, char *used, size_t used_cap)
{
    if (used && used_cap) used[0] = 0;
    for (int i = 0; i < ok_tracker_count(); i++) {
        int n = ok_tracker_announce(OK_TRACKERS[i].host, OK_TRACKERS[i].port,
                                    info_hash, my_port, timeout_ms, out, max);
        if (n >= 0) {
            if (used && used_cap)
                snprintf(used, used_cap, "%s:%d", OK_TRACKERS[i].host, OK_TRACKERS[i].port);
            return n;
        }
    }
    return -1;
}
