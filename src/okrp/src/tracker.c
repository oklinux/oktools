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
                        int my_port, int timeout_ms, ok_peer_t *out, int max,
                        const char *my_ip)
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
    /* peer_id 按 info_hash + 通告端口派生：同一条链路、同一个端口反复 announce
       只更新自己那一条记录，不再每次新增一个随机 peer，把 swarm 塞满垃圾。 */
    memcpy(ap + o, "-OK0001-", 8); o += 8;
    {
        char kb[96];
        int ko = snprintf(kb, sizeof kb, "-OK0001-");
        for (int i = 0; i < 8 && ko < (int)sizeof kb - 8; i++)
            ko += snprintf(kb + ko, sizeof kb - (size_t)ko, "%02x", info_hash[i]);
        snprintf(kb + ko, sizeof kb - (size_t)ko, ":%d", my_port);
        uint8_t bh[20];
        ok_tracker_hash(kb, bh);
        memcpy(ap + o, bh, 12); o += 12;
    }
    put64(ap + o, 0); o += 8;          /* downloaded */
    put64(ap + o, 0); o += 8;          /* left */
    put64(ap + o, 0); o += 8;          /* uploaded */
    put32(ap + o, 2); o += 4;          /* event=started */
    if (my_ip && *my_ip) {             /* 通告本机地址：NAT 后面的服务端也能被按 id 找到 */
        struct in_addr ia;
        if (inet_pton(AF_INET, my_ip, &ia) == 1) put32(ap + o, ntohl(ia.s_addr));
        else put32(ap + o, 0);
    } else put32(ap + o, 0);
    o += 4;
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
    /* 每个 tracker 都问一遍、把非空结果并起来：公共 tracker 常有一个返回垃圾或空表，
       只认第一个“成功”会把对端漏掉。 */
    int total = 0, any_ok = 0;
    char un[200] = "";
    size_t uo = 0;
    for (int i = 0; i < ok_tracker_count() && total < max; i++) {
        ok_peer_t tmp[32];
        int n = ok_tracker_announce(OK_TRACKERS[i].host, OK_TRACKERS[i].port,
                                    info_hash, my_port, timeout_ms, tmp, 32, NULL);
        if (n < 0) continue;
        any_ok = 1;
        if (n > 0 && uo < sizeof un - 40)
            uo += (size_t)snprintf(un + uo, sizeof un - uo, "%s%s:%d", uo ? "," : "",
                                   OK_TRACKERS[i].host, OK_TRACKERS[i].port);
        for (int k = 0; k < n && total < max; k++) {
            /* 端口 0 是查询方用 my_port=0 announce 时留下的自记录，连不上，直接丢 */
            if (tmp[k].port <= 0) continue;
            int dup = 0;
            for (int j = 0; j < total; j++)
                if (!strcmp(out[j].ip, tmp[k].ip) && out[j].port == tmp[k].port) { dup = 1; break; }
            if (!dup) out[total++] = tmp[k];
        }
    }
    if (!any_ok) return -1;
    if (used && used_cap) snprintf(used, used_cap, "%s", un);
    return total;
}
