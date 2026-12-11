/* udp.c —— UDP 传输地基：STUN 发现、打洞、14 字节头的探测包
 *
 * 包格式与 okrp_udp.py 对齐：
 *   magic "OKRP" | type(1) | seq(4) | ack(4)   （13 字节，与 okrp_udp.py 的 HDR 一致）
 *   type: 1=PUNCH 2=DATA 3=ACK 4=FIN
 */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define UHDR 13

static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; }

int ok_udp_bind(int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    return fd;
}

/* 解析 STUN 应答里的 XOR-MAPPED-ADDRESS（0x0020）或 MAPPED-ADDRESS（0x0001） */
static int stun_parse(const uint8_t *p, size_t n, char *ip, size_t cap, uint16_t *port)
{
    if (n < 20 || p[0] != 0x01 || p[1] != 0x01) return -1;   /* binding success response */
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
            uint32_t xip = ((uint32_t)v[4] << 24) | (v[5] << 16) | (v[6] << 8) | v[7];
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

/* STUN 发现：返回公网 ip:port；失败返回 -1 */
int ok_udp_stun(int fd, const char *server, int port, char *ip, size_t cap, uint16_t *outport)
{
    struct sockaddr_in sa;
    if (parse_host(server, &sa, (uint16_t)port) != 0) return -1;

    uint8_t req[20];
    memset(req, 0, sizeof req);
    req[0] = 0x00; req[1] = 0x01;             /* binding request */
    put32(req + 4, 0x2112A442u);
    for (int i = 8; i < 20; i++) req[i] = (uint8_t)(rand() & 0xff);

    if (sendto(fd, req, sizeof req, 0, (struct sockaddr *)&sa, sizeof sa) < 0) return -1;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t buf[512];
    ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n <= 0) return -1;
    return stun_parse(buf, (size_t)n, ip, cap, outport);
}

int ok_udp_punch(int fd, const char *host, int port, int timeout_ms)
{
    struct sockaddr_in sa;
    if (parse_host(host, &sa, (uint16_t)port) != 0) return -1;

    uint8_t pkt[UHDR];
    memcpy(pkt, "OKRP", 4);
    pkt[4] = U_PUNCH;
    put32(pkt + 5, 0);
    put32(pkt + 9, 0);

    int t = 0;
    while (t < timeout_ms) {
        sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&sa, sizeof sa);
        struct timeval tv = {0, 100000};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        uint8_t buf[512];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n > 0 && memcmp(buf, "OKRP", 4) == 0) {
            if (n >= UHDR && buf[4] == U_PUNCH) {
                /* 对端也在打洞：回一个 PUNCH，四元组即锁定 */
                sendto(fd, pkt, sizeof pkt, 0, (struct sockaddr *)&sa, sizeof sa);
                return 0;
            }
            if (n >= UHDR && buf[4] == U_DATA) return 0;
        }
        t += 200;
    }
    return -1;
}

int ok_udp_send_frame(int fd, const char *host, int port, int type, uint32_t seq, const uint8_t *data, size_t n)
{
    struct sockaddr_in sa;
    if (parse_host(host, &sa, (uint16_t)port) != 0) return -1;
    uint8_t *buf = malloc(UHDR + n);
    if (!buf) return -1;
    memcpy(buf, "OKRP", 4);
    buf[4] = (uint8_t)type;
    put32(buf + 5, seq);
    put32(buf + 9, 0);
    if (n) memcpy(buf + UHDR, data, n);
    int rc = (int)sendto(fd, buf, UHDR + n, 0, (struct sockaddr *)&sa, sizeof sa);
    free(buf);
    return rc;
}

/* 收一个帧，返回载荷长度；*type 带回类型 */
ssize_t ok_udp_recv_frame(int fd, int timeout_ms, int *type, uint32_t *seq, uint8_t *out, size_t cap)
{
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t buf[2048];
    ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n < UHDR || memcmp(buf, "OKRP", 4) != 0) return -1;
    if (type) *type = buf[4];
    if (seq) *seq = get32(buf + 5);
    size_t pl = (size_t)n - UHDR;
    if (pl > cap) pl = cap;
    memcpy(out, buf + UHDR, pl);
    return (ssize_t)pl;
}
