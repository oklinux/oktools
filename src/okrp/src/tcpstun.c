/* src/tcpstun.c —— okrp_tcpstun.py 的 C 版（能力等价的精简实现）
 *
 * 只保留 TCP STUN Binding 探测，供公网地址发现使用。
 * TCP 打洞及其端口窗口、同时打开、监听/出向探测实现已全部移除；
 * 打洞统一走 udp.c，内层 TCP 转发由 udpstream/mux 承载。
 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TSTUN_MAXCAND 64

static long long ts_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void ts_reuse(int fd)
{
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
}

/* 绑本地端口；bip 非空时同时绑源地址（铆不上设备时的兜底），否则 INADDR_ANY */
static int ts_bind(int fd, int lport, const char *bip)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bip && *bip) inet_pton(AF_INET, bip, &sa.sin_addr);
    sa.sin_port = htons((uint16_t)lport);
    return bind(fd, (struct sockaddr *)&sa, sizeof sa);
}

/* ---------------- 1. TCP STUN ---------------- */
static void stun_req(uint8_t req[20], uint8_t tid[12])
{
    memset(req, 0, 20);
    req[0] = 0x00; req[1] = 0x01;            /* Binding Request */
    req[2] = 0x00; req[3] = 0x00;            /* length 0 */
    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;  /* magic cookie */
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { if (fread(tid, 1, 12, f) != 12) memset(tid, 0x5a, 12); fclose(f); }
    else memset(tid, 0x5a, 12);
    memcpy(req + 8, tid, 12);
}

static int stun_parse(const uint8_t *d, size_t n, const uint8_t tid[12], char *ip, size_t icap, int *port)
{
    if (n < 20 || memcmp(d + 8, tid, 12)) return -1;
    int mlen = (d[2] << 8) | d[3];
    size_t pos = 20, end = 20 + (size_t)mlen;
    if (end > n) end = n;
    while (pos + 4 <= end) {
        int atype = (d[pos] << 8) | d[pos + 1];
        int alen = (d[pos + 2] << 8) | d[pos + 3];
        const uint8_t *v = d + pos + 4;
        if ((size_t)(pos + 4 + alen) > end) break;
        if (atype == 0x0020 && alen >= 8 && (v[1] & 1)) {          /* XOR-MAPPED-ADDRESS */
            int xport = (((v[2] << 8) | v[3]) ^ 0x2112);
            uint8_t xi[4];
            uint32_t ck = 0x2112A442u;
            for (int i = 0; i < 4; i++) xi[i] = v[4 + i] ^ (uint8_t)(ck >> (24 - i * 8));
            struct in_addr ia; memcpy(&ia, xi, 4);
            inet_ntop(AF_INET, &ia, ip, icap);
            *port = xport;
            return 0;
        }
        if (atype == 0x0001 && alen >= 8 && (v[1] & 1)) {          /* MAPPED-ADDRESS */
            struct in_addr ia; memcpy(&ia, v + 4, 4);
            inet_ntop(AF_INET, &ia, ip, icap);
            *port = (v[2] << 8) | v[3];
            return 0;
        }
        pos += 4 + (size_t)alen + ((4 - alen % 4) % 4);
    }
    return -1;
}

int ok_tstun_discover(int lport, const char *servers_csv, int timeout_ms,
                      char *out_ip, size_t icap, int *out_port)
{
    static const char *DEF[][2] = {
        { "stun.l.google.com", "19302" },
        { "stun.nextcloud.com", "443" },
        { "stun.sipgate.net", "3478" },
    };
    char hosts[8][64];
    int ports[8], ndef = 0;
    if (servers_csv && *servers_csv) {
        const char *p = servers_csv;
        while (p && *p && ndef < 8) {
            const char *c = strchr(p, ',');
            size_t len = c ? (size_t)(c - p) : strlen(p);
            char item[128];
            size_t cl = len < 127 ? len : 127;
            memcpy(item, p, cl); item[cl] = 0;
            char *semi = strrchr(item, ':');
            if (semi) {
                *semi = 0;
                snprintf(hosts[ndef], 64, "%s", item);
                ports[ndef] = atoi(semi + 1);
                if (ports[ndef] > 0) ndef++;
            }
            if (!c) break;
            p = c + 1;
        }
    }
    int total = ndef ? ndef : 3;
    for (int i = 0; i < total; i++) {
        const char *h = ndef ? hosts[i] : DEF[i][0];
        int pt = ndef ? ports[i] : atoi(DEF[i][1]);
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(h, NULL, &hints, &res) != 0 || !res) continue;
        char hip[46];
        inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, hip, sizeof hip);
        freeaddrinfo(res);

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) continue;
        ts_reuse(fd);
        /* 探测必须和打洞走同一张网卡，否则探测到的映射端口跟实际发包路径不一致 */
        int locked = ok_net_lock_fd(fd);
        char egn[32] = "", egip[32] = "";
        const char *bip = NULL;
        if (!locked && ok_netif_egress_public() &&
            ok_netif_egress(egn, sizeof egn, egip, sizeof egip) == 0 && egip[0]) bip = egip;
        if ((lport > 0 || bip) && ts_bind(fd, lport, bip) != 0) { close(fd); continue; }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)pt);
        inet_pton(AF_INET, hip, &sa.sin_addr);
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); continue; }
        uint8_t req[20], tid[12];
        stun_req(req, tid);
        if (send(fd, req, 20, 0) != 20) { close(fd); continue; }
        uint8_t rsp[1024];
        size_t got = 0;
        long long dl = ts_ms() + timeout_ms;
        while (ts_ms() < dl) {
            ssize_t r = recv(fd, rsp + got, sizeof rsp - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
            if (got >= 20 && got >= 20u + (size_t)((rsp[2] << 8) | rsp[3])) break;
        }
        int ok = stun_parse(rsp, got, tid, out_ip, icap, out_port);
        /* 本地端口实况：绑定 0 时告诉调用方内核选了哪个 */
        struct sockaddr_in la;
        unsigned ll = sizeof la;
        if (ok == 0 && lport == 0) getsockname(fd, (struct sockaddr *)&la, &ll);
        if (ok != 0) { ok_log("info", "tstun: %s:%d 无有效 STUN 应答（%zu 字节）", h, pt, got); }
        else ok_log("info", "tstun: %s:%d 映射 %s:%d", h, pt, out_ip, *out_port);
        close(fd);
        if (ok == 0) return 0;
    }
    return -1;
}

