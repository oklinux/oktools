/* mdisc.c —— 组播发现（多客户端场景）
 *
 * 同一网段里有多台 okrp，用固定组播组互报 uid 与本地端口：看见之后先直连内网地址，
 * 对称 NAT 下再各自单播打洞。组播组地址与端口读本机配置（环境变量 OKRP_MDISC，
 * 形如 "239.255.43.7:19999"），不进种子；组播不通就返回 0，上层退回单播 UDP 打洞。
 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MD_GROUP_DEF "239.255.43.7"
#define MD_PORT_DEF  19999

int ok_mdisc_scan(int lport, int timeout_ms, ok_peer_t *out, int max)
{
    if (!out || max <= 0 || timeout_ms <= 0) return 0;
    char grp[64] = MD_GROUP_DEF;
    int port = MD_PORT_DEF;
    const char *cfg = getenv("OKRP_MDISC");
    if (cfg && *cfg) {
        const char *c = strchr(cfg, ':');
        if (c) {
            size_t n = (size_t)(c - cfg);
            if (n && n < sizeof grp) { memcpy(grp, cfg, n); grp[n] = 0; }
            port = atoi(c + 1);
        } else {
            snprintf(grp, sizeof grp, "%s", cfg);
        }
    }
    if (port <= 0 || port > 65535) port = MD_PORT_DEF;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in me;
    memset(&me, 0, sizeof me);
    me.sin_family = AF_INET;
    me.sin_addr.s_addr = htonl(INADDR_ANY);
    me.sin_port = htons((uint16_t)(lport > 0 ? lport : 0));
    if (bind(fd, (struct sockaddr *)&me, sizeof me) != 0) { close(fd); return 0; }

    struct ip_mreq mr;
    memset(&mr, 0, sizeof mr);
    if (inet_pton(AF_INET, grp, &mr.imr_multiaddr) != 1) { close(fd); return 0; }
    mr.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr) != 0) { close(fd); return 0; }
    unsigned char ttl = 1;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, grp, &dst.sin_addr);

    char uid[64] = "";
    ok_uid(uid, sizeof uid);
    unsigned my_port = 0;
    {
        struct sockaddr_in g;
        unsigned gl = sizeof g;
        if (getsockname(fd, (struct sockaddr *)&g, &gl) == 0) my_port = ntohs(g.sin_port);
    }
    /* 尾部 tab 之后带内网地址文本（`网卡:地址` 用 | 分隔），
       多网卡机器上组播只走一个接口，对方靠这段拿到其它网卡的地址 */
    char ltxt[600] = "";
    ok_lanlist_text(ltxt, sizeof ltxt);
    char msg[800];
    int ml = snprintf(msg, sizeof msg, "OKRP-MD|%s|%u\t%s", uid, my_port, ltxt);

    struct timeval tv = { 0, 100000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    long long end_ms;
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        end_ms = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + timeout_ms;
    }

    int n = 0;
    while (1) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        long long now = (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        if (now >= end_ms) break;

        sendto(fd, msg, (size_t)ml, 0, (struct sockaddr *)&dst, sizeof dst);

        char buf[1024];
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        ssize_t r = recvfrom(fd, buf, sizeof buf - 1, 0, (struct sockaddr *)&fa, &fl);
        if (r <= 8 || memcmp(buf, "OKRP-MD|", 8) != 0) continue;
        buf[r] = 0;
        char *tab = strchr(buf, '\t');
        if (tab) *tab = 0;
        char suid[64] = "";
        int pp = 0;
        sscanf(buf + 8, "%63[^|]|%d", suid, &pp);
        if (!strcmp(suid, uid)) continue;                    /* 自己发的被回环收到 */
        if (pp <= 0 || pp > 65535) continue;
        char ip[46];
        if (!inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip)) continue;
        int dup = 0;
        for (int i = 0; i < n; i++)
            if (!strcmp(out[i].ip, ip) && out[i].port == (uint16_t)pp) { dup = 1; break; }
        if (dup) continue;
        snprintf(out[n].ip, sizeof out[n].ip, "%s", ip);
        out[n].port = (uint16_t)pp;
        n++;
        /* 对方自述的其它网卡地址，同样带同一个隧道口 */
        if (tab && n < max) {
            char lan[600];
            snprintf(lan, sizeof lan, "%s", tab + 1);
            char *sv = NULL;
            for (char *t = strtok_r(lan, "|", &sv); t && n < max; t = strtok_r(NULL, "|", &sv)) {
                const char *c = strchr(t, ':');
                const char *a2 = c ? c + 1 : t;
                if (!a2[0] || !strncmp(a2, "127.", 4) || !strcmp(a2, "::1")) continue;
                int dup2 = 0;
                for (int i = 0; i < n; i++)
                    if (!strcmp(out[i].ip, a2)) { dup2 = 1; break; }
                if (dup2) continue;
                snprintf(out[n].ip, sizeof out[n].ip, "%s", a2);
                out[n].port = (uint16_t)pp;
                n++;
            }
        }
        if (n >= max) break;
    }
    close(fd);
    return n;
}
