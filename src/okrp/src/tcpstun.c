/* src/tcpstun.c —— okrp_tcpstun.py 的 C 版（能力等价的精简实现）
 *
 * 提供四类能力：
 *   1. TCP 上的 STUN Binding 探测（发现自身公网映射）      tstun.discover
 *   2. 候选端口窗口展开（±span，由近及远）                 tstun.expand
 *   3. 同时打开 / 纯监听 / 纯出向三类打洞动作（结果判定）   tstun.simopen / tstun.listen / tstun.dial
 *   4. 按 IP 出现频率过滤候选（抗公共 DHT 投毒）           tstun.freq
 *
 * 与 Python 版的差别：C 侧打洞成功后不把 socket 交出去（控制面是请求-应答，
 * 无法持有 fd），只回报成败、对端地址与耗时；真正的数据通道由 link/mux 建立。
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

static int ts_bind(int fd, int lport)
{
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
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
        if (lport > 0 && ts_bind(fd, lport) != 0) { close(fd); continue; }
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

/* ---------------- 2. 端口窗口展开 ---------------- */
int ok_tstun_expand(const char *cands_csv, int span, char *out, size_t cap)
{
    char hosts[TSTUN_MAXCAND][64];
    int ports[TSTUN_MAXCAND], n = 0;
    const char *p = cands_csv;
    while (p && *p && n < TSTUN_MAXCAND) {
        const char *c = strchr(p, ',');
        size_t len = c ? (size_t)(c - p) : strlen(p);
        char item[128];
        size_t cl = len < 127 ? len : 127;
        memcpy(item, p, cl); item[cl] = 0;
        char *semi = strrchr(item, ':');
        if (semi) {
            *semi = 0;
            snprintf(hosts[n], 64, "%s", item);
            ports[n] = atoi(semi + 1);
            if (ports[n] > 0) n++;
        }
        if (!c) break;
        p = c + 1;
    }
    if (!n) return -1;
    if (span <= 0) span = 32;
    int cnt = 0;
    out[0] = 0;
    for (int i = 0; i < n; i++) {
        for (int d = 0; d <= span && d <= 64; d++) {
            for (int s = (d == 0 ? 1 : 2), k = 0; k < s; k++) {
                int dp = d == 0 ? 0 : (k == 0 ? d : -d);
                int pp = ports[i] + dp;
                if (pp < 1 || pp > 65535) continue;
                size_t cur = strlen(out);
                if (cur + 40 >= cap) return cnt;
                snprintf(out + cur, cap - cur, "%s\"%s:%d\"", cur ? "," : "", hosts[i], pp);
                cnt++;
            }
        }
    }
    return cnt;
}

/* ---------------- 3. 打洞 ---------------- */
static int ts_estab(int fd)
{
    struct sockaddr_in pa;
    unsigned pl = sizeof pa;
    if (getpeername(fd, (struct sockaddr *)&pa, &pl) != 0) return 0;
    int err = 0;
    unsigned el = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) return 0;
    return 1;
}

static int ts_self(int fd, int lport)
{
    struct sockaddr_in la, pa;
    unsigned l1 = sizeof la, l2 = sizeof pa;
    if (getsockname(fd, (struct sockaddr *)&la, &l1) != 0) return 0;
    if (getpeername(fd, (struct sockaddr *)&pa, &l2) != 0) return 0;
    return ntohs(la.sin_port) == ntohs(pa.sin_port);
}

static int parse_cands(const char *csv, char (*hosts)[64], int *ports, int max)
{
    int n = 0;
    const char *p = csv;
    while (p && *p && n < max) {
        const char *c = strchr(p, ',');
        size_t len = c ? (size_t)(c - p) : strlen(p);
        char item[128];
        size_t cl = len < 127 ? len : 127;
        memcpy(item, p, cl); item[cl] = 0;
        char *semi = strrchr(item, ':');
        if (semi) {
            *semi = 0;
            snprintf(hosts[n], 64, "%s", item);
            ports[n] = atoi(semi + 1);
            if (ports[n] > 0) n++;
        }
        if (!c) break;
        p = c + 1;
    }
    return n;
}

/* 标准 TCP 同时打开：对每个展开后的目标逐个 connect，占 per 秒 */
int ok_tstun_simopen(int lport, const char *cands_csv, int duration_ms, int span, int per_ms,
                     char *peer, size_t pcap, int *tried)
{
    char hosts[TSTUN_MAXCAND][64];
    int ports[TSTUN_MAXCAND];
    int n = parse_cands(cands_csv, hosts, ports, TSTUN_MAXCAND);
    if (!n) return -2;
    long long deadline = ts_ms() + duration_ms;
    int cnt = 0;
    if (per_ms <= 0) per_ms = 2500;
    for (int round = 0; round < 2 && ts_ms() < deadline; round++) {
        for (int i = 0; i < n && ts_ms() < deadline; i++) {
            for (int d = 0; d <= span; d++) {
                for (int k = 0; k < (d == 0 ? 1 : 2); k++) {
                    int dp = d == 0 ? 0 : (k == 0 ? d : -d);
                    int pp = ports[i] + dp;
                    if (pp < 1 || pp > 65535) continue;
                    if (ts_ms() >= deadline) break;
                    int fd = socket(AF_INET, SOCK_STREAM, 0);
                    if (fd < 0) continue;
                    ts_reuse(fd);
                    if (ts_bind(fd, lport) != 0) { close(fd); continue; }
                    cnt++;
                    struct sockaddr_in sa;
                    memset(&sa, 0, sizeof sa);
                    sa.sin_family = AF_INET;
                    sa.sin_port = htons((uint16_t)pp);
                    if (inet_pton(AF_INET, hosts[i], &sa.sin_addr) != 1) { close(fd); continue; }
                    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
                    connect(fd, (struct sockaddr *)&sa, sizeof sa);
                    long long end = ts_ms() + per_ms;
                    if (end > deadline) end = deadline;
                    int ok = 0;
                    while (ts_ms() < end) {
                        if (ts_estab(fd)) { ok = 1; break; }
                        int err = 0; unsigned el = sizeof err;
                        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err) break;
                        usleep(50000);
                    }
                    if (ok) {
                        snprintf(peer, pcap, "%s:%d", hosts[i], pp);
                        if (tried) *tried = cnt;
                        ok_log("info", "tstun: 同时打开成功 %s:%d（本地端口 %d）", hosts[i], pp, lport);
                        close(fd);
                        return 0;
                    }
                    close(fd);
                }
            }
        }
    }
    if (tried) *tried = cnt;
    return -1;
}

/* 纯监听：在 lport 等任意入向 SYN */
int ok_tstun_listen(int lport, int duration_ms, char *peer, size_t pcap)
{
    int lst = socket(AF_INET, SOCK_STREAM, 0);
    if (lst < 0) return -1;
    ts_reuse(lst);
    if (ts_bind(lst, lport) != 0 || listen(lst, 8) != 0) {
        ok_log("info", "tstun: 监听 %d 失败 errno=%d", lport, errno);
        close(lst);
        return -2;
    }
    fcntl(lst, F_SETFL, fcntl(lst, F_GETFL, 0) | O_NONBLOCK);
    long long deadline = ts_ms() + duration_ms;
    while (ts_ms() < deadline) {
        struct sockaddr_in fa;
        unsigned fl = sizeof fa;
        int c = accept(lst, (struct sockaddr *)&fa, &fl);
        if (c >= 0) {
            char ip[46];
            inet_ntop(AF_INET, &fa.sin_addr, ip, sizeof ip);
            snprintf(peer, pcap, "%s:%d", ip, ntohs(fa.sin_port));
            ok_log("info", "tstun: 入向 SYN 到达 %s", peer);
            close(c);
            close(lst);
            return 0;
        }
        usleep(20000);
    }
    close(lst);
    return -1;
}

/* 纯出向：逐个候选 connect，谁先 ESTABLISHED 就返回谁 */
int ok_tstun_dial(int lport, const char *cands_csv, int duration_ms, char *peer, size_t pcap, int *tried)
{
    char hosts[TSTUN_MAXCAND][64];
    int ports[TSTUN_MAXCAND];
    int n = parse_cands(cands_csv, hosts, ports, TSTUN_MAXCAND);
    if (!n) return -2;
    long long deadline = ts_ms() + duration_ms;
    int cnt = 0;
    int pass = 0;
    while (ts_ms() < deadline && pass < 3) {
        pass++;
        for (int i = 0; i < n && ts_ms() < deadline; i++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) continue;
            ts_reuse(fd);
            if (ts_bind(fd, lport) != 0) { close(fd); continue; }
            cnt++;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port = htons((uint16_t)ports[i]);
            if (inet_pton(AF_INET, hosts[i], &sa.sin_addr) != 1) { close(fd); continue; }
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
            connect(fd, (struct sockaddr *)&sa, sizeof sa);
            long long end = ts_ms() + 4000;
            if (end > deadline) end = deadline;
            int ok = 0;
            while (ts_ms() < end) {
                if (ts_estab(fd)) {
                    if (ts_self(fd, lport)) break;
                    ok = 1;
                    break;
                }
                int err = 0; unsigned el = sizeof err;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err) break;
                usleep(50000);
            }
            if (ok) {
                snprintf(peer, pcap, "%s:%d", hosts[i], ports[i]);
                if (tried) *tried = cnt;
                ok_log("info", "tstun: 出向 ESTABLISHED %s", peer);
                close(fd);
                return 0;
            }
            close(fd);
        }
    }
    if (tried) *tried = cnt;
    return -1;
}

/* ---------------- 4. IP 频率过滤 ---------------- */
int ok_tstun_freq(const char *cands_csv, char *out, size_t cap)
{
    char hosts[TSTUN_MAXCAND][64];
    int ports[TSTUN_MAXCAND];
    int n = parse_cands(cands_csv, hosts, ports, TSTUN_MAXCAND);
    if (!n) return -1;
    int cnt[TSTUN_MAXCAND];
    for (int i = 0; i < n; i++) {
        cnt[i] = 0;
        for (int j = 0; j < n; j++) if (!strcmp(hosts[i], hosts[j])) cnt[i]++;
    }
    int mx = 0;
    for (int i = 0; i < n; i++) if (cnt[i] > mx) mx = cnt[i];
    out[0] = 0;
    int kept = 0;
    for (int i = 0; i < n; i++) {
        if (mx >= 2 && cnt[i] != mx) continue;      /* 只留最高频 IP */
        size_t cur = strlen(out);
        if (cur + 40 >= cap) break;
        snprintf(out + cur, cap - cur, "%s\"%s:%d\"", cur ? "," : "", hosts[i], ports[i]);
        kept++;
    }
    return kept;
}

/* ---------------- 5. relay 签名/验签（与 Python relay_sign 一致） ---------------- */
int ok_tstun_relay_sign(ok_key_t *k, const char *name, const char *ip, int port, long long *ts_out,
                        char *out, size_t cap)
{
    long long ts = (long long)time(NULL);
    if (ts_out) *ts_out = ts;
    char msg[300];
    snprintf(msg, sizeof msg, "okrp-relay|%s|%s|%d|%lld", name, ip, port, ts);
    uint8_t sig[64];
    if (ok_ed25519_sign(k->seed, (const uint8_t *)msg, strlen(msg), sig) != 0) return -1;
    ok_b64_encode(sig, 64, out);
    return 0;
}

int ok_tstun_relay_verify(const uint8_t pub[32], const char *name, const char *ip, int port,
                          long long ts, const char *sig_b64, int window_s)
{
    if (window_s <= 0) window_s = 600;
    long long now = (long long)time(NULL);
    if (ts < now - window_s || ts > now + window_s) return -2;
    char msg[300];
    snprintf(msg, sizeof msg, "okrp-relay|%s|%s|%d|%lld", name, ip, port, ts);
    uint8_t sig[64];
    if (ok_b64_decode(sig_b64, strlen(sig_b64), sig) < 0) return -1;
    return ok_ed25519_verify(pub, (const uint8_t *)msg, strlen(msg), sig) == 1 ? 0 : -1;
}
