/* vhost.c —— 按 HTTP Host 或 TLS SNI 选后端端口（对齐 okrp_vhost.py） */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define VH_MAX_HEAD 8192

static void lower(char *s)
{
    for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 32;
}

/* 从 TLS ClientHello 取 SNI */
int ok_vhost_sni(const uint8_t *head, size_t n, char *out, size_t cap)
{
    out[0] = 0;
    if (n < 45 || head[0] != 0x16) return -1;
    size_t i = 5 + 4 + 2 + 32;
    if (i >= n) return -1;
    size_t sid = head[i];
    i += 1 + sid;
    if (i + 2 > n) return -1;
    size_t cs = ((size_t)head[i] << 8) | head[i + 1];
    i += 2 + cs;
    if (i + 1 > n) return -1;
    size_t cm = head[i];
    i += 1 + cm;
    if (i + 2 > n) return -1;
    size_t ext_total = ((size_t)head[i] << 8) | head[i + 1];
    i += 2;
    size_t end = i + ext_total;
    if (end > n) end = n;
    while (i + 4 <= end) {
        unsigned etype = ((unsigned)head[i] << 8) | head[i + 1];
        size_t elen = ((size_t)head[i + 2] << 8) | head[i + 3];
        i += 4;
        if (etype == 0) {
            if (i + 5 > n) return -1;
            if (head[i + 2] != 0) return -1;
            size_t nlen = ((size_t)head[i + 3] << 8) | head[i + 4];
            if (i + 5 + nlen > n) return -1;
            size_t o = 0;
            for (size_t k = 0; k < nlen && o + 1 < cap; k++) out[o++] = (char)head[i + 5 + k];
            out[o] = 0;
            lower(out);
            /* 去掉末尾点 */
            while (o && out[o - 1] == '.') out[--o] = 0;
            return 0;
        }
        i += elen;
    }
    return -1;
}

/* 从 HTTP 头取 Host（不含端口） */
int ok_vhost_http_host(const uint8_t *head, size_t n, char *out, size_t cap)
{
    out[0] = 0;
    const char *p = (const char *)head;
    /* 跳过请求行 */
    const char *eol = strchr(p, '\n');
    if (!eol) return -1;
    p = eol + 1;
    while (*p && p < (const char *)head + n) {
        const char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == 0) break;
        if (len >= 5 && (p[0] == 'H' || p[0] == 'h') && (p[1] == 'o' || p[1] == 'O') &&
            (p[2] == 's' || p[2] == 'S') && (p[3] == 't' || p[3] == 'T') && p[4] == ':') {
            const char *v = p + 5;
            size_t vlen = len - 5;
            while (vlen && (*v == ' ' || *v == '\t')) { v++; vlen--; }
            while (vlen && (v[vlen - 1] == '\r' || v[vlen - 1] == ' ')) vlen--;
            size_t o = 0;
            for (size_t k = 0; k < vlen && o + 1 < cap; k++) {
                if (v[k] == ':') break;      /* 去端口 */
                out[o++] = v[k];
            }
            out[o] = 0;
            lower(out);
            return out[0] ? 0 : -1;
        }
        if (!end) break;
        p = end + 1;
    }
    return -1;
}

/* 预读首包拿 host，head 原样留着给后端 */
int ok_vhost_peek(int fd, char *host, size_t hcap, uint8_t *head, size_t headcap,
                  size_t *headlen, int timeout_ms)
{
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    struct timeval old;
    socklen_t ol = sizeof old;
    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old, &ol);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    size_t got = 0;
    int ok = 0;
    while (got < headcap && got < VH_MAX_HEAD) {
        ssize_t r = read(fd, head + got, headcap - got);
        if (r <= 0) break;
        got += (size_t)r;
        if (memmem(head, got, "\r\n\r\n", 4) || memmem(head, got, "\n\n", 2)) { ok = 1; break; }
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old, ol);
    *headlen = got;
    host[0] = 0;
    if (got == 0) return -1;
    if (head[0] == 0x16) ok_vhost_sni(head, got, host, hcap);
    else ok_vhost_http_host(head, got, host, hcap);
    (void)ok;
    return 0;
}

/* 规则：name 可用 "*" 兜底、"*.base" 后缀 */
int ok_vhost_parse(const char *text, int default_lport, ok_vhost_rule *out, int max)
{
    int n = 0;
    char buf[512];
    snprintf(buf, sizeof buf, "%s", text ? text : "");
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",;", &save); tok && n < max; tok = strtok_r(NULL, ",;", &save)) {
        while (*tok == ' ') tok++;
        size_t l = strlen(tok);
        while (l && (tok[l - 1] == ' ' || tok[l - 1] == '\r')) tok[--l] = 0;
        if (!l) continue;
        char host[96];
        snprintf(host, sizeof host, "%s", tok);
        int lport = default_lport;
        char *colon = strrchr(host, ':');
        if (colon && colon != host) {
            char *after = colon + 1;
            int digit = 1;
            for (char *q = after; *q; q++) if (*q < '0' || *q > '9') digit = 0;
            if (digit) { lport = atoi(after); *colon = 0; }
        }
        lower(host);
        snprintf(out[n].name, sizeof out[n].name, "%s", host);
        out[n].lport = lport;
        n++;
    }
    return n;
}

static int hit(const char *host, const char *pat)
{
    if (!pat[0] || strcmp(pat, "*") == 0) return 0;
    if (strncmp(pat, "*.", 2) == 0) {
        const char *base = pat + 2;
        size_t hl = strlen(host), bl = strlen(base);
        if (strcmp(host, base) == 0) return 1;
        if (hl > bl && strcmp(host + (hl - bl), base) == 0 && host[hl - bl - 1] == '.') return 1;
        return 0;
    }
    return strcmp(host, pat) == 0;
}

/* 返回命中规则的 lport；没命中返回兜底规则（*）或第一条；完全无规则返回 -1 */
int ok_vhost_match(const char *host, const ok_vhost_rule *r, int n)
{
    if (n <= 0) return -1;
    char h[128];
    snprintf(h, sizeof h, "%s", host ? host : "");
    lower(h);
    if (h[0]) {
        for (int i = 0; i < n; i++)
            if (hit(h, r[i].name)) return r[i].lport;
    }
    for (int i = 0; i < n; i++)
        if (strcmp(r[i].name, "*") == 0) return r[i].lport;
    return r[0].lport;
}
