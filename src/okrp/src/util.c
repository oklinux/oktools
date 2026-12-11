/* util.c —— 日志、base64、hex，不依赖外部库 */
#include "okrp.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <fcntl.h>
#include <errno.h>

static FILE *g_logf = NULL;

/* 安全随机：优先 getrandom(2)，失败回退 /dev/urandom */
int ok_random(void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(p + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        got += (size_t)r;
    }
    if (got == n) return 0;

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

void ok_log_open(const char *path)
{
    if (!path || !*path) return;
    g_logf = fopen(path, "a");
}

void ok_log(const char *level, const char *fmt, ...)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    FILE *f = g_logf ? g_logf : stderr;
    fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d [%-5s] ",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
            tm.tm_hour, tm.tm_min, tm.tm_sec, level ? level : "info");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fflush(f);
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t ok_b64_encode(const uint8_t *in, size_t n, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = in[i] << 16;
        if (i + 1 < n) v |= in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = B64[(v >> 18) & 63];
        out[o++] = B64[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? B64[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? B64[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

static int b64v(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

ssize_t ok_b64_decode(const char *in, size_t n, uint8_t *out)
{
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        if (c == '=' || c == '\n' || c == '\r' || c == ' ') continue;
        int v = b64v(c);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return (ssize_t)o;
}

void ok_hex(const uint8_t *in, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 15];
    }
    out[n * 2] = 0;
}

int ok_jget(const char *json, const char *key, char *out, size_t cap)
{
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == ':' || *p == '\t')) p++;
    if (*p != '"') {
        size_t o2 = 0;
        while (*p && *p != ',' && *p != '}' && o2 + 1 < cap) out[o2++] = *p++;
        out[o2] = 0;
        return o2 ? 0 : -1;
    }
    p++;
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < cap) {
        if (*p == '\\' && p[1]) {
            char e = p[1];
            char r = e;
            switch (e) {
            case 'r': r = '\r'; break;
            case 'n': r = '\n'; break;
            case 't': r = '\t'; break;
            case 'b': r = '\b'; break;
            case 'f': r = '\f'; break;
            case 'u': {
                /* \uXXXX：只处理 ASCII 范围，其余写成 '?' */
                unsigned v = 0;
                for (int k = 2; k < 6; k++) {
                    char hc = p[k];
                    v <<= 4;
                    if (hc >= '0' && hc <= '9') v |= (unsigned)(hc - '0');
                    else if (hc >= 'a' && hc <= 'f') v |= (unsigned)(hc - 'a' + 10);
                    else if (hc >= 'A' && hc <= 'F') v |= (unsigned)(hc - 'A' + 10);
                }
                r = v < 128 ? (char)v : '?';
                out[o++] = r;
                p += 6;
                continue;
            }
            default: break;
            }
            out[o++] = r;
            p += 2;
            continue;
        }
        out[o++] = *p++;
    }
    out[o] = 0;
    return 0;
}

/* 配置与密钥落盘目录：优先 OKRP_DIR；root 身份下优先系统级 /etc/okrp；其次 $HOME/.okrp；
   再退到运行时目录和 /tmp。非 root 永远不写 /etc。 */
int ok_local_dir(char *out, size_t cap)
{
    const char *env = getenv("OKRP_DIR");
    if (env && *env) {
        snprintf(out, cap, "%s", env);
        mkdir(out, 0700);
        return access(out, R_OK | W_OK | X_OK) == 0 ? 0 : -1;
    }
    if (geteuid() == 0 && access("/etc/okrp", F_OK) == 0 &&
        access("/etc/okrp", R_OK | W_OK | X_OK) == 0) {
        snprintf(out, cap, "%s", "/etc/okrp");
        return 0;
    }
    const char *home = getenv("HOME");
    if (home && *home) {
        snprintf(out, cap, "%s/.okrp", home);
        mkdir(out, 0700);
        if (access(out, R_OK | W_OK | X_OK) == 0) return 0;
    }
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (xdg && *xdg) {
        snprintf(out, cap, "%s/okrp", xdg);
        mkdir(out, 0700);
        if (access(out, R_OK | W_OK | X_OK) == 0) return 0;
    }
    snprintf(out, cap, "/tmp/okrp-%d", (int)getuid());
    mkdir(out, 0700);
    return access(out, R_OK | W_OK | X_OK) == 0 ? 0 : -1;
}
