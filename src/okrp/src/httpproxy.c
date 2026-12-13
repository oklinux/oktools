/* httpproxy.c —— 本机 HTTP 代理：CONNECT 与 http:// 请求经多路流由对端发出
 *
 * 对应 okrp_httpproxy.py。默认只绑 127.0.0.1：这条通道能进对端内网。
 */
#include "okrp.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HP_MAX_HEAD 65536
#define HP_MAX_CHUNK 65536

static struct {
    int ls;
    int running;
    int port;
    char bind[64];
    int conns;
    int64_t bytes;
    pthread_t th;
    pthread_mutex_t m;
    int next_sid;
    int started;
} P = {.ls = -1, .next_sid = 100, .m = PTHREAD_MUTEX_INITIALIZER};

static int alloc_sid(void)
{
    pthread_mutex_lock(&P.m);
    int sid = P.next_sid++;
    if (P.next_sid > 32000) P.next_sid = 100;
    pthread_mutex_unlock(&P.m);
    return sid;
}

static void say(int c, int code, const char *msg)
{
    char b[160];
    int n = snprintf(b, sizeof b,
                     "HTTP/1.1 %d %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     code, msg, strlen(msg) + 1, msg);
    write(c, b, (size_t)n);
}

/* 读首包（到空行） */
static int read_head(int c, uint8_t *head, size_t cap, size_t *hlen)
{
    size_t got = 0;
    while (got < cap) {
        ssize_t r = read(c, head + got, cap - got);
        if (r <= 0) break;
        got += (size_t)r;
        if (memmem(head, got, "\r\n\r\n", 4)) break;
        if (got > 4 && memmem(head, got, "\n\n", 2)) break;
    }
    *hlen = got;
    return got ? 0 : -1;
}

typedef struct { int c; int sid; } pump_arg;

static void *up_pump(void *arg)      /* 客户端 → 远端 */
{
    pump_arg *a = (pump_arg *)arg;
    uint8_t buf[HP_MAX_CHUNK];
    while (P.running) {
        ssize_t n = read(a->c, buf, sizeof buf);
        if (n <= 0) break;
        if (ok_mux_stream_send(a->sid, buf, (size_t)n) != 0) break;
        P.bytes += n;
    }
    ok_mux_stream_close(a->sid);
    shutdown(a->c, SHUT_RD);
    return NULL;
}

static void *down_pump(void *arg)     /* 远端 → 客户端 */
{
    pump_arg *a = (pump_arg *)arg;
    uint8_t buf[HP_MAX_CHUNK];
    int idle = 0;
    while (P.running) {
        ssize_t n = ok_mux_stream_recv(a->sid, 800, buf, sizeof buf);
        if (n < 0) break;
        if (n == 0) {
            if (++idle > 30 && ok_mux_stream_state(a->sid) != 1) break;
            continue;
        }
        idle = 0;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(a->c, buf + off, (size_t)(n - off));
            if (w <= 0) goto done;
            off += w;
        }
        P.bytes += n;
    }
done:
    shutdown(a->c, SHUT_RDWR);
    return NULL;
}

/* 用多路流打一条到 host:port 的通道，等流建立 */
static int open_tunnel(int sid, const char *host, int port, int timeout_ms)
{
    if (ok_mux_stream_open_host(sid, host, port) != 0) return -1;
    for (int i = 0; i < timeout_ms / 50; i++) {
        int st = ok_mux_stream_state(sid);
        if (st == 1) return 0;
        if (st == 2) return -2;
        usleep(50000);
    }
    return -3;
}

static void *client_main(void *arg)
{
    int c = (int)(intptr_t)arg;
    uint8_t head[HP_MAX_HEAD];
    size_t hn = 0;
    struct timeval tv = {60, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    if (read_head(c, head, sizeof head, &hn) != 0) { close(c); return NULL; }

    /* 请求行 */
    char *line_end = strstr((char *)head, "\r\n");
    if (!line_end) line_end = strchr((char *)head, '\n');
    size_t ll = line_end ? (size_t)(line_end - (char *)head) : hn;
    char first[512];
    snprintf(first, sizeof first, "%.*s", (int)(ll < 511 ? ll : 511), (char *)head);

    char method[32] = "", target[512] = "", ver[32] = "";
    if (sscanf(first, "%31s %511s %31s", method, target, ver) < 3) {
        say(c, 400, "Bad Request");
        close(c);
        return NULL;
    }
    for (char *p = method; *p; p++) *p = (char)toupper(*p);

    uint8_t *rest = head + (line_end ? ll + (head[ll] == '\r' ? 2 : 1) : ll);
    /* 头结束之后的数据（CONNECT 的早发 body） */
    uint8_t *body = NULL;
    size_t bodylen = 0;
    uint8_t *hdr_end = memmem(head, hn, "\r\n\r\n", 4);
    if (!hdr_end) hdr_end = memmem(head, hn, "\n\n", 2);
    if (hdr_end) {
        body = hdr_end + (hdr_end[0] == '\r' ? 4 : 2);
        bodylen = hn - (size_t)(body - head);
    }

    if (strcmp(method, "CONNECT") == 0) {
        char host[128] = "";
        int port = 443;
        char *colon = strrchr(target, ':');
        if (colon) { snprintf(host, sizeof host, "%.*s", (int)(colon - target), target); port = atoi(colon + 1); }
        else snprintf(host, sizeof host, "%s", target);
        int sid = alloc_sid();
        int rc = open_tunnel(sid, host, port, 10000);
        if (rc != 0) {
            say(c, 502, rc == -2 ? "Backend refused" : (rc == -3 ? "Backend timeout" : "No tunnel"));
            close(c);
            return NULL;
        }
        P.conns++;
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        write(c, ok, strlen(ok));
        if (body && bodylen) ok_mux_stream_send(sid, body, bodylen);

        pump_arg *pa = malloc(sizeof *pa), *pb = malloc(sizeof *pb);
        if (!pa || !pb) { free(pa); free(pb); close(c); return NULL; }
        pa->c = c; pa->sid = sid;
        pb->c = c; pb->sid = sid;
        pthread_t tu, td;
        pthread_create(&td, NULL, down_pump, pb);
        pthread_create(&tu, NULL, up_pump, pa);
        pthread_join(tu, NULL);
        pthread_join(td, NULL);
        free(pa); free(pb);
        close(c);
        return NULL;
    }

    /* GET http://host/path */
    if (strncasecmp(target, "http://", 7) == 0) {
        char hostport[256] = "", path[512] = "/";
        char *p = target + 7;
        char *slash = strchr(p, '/');
        if (slash) {
            snprintf(hostport, sizeof hostport, "%.*s", (int)(slash - p), p);
            snprintf(path, sizeof path, "%s", slash);
        } else snprintf(hostport, sizeof hostport, "%s", p);
        char host[128] = "";
        int port = 80;
        char *colon = strrchr(hostport, ':');
        if (colon) { snprintf(host, sizeof host, "%.*s", (int)(colon - hostport), hostport); port = atoi(colon + 1); }
        else snprintf(host, sizeof host, "%s", hostport);

        int sid = alloc_sid();
        if (open_tunnel(sid, host, port, 10000) != 0) {
            say(c, 502, "Bad Gateway");
            close(c);
            return NULL;
        }
        P.conns++;
        /* 改写请求行 + 转发剩余头 */
        char out[HP_MAX_HEAD];
        size_t o = (size_t)snprintf(out, sizeof out, "%s %s %s\r\n", method, path, ver);
        size_t rl = hn - (size_t)(rest - head);
        if (o + rl < sizeof out) { memcpy(out + o, rest, rl); o += rl; }
        ok_mux_stream_send(sid, (uint8_t *)out, o);

        pump_arg *pb = malloc(sizeof *pb);
        if (!pb) { close(c); return NULL; }
        pb->c = c; pb->sid = sid;
        down_pump(pb);
        ok_mux_stream_close(sid);
        free(pb);
        close(c);
        return NULL;
    }

    say(c, 400, "Bad Request: only http:// or CONNECT");
    close(c);
    return NULL;
}

static void *serve_main(void *arg)
{
    (void)arg;
    while (P.running) {
        int c = accept(P.ls, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR) continue;
            continue;
        }
        pthread_t t;
        if (pthread_create(&t, NULL, client_main, (void *)(intptr_t)c) == 0)
            pthread_detach(t);
        else close(c);
    }
    return NULL;
}

int ok_proxy_start(int port, const char *bindip)
{
    if (P.started) return 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    const char *ip = bindip && *bindip ? bindip : "127.0.0.1";
    snprintf(P.bind, sizeof P.bind, "%s", ip);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(fd, 64) != 0) {
        close(fd);
        return -1;
    }
    P.ls = fd;
    P.running = 1;
    struct sockaddr_in got;
    socklen_t gl = sizeof got;
    getsockname(fd, (struct sockaddr *)&got, &gl);
    P.port = ntohs(got.sin_port);
    pthread_create(&P.th, NULL, serve_main, NULL);
    P.started = 1;
    ok_log("info", "HTTP 代理监听 %s:%d", P.bind, P.port);
    return 0;
}

void ok_proxy_stop(void)
{
    if (!P.started) return;
    P.running = 0;
    if (P.ls >= 0) { shutdown(P.ls, SHUT_RDWR); }
    pthread_join(P.th, NULL);
    if (P.ls >= 0) { close(P.ls); P.ls = -1; }
    P.started = 0;
}

void ok_proxy_stat(int *port, int *conns, int64_t *bytes)
{
    if (port) *port = P.port;
    if (conns) *conns = P.conns;
    if (bytes) *bytes = P.bytes;
}
