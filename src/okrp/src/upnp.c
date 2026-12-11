/* src/upnp.c —— IGD（Internet Gateway Device）端口映射
 *
 * 用途：客户端本地监听端口要对外可达、但机器又在 NAT 后面时，用 UPnP 让路由器
 * 自动开一个外网端口映射到本机内网 IP。对应 okgnb 的 upnp 子命令。
 *
 * 实现（全手写，不依赖 miniupnpc）：
 *   1) SSDP 组播 M-SEARCH 到 239.255.255.250:1900，从响应头里取 LOCATION
 *   2) HTTP GET 设备描述 XML，找出 WANIPConnection / WANPPPConnection 的 controlURL
 *   3) SOAP POST 调 AddPortMapping / DeletePortMapping / GetExternalIPAddress
 */
#include "okrp.h"
#include <netdb.h>
#include <time.h>

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define SSDP_ADDR "239.255.255.250"
#define SSDP_PORT 1900

typedef struct {
    int mapped;
    int ext_port, in_port;
    char proto[8];
    char ext_ip[46];
    char ctl[256];
    char svc[128];
    char local_ip[46];
    char client_ip[46];
    int client_public;
    char last_err[128];
    int ttl;
} upnp_state_t;

static upnp_state_t U;
static pthread_mutex_t U_lk = PTHREAD_MUTEX_INITIALIZER;

/* 本机第一个非回环 IPv4 */
static int local_ipv4(char *out, size_t cap)
{
    struct ifaddrs *ifa = NULL, *p;
    if (getifaddrs(&ifa) != 0) return -1;
    int rc = -1;
    for (p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
        inet_ntop(AF_INET, &sa->sin_addr, out, cap);
        rc = 0;
        break;
    }
    freeifaddrs(ifa);
    return rc;
}

static int http_get(const char *url, char *out, size_t cap)
{
    char host[96] = "", path[256] = "/";
    int port = 80;
    const char *p = url;
    if (!strncmp(p, "http://", 7)) p += 7;
    const char *slash = strchr(p, '/');
    if (slash) {
        snprintf(path, sizeof path, "%s", slash);
        size_t hl = (size_t)(slash - p);
        if (hl >= sizeof host) return -1;
        memcpy(host, p, hl);
        host[hl] = 0;
    } else {
        snprintf(host, sizeof host, "%s", p);
    }
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = 0;
        port = atoi(colon + 1);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    char req[512];
    int rl = snprintf(req, sizeof req,
                      "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: okrp/0.6 UPnP/1.0\r\n"
                      "Connection: close\r\n\r\n", path, host, port);
    if (send(fd, req, (size_t)rl, 0) != rl) { close(fd); return -1; }
    size_t got = 0;
    while (got < cap - 1) {
        ssize_t r = recv(fd, out + got, cap - 1 - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    out[got] = 0;
    return 0;
}

/* 域名 + TCP 请求：http_get 只吃字面 IP，这里要解析域名 */
static int http_get_host(const char *host, const char *path, char *out, size_t cap)
{
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "80", &hints, &ai) != 0 || !ai) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { freeaddrinfo(ai); return -1; }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
        freeaddrinfo(ai); close(fd); return -1;
    }
    freeaddrinfo(ai);
    char req[512];
    int rl = snprintf(req, sizeof req,
                      "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: okrp/0.6\r\nConnection: close\r\n\r\n",
                      path, host);
    if (send(fd, req, (size_t)rl, 0) != rl) { close(fd); return -1; }
    size_t got = 0;
    while (got < cap - 1) {
        ssize_t r = recv(fd, out + got, cap - 1 - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    out[got] = 0;
    return 0;
}

/* 查本机出口公网 IP（明文 HTTP 多源，结果缓存 5 分钟）；失败返回 -1 */
int ok_pub_ip_lookup(char *out, size_t cap)
{
    static char cache[46];
    static time_t cache_ts;
    if (cache[0] && time(NULL) - cache_ts < 300) {
        snprintf(out, cap, "%s", cache);
        return 0;
    }
    struct { const char *host, *path, *key; } src[] = {
        { "cloudflare.com", "/cdn-cgi/trace", "ip=" },
        { "ip.sb", "/", NULL },
    };
    char buf[4096];
    for (size_t i = 0; i < sizeof src / sizeof src[0]; i++) {
        if (http_get_host(src[i].host, src[i].path, buf, sizeof buf) != 0) continue;
        char *body = strstr(buf, "\r\n\r\n");
        if (!body) continue;
        body += 4;
        const char *p = body;
        if (src[i].key) {
            p = strstr(body, src[i].key);
            if (!p) continue;
            p += strlen(src[i].key);
        }
        size_t n = strcspn(p, "\r\n \t");
        if (n < 7 || n > 45) continue;
        snprintf(cache, sizeof cache, "%.*s", (int)n, p);
        cache_ts = time(NULL);
        snprintf(out, cap, "%s", cache);
        return 0;
    }
    return -1;
}

/* 从设备描述里挑一个 WANIPConnection:1（其次 WANPPPConnection:1）的 controlURL */
static int pick_control(const char *xml, char *svc, size_t svc_cap, char *ctl, size_t ctl_cap)
{
    const char *types[2] = { "WANIPConnection:1", "WANPPPConnection:1" };
    for (int k = 0; k < 2; k++) {
        const char *p = xml;
        while ((p = strstr(p, types[k])) != NULL) {
            /* 该 serviceType 之后找 controlURL */
            const char *cu = strstr(p, "<controlURL>");
            const char *next = strstr(p, "<serviceType>");
            if (!cu || (next && cu > next)) { p += strlen(types[k]); continue; }
            cu += 12;
            const char *ce = strstr(cu, "</controlURL>");
            if (!ce) break;
            size_t n = (size_t)(ce - cu);
            if (n >= ctl_cap) n = ctl_cap - 1;
            memcpy(ctl, cu, n);
            ctl[n] = 0;
            snprintf(svc, svc_cap, "urn:schemas-upnp-org:service:%s", types[k]);
            return 0;
        }
    }
    return -1;
}

/* 这个 IP 是不是本机自己的某个接口地址（用来判断"本机就在公网侧"） */
static int local_ip_match(const char *ip)
{
struct ifaddrs *ifa = NULL, *p;
if (!ip || !*ip || getifaddrs(&ifa) != 0) return 0;
int hit = 0;
char buf[46];
for (p = ifa; p; p = p->ifa_next) {
    if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
    struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
    inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof buf);
    if (!strcmp(buf, ip)) { hit = 1; break; }
}
freeifaddrs(ifa);
return hit;
}

int ok_upnp_discover(char *loc, size_t cap, int timeout_ms)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
/* 组播出口指到通网的那块网卡；bind 到具体 IP 会让本机回环收不到自己发的组播 */
    char lip[46] = "0.0.0.0";
    local_ipv4(lip, sizeof lip);
    struct in_addr li;
    inet_pton(AF_INET, lip, &li);
    /* 默认让内核按路由选网卡；OKRP_UPNP_IF<ip> 可强制指定 */
    const char *forced = getenv("OKRP_UPNP_IF");
    if ((forced && *forced) || getenv("OKRP_UPNP_FORCE_IF")) {
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &li, sizeof li);
    }
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &(unsigned char){ 1 }, 1);
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &(unsigned char){ 2 }, 1);
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    bind(fd, (struct sockaddr *)&la, sizeof la);

    const char *msearch =
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\nMX: 3\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(SSDP_PORT);
    inet_pton(AF_INET, SSDP_ADDR, &dst.sin_addr);
    sendto(fd, msearch, strlen(msearch), 0, (struct sockaddr *)&dst, sizeof dst);

    int hit = 0;
    char buf[2048];
    while (!hit) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t r = recvfrom(fd, buf, sizeof buf - 1, 0, (struct sockaddr *)&from, &fl);
        if (r <= 0) break;
        buf[r] = 0;
        /* LOCATION: http://... */
        char *p = strstr(buf, "LOCATION:");
        if (!p) p = strstr(buf, "Location:");
        if (!p) continue;
        p += 9;
        while (*p == ' ') p++;
        char *e = p;
        while (*e && *e != '\r' && *e != '\n') e++;
        size_t n = (size_t)(e - p);
        if (n >= cap) n = cap - 1;
        memcpy(loc, p, n);
        loc[n] = 0;
        hit = 1;
    }
    close(fd);
    return hit ? 0 : -1;
}

/* 发现 + 拿到 controlURL；缓存起来给后续 map/unmap 用 */
static int ensure_gateway(void)
{
    if (U.ctl[0]) return 0;
    char loc[256] = "";
    if (ok_upnp_discover(loc, sizeof loc, 3000) != 0) {
        snprintf(U.last_err, sizeof U.last_err, "SSDP 没找到 IGD");
        return -1;
    }
    char *xml = malloc(64 * 1024);
    if (!xml) return -1;
    if (http_get(loc, xml, 64 * 1024) != 0) {
        free(xml);
        snprintf(U.last_err, sizeof U.last_err, "取设备描述失败 %s", loc);
        return -1;
    }
    char body_tmp[1024];
    if (pick_control(xml, U.svc, sizeof U.svc, body_tmp, sizeof body_tmp) != 0) {
        free(xml);
        snprintf(U.last_err, sizeof U.last_err, "描述里没有 WANIPConnection");
        return -1;
    }
    /* controlURL 可能是相对路径，拼上 LOCATION 的 scheme://host */
    if (body_tmp[0] == '/') {
        char base[160];
        const char *s = strstr(loc, "://");
        const char *path = s ? strchr(s + 3, '/') : NULL;
        size_t bl = path ? (size_t)(path - loc) : strlen(loc);
        if (bl >= sizeof base) bl = sizeof base - 1;
        memcpy(base, loc, bl);
        base[bl] = 0;
        snprintf(U.ctl, sizeof U.ctl, "%s%s", base, body_tmp);
    } else if (!strncmp(body_tmp, "http://", 7)) {
        snprintf(U.ctl, sizeof U.ctl, "%s", body_tmp);
    } else {
        snprintf(U.ctl, sizeof U.ctl, "%s/%s", loc, body_tmp);
    }
    free(xml);
    return 0;
}

/* 发一个 SOAP 动作，out 收响应体 */
static int soap(const char *action, const char *body, char *out, size_t cap)
{
    if (ensure_gateway() != 0) return -1;
    char url[256] = "", host[96] = "", path[128] = "/";
    snprintf(url, sizeof url, "%s", U.ctl);
    const char *p = url;
    if (!strncmp(p, "http://", 7)) p += 7;
    const char *slash = strchr(p, '/');
    size_t hl = slash ? (size_t)(slash - p) : strlen(p);
    if (hl >= sizeof host) hl = sizeof host - 1;
    memcpy(host, p, hl);
    host[hl] = 0;
    int port = 80;
    char *colon = strchr(host, ':');
    if (colon) { *colon = 0; port = atoi(colon + 1); }
    if (slash) snprintf(path, sizeof path, "%s", slash);

    char env[4096];
    int bl = snprintf(env, sizeof env,
        "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:%s xmlns:u=\"%s\">%s</u:%s></s:Body></s:Envelope>\r\n",
        action, U.svc, body, action);
    if (bl <= 0 || bl >= (int)sizeof env) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    char head[512];
    int hl2 = snprintf(head, sizeof head,
        "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPACTION: \"%s#%s\"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
        path, host, port, U.svc, action, bl);
    if (send(fd, head, (size_t)hl2, 0) != hl2 || send(fd, env, (size_t)bl, 0) != bl) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    if (out && cap) {
        while (got < cap - 1) {
            ssize_t r = recv(fd, out + got, cap - 1 - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        out[got] = 0;
    }
    close(fd);
    if (!out) return 0;
    /* 200 才算成功；SOAP fault 是 500 */
    char *sp = strstr(out, "HTTP/1.");
    if (sp && (sp = strchr(sp, ' '))) {
        int code = atoi(sp + 1);
        if (code != 200) {
            snprintf(U.last_err, sizeof U.last_err, "%s HTTP %d", action, code);
            return -2;
        }
        return 0;
    }
    snprintf(U.last_err, sizeof U.last_err, "%s 无 HTTP 响应头", action);
    return -1;
}

static int add_mapping(int ext_port, int in_port, const char *client, int ttl)
{
    char body[768];
    snprintf(body, sizeof body,
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort>"
        "<NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>okrp</NewPortMappingDescription>"
        "<NewLeaseDuration>%d</NewLeaseDuration>",
        ext_port, U.proto, in_port, client, ttl);
    return soap("AddPortMapping", body, NULL, 0);
}

int ok_upnp_map(int ext_port, int in_port, const char *proto, int ttl,
                const char *client_ip, char *desc, size_t cap)
{
    pthread_mutex_lock(&U_lk);
    U.ext_port = ext_port;
    U.in_port = in_port;
    U.ttl = ttl;
    snprintf(U.proto, sizeof U.proto, "%s", proto && *proto ? proto : "TCP");
    if (local_ipv4(U.local_ip, sizeof U.local_ip) != 0) {
        snprintf(U.last_err, sizeof U.last_err, "取不到本机 IPv4");
        pthread_mutex_unlock(&U_lk);
        return -1;
    }
    /* 先问网关要外网 IP：如果它就等于本机某个网卡地址，说明本机在公网侧，
       优先用这个公网 IP 去申请（有些网关只接受"我能回指的"地址）。 */
    char ext_ip[46] = "";
    {
        char out[2048] = "";
        if (soap("GetExternalIPAddress", "<></>", out, sizeof out) == 0) {
            char *q = strstr(out, "<NewExternalIPAddress>");
            if (q) {
                q += 22;
                char *e2 = strstr(q, "</NewExternalIPAddress>");
                if (e2) {
                    size_t n = (size_t)(e2 - q);
                    if (n >= sizeof ext_ip) n = sizeof ext_ip - 1;
                    memcpy(ext_ip, q, n);
                    ext_ip[n] = 0;
                }
            }
        }
    }
    snprintf(U.ext_ip, sizeof U.ext_ip, "%s", ext_ip);
    /* 网关报的外网 IP 就是本机某块网卡的地址 → 本机已在公网侧，这次映射等于
       让网关把自己这个公网地址的端口放行，别当成 NAT 穿透用。 */
    int pub = ext_ip[0] && local_ip_match(ext_ip);

    const char *try1 = NULL; const char *try2 = NULL;
    if (client_ip && *client_ip) {
        try1 = client_ip;
        try2 = pub ? ext_ip : U.local_ip;
    } else if (pub) {
        try1 = ext_ip;          /* 本机有公网 IP：先向公网 IP 申请 */
        try2 = U.local_ip;
    } else {
        try1 = U.local_ip;
        try2 = NULL;
    }
    snprintf(U.client_ip, sizeof U.client_ip, "%s", try1);
    U.client_public = pub;
    int rc = add_mapping(ext_port, in_port, try1, ttl);
    if (rc != 0 && try2 && strcmp(try2, try1) != 0) {
        snprintf(U.client_ip, sizeof U.client_ip, "%s", try2);
        rc = add_mapping(ext_port, in_port, try2, ttl);
    }
    if (rc != 0) {
        snprintf(U.last_err, sizeof U.last_err, "AddPortMapping 被网关拒绝（端口可能已被占用，或该网关不认这个内网客户端地址）");
        pthread_mutex_unlock(&U_lk);
        return -1;
    }
    U.mapped = 1;
    U.last_err[0] = 0;
    if (desc && cap)
        snprintf(desc, cap,
                 "{\"ok\":true,\"ext\":%d,\"in\":%d,\"proto\":\"%s\",\"client\":\"%s\","
                 "\"public\":%d,\"ext_ip\":\"%s\",\"ttl\":%d}",
                 ext_port, in_port, U.proto, U.client_ip, pub, U.ext_ip, ttl);
    pthread_mutex_unlock(&U_lk);
    return 0;
}

int ok_upnp_unmap(int ext_port, const char *proto)
{
    pthread_mutex_lock(&U_lk);
    char body[384];
    snprintf(body, sizeof body,
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol>", ext_port, proto && *proto ? proto : "TCP");
    int rc = soap("DeletePortMapping", body, NULL, 0);
    if (rc == 0 && (U.mapped && U.ext_port == ext_port)) U.mapped = 0;
    pthread_mutex_unlock(&U_lk);
    return rc;
}

int ok_upnp_have(void) { return U.ctl[0] != 0 && U.svc[0] != 0; }

void ok_upnp_last_err(char *out, size_t cap) { snprintf(out, cap, "%s", U.last_err); }

int ok_upnp_ext_ip(char *ip, size_t cap)
{
    pthread_mutex_lock(&U_lk);
    if (ensure_gateway() != 0) {
        pthread_mutex_unlock(&U_lk);
        return -1;
    }
    char out[2048] = "";
    if (soap("GetExternalIPAddress", "<></>", out, sizeof out) != 0) {
        pthread_mutex_unlock(&U_lk);
        return -1;
    }
    char *p = strstr(out, "<NewExternalIPAddress>");
    if (!p) { pthread_mutex_unlock(&U_lk); return -1; }
    p += 22;
    char *e = strstr(p, "</NewExternalIPAddress>");
    if (!e) { pthread_mutex_unlock(&U_lk); return -1; }
    size_t n = (size_t)(e - p);
    if (n >= cap) n = cap - 1;
    memcpy(ip, p, n);
    ip[n] = 0;
    snprintf(U.ext_ip, sizeof U.ext_ip, "%s", ip);
    pthread_mutex_unlock(&U_lk);
    return 0;
}

void ok_upnp_stat(char *desc, size_t cap)
{
    /* 出口公网 IP 在锁外查（可能几秒），查不到就 -1 */
    char pub[46] = "";
    int have_pub = ok_pub_ip_lookup(pub, sizeof pub) == 0;

    pthread_mutex_lock(&U_lk);
    int dn = -1;
    if (have_pub && U.ext_ip[0]) dn = strcmp(pub, U.ext_ip) ? 1 : 0;
    snprintf(desc, cap,
             "{\"ok\":true,\"mapped\":%d,\"ext\":%d,\"in\":%d,\"proto\":\"%s\",\"local\":\"%s\","
             "\"client\":\"%s\",\"public\":%d,\"ext_ip\":\"%s\",\"pub_ip\":\"%s\",\"double_nat\":%d,"
             "\"ctl\":\"%s\",\"ttl\":%d}",
             U.mapped, U.ext_port, U.in_port, U.proto, U.local_ip, U.client_ip, U.client_public,
             U.ext_ip, pub, dn, U.ctl, U.ttl);
    if (U.last_err[0]) {
        size_t n = strlen(desc);
        if (n && desc[n - 1] == '}')
            snprintf(desc + n - 1, cap - n + 1, ",\"err\":\"%.*s\"}", (int)(cap - n), U.last_err);
    }
    pthread_mutex_unlock(&U_lk);
}

int ok_upnp_port(int *ext, int *in, char *proto, size_t cap)
{
    pthread_mutex_lock(&U_lk);
    if (!U.mapped) { pthread_mutex_unlock(&U_lk); return -1; }
    if (ext) *ext = U.ext_port;
    if (in) *in = U.in_port;
    if (proto) snprintf(proto, cap, "%s", U.proto);
    pthread_mutex_unlock(&U_lk);
    return 0;
}
