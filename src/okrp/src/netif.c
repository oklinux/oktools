/* netif.c —— 本机 IPv4 接口枚举与 GNB 虚拟网卡识别（对齐 okrp_netif.py） */
#include "okrp.h"
#include <stdlib.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define IFF_POINTOPOINT_ 0x10
#define GNB_MTU_HINT     1280

static const char *GNB_PREFIX[] = {"gnb", "opengnb", NULL};

static int is_gnb_name(const char *name)
{
    for (int i = 0; GNB_PREFIX[i]; i++)
        if (strncmp(name, GNB_PREFIX[i], strlen(GNB_PREFIX[i])) == 0) return 1;
    return 0;
}

static int ioctl_addr(int fd, const char *name, unsigned long req, char *out, size_t cap)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, req, &ifr) != 0) { out[0] = 0; return -1; }
    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    if (!inet_ntop(AF_INET, &sa->sin_addr, out, (size_t)cap)) out[0] = 0;
    return 0;
}

static int read_mtu(const char *name)
{
    char p[128], buf[16];
    snprintf(p, sizeof p, "/sys/class/net/%s/mtu", name);
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    int v = 0;
    if (fgets(buf, sizeof buf, f)) v = atoi(buf);
    fclose(f);
    return v;
}

int ok_netif_list(ok_if_t *out, int max)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct if_nameindex *idx = if_nameindex();
    int n = 0;
    if (idx) {
        for (struct if_nameindex *p = idx; p->if_index || p->if_name; p++) {
            if (n >= max) break;
            char addr[32] = "", mask[32] = "";
            ioctl_addr(fd, p->if_name, SIOCGIFADDR, addr, sizeof addr);
            ioctl_addr(fd, p->if_name, SIOCGIFNETMASK, mask, sizeof mask);
            if (!addr[0] || strcmp(addr, "127.0.0.1") == 0) continue;

            struct ifreq ifr;
            memset(&ifr, 0, sizeof ifr);
            strncpy(ifr.ifr_name, p->if_name, IFNAMSIZ - 1);
            int p2p = 0;
            if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0)
                p2p = (ifr.ifr_flags & IFF_POINTOPOINT_) ? 1 : 0;
            int mtu = read_mtu(p->if_name);

            ok_if_t *it = &out[n];
            memset(it, 0, sizeof *it);
            snprintf(it->name, sizeof it->name, "%s", p->if_name);
            snprintf(it->addr, sizeof it->addr, "%s", addr);
            snprintf(it->mask, sizeof it->mask, "%s", mask);
            uint32_t a = 0, m = 0;
            inet_pton(AF_INET, addr, &a);
            inet_pton(AF_INET, mask, &m);
            struct in_addr net = {a & m};
            inet_ntop(AF_INET, &net, it->net, sizeof it->net);
            it->mtu = mtu;
            it->p2p = p2p;
            it->gnb = is_gnb_name(p->if_name) ||
                      (!is_gnb_name(p->if_name) && p2p && mtu == GNB_MTU_HINT);
            n++;
        }
        if_freenameindex(idx);
    }
    close(fd);
    return n;
}

/* 地址是否落在某个 GNB 网段（extra 为逗号分隔的额外网段，可为 NULL） */
int ok_netif_is_gnb_ip(const char *ip, const char *extra_csv, char *hit, size_t cap)
{
    if (hit && cap) hit[0] = 0;
    ok_if_t ifs[32];
    int n = ok_netif_list(ifs, 32);
    uint32_t a = 0;
    if (inet_pton(AF_INET, ip, &a) != 1) return 0;
    a = ntohl(a);
    for (int i = 0; i < n; i++) {
        if (!ifs[i].gnb) continue;
        uint32_t na = 0, nm = 0;
        inet_pton(AF_INET, ifs[i].net, &na);
        inet_pton(AF_INET, ifs[i].mask, &nm);
        na = ntohl(na); nm = ntohl(nm);
        if ((a & nm) == na) {
            if (hit) snprintf(hit, cap, "%s/%s", ifs[i].net, ifs[i].mask);
            return 1;
        }
    }
    if (extra_csv && *extra_csv) {
        char buf[512];
        snprintf(buf, sizeof buf, "%s", extra_csv);
        char *save = NULL;
        for (char *tok = strtok_r(buf, ",;", &save); tok; tok = strtok_r(NULL, ",;", &save)) {
            while (*tok == ' ') tok++;
            char cidr[64];
            snprintf(cidr, sizeof cidr, "%s", tok);
            char *slash = strchr(cidr, '/');
            int prefix = 32;
            if (slash) { *slash = 0; prefix = atoi(slash + 1); }
            uint32_t na = 0;
            if (inet_pton(AF_INET, cidr, &na) != 1) continue;
            na = ntohl(na);
            uint32_t nm = prefix == 0 ? 0 : (prefix >= 32 ? 0xffffffffu : (0xffffffffu << (32 - prefix)));
            if ((a & nm) == (na & nm)) {
                if (hit) snprintf(hit, cap, "%s/%d", cidr, prefix);
                return 1;
            }
        }
    }
    return 0;
}

/* 通过 STUN 拿本机的公网出口地址 */
int ok_netif_public_ip(char *out, size_t cap)
{
    if (!out || cap < 8) return -1;
    out[0] = 0;
    char ip[46] = "";
    int pt = 0;
    if (ok_tstun_discover(0, NULL, 4000, ip, sizeof ip, &pt) != 0) return -1;
    if (!ip[0]) return -1;
    snprintf(out, cap, "%s", ip);
    return 0;
}

/* 本机网卡里有没有公网出口地址：有就是直接暴露在公网，没有就是在 NAT 后面。
   返回 1 一致（公网主机）、0 不一致（NAT 后）、-1 探测不到（未知）。 */
int ok_netif_is_public_host(void)
{
    static int cached = -2;
    if (cached != -2) return cached;
    char pub[46] = "";
    if (ok_netif_public_ip(pub, sizeof pub) != 0) { cached = -1; return -1; }
    ok_if_t ifs[16];
    int n = ok_netif_list(ifs, 16);
    cached = 0;
    for (int i = 0; i < n; i++)
        if (!strcmp(ifs[i].addr, pub)) { cached = 1; break; }
    if (cached == 1) return 1;
    /* 云主机弹性 IP：公网地址不在网卡上，但映射是一对一（NAT 不改写端口），
       外部本来就能主动连它，不该当成 NAT 后主机去主动穿。用同一个本地端口
       再探一次，映射端口没变就按公网主机处理；被改写则仍按 NAT 后。 */
    {
        char ip2[46] = "";
        int p2 = 0;
        if (ok_tstun_discover(45231, NULL, 3000, ip2, sizeof ip2, &p2) == 0 &&
            p2 == 45231 && ip2[0] && !strcmp(ip2, pub)) {
            ok_log("info", "公网地址 %s 不在网卡上，但端口映射保持（45231→45231），按公网主机处理", pub);
            cached = 1;
            return 1;
        }
    }
    return cached;
}

/* ---------------- 出口网卡：锁定 socket 走哪张卡 ------------- */

#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif

/* 1 = 物理网卡（/sys/class/net/<名>/device 存在），2 = ppp，0 = 其它虚拟口（tun/tap/bridge/gnb/lo 等） */
static int iface_kind(const char *name)
{
    if (strncmp(name, "ppp", 3) == 0) return 2;
    {
        char p[160];
        snprintf(p, sizeof p, "/sys/class/net/%s/device", name);
        if (access(p, F_OK) == 0) return 1;
    }
    return 0;
}

/* 可路由公网的 IPv4：排掉环回、私网、CGNAT 100.64/10、链路本地、全零、广播 */
static int ipv4_is_public(const char *ip)
{
    uint32_t a = 0;
    if (inet_pton(AF_INET, ip, &a) != 1) return 0;
    a = ntohl(a);
    if (a == 0 || a == 0xffffffffu) return 0;
    if ((a >> 24) == 127) return 0;
    if ((a >> 24) == 10) return 0;
    if ((a >> 20) == 0xac1) return 0;             /* 172.16/12 */
    if ((a >> 16) == 0xc0a8) return 0;            /* 192.168/16 */
    if ((a >> 22) == 0x191) return 0;             /* 100.64/10 */
    if ((a >> 16) == 0xa9fe) return 0;            /* 169.254/16 */
    return 1;
}

static char g_eg_name[32], g_eg_ip[32];
static int g_eg_ready, g_eg_pub;

/* 选出口网卡：物理网卡优先，带公网地址的优先；ppp 只在地址确为公网时才参选。
   结果缓存一次；OKRP_IFACE 可强制指定（给调试用，不需要就不填）。 */
int ok_netif_egress(char *name, size_t ncap, char *ip, size_t icap)
{
    if (!g_eg_ready) {
        g_eg_ready = 1;
        g_eg_name[0] = g_eg_ip[0] = 0;
        g_eg_pub = 0;
        ok_if_t ifs[16];
        int n = ok_netif_list(ifs, 16);
        const char *forced = getenv("OKRP_IFACE");
        if (forced && *forced) {
            for (int i = 0; i < n; i++)
                if (!strcmp(ifs[i].name, forced)) { snprintf(g_eg_ip, sizeof g_eg_ip, "%s", ifs[i].addr); break; }
            snprintf(g_eg_name, sizeof g_eg_name, "%s", forced);
            g_eg_pub = ipv4_is_public(g_eg_ip);
            ok_log("info", "出口网卡按 OKRP_IFACE 固定为 %s%s%s", g_eg_name,
                   g_eg_ip[0] ? " " : "", g_eg_ip);
        } else {
            int best = -1, score = 999, why_public = 0, why_kind = 0;
            char def[32] = "";
            ok_ident_default_iface(def, sizeof def);
            for (int i = 0; i < n; i++) {
                if (ifs[i].gnb) continue;                     /* GNB 隧道不当出口 */
                int k = iface_kind(ifs[i].name);
                if (!k) continue;                             /* 只认物理口和 ppp */
                int pub = ipv4_is_public(ifs[i].addr);
                int sc;
                if (k == 1) sc = pub ? 0 : 2;                 /* 物理：公网先，其次私网 */
                else { if (!pub) continue; sc = 1; }          /* ppp：非公网地址直接不参选 */
                sc = sc * 2 + (def[0] && strcmp(def, ifs[i].name) ? 1 : 0);  /* 同档优先默认路由那张 */
                if (sc < score) { best = i; score = sc; why_public = pub; why_kind = k; }
            }
            if (best >= 0) {
                snprintf(g_eg_name, sizeof g_eg_name, "%s", ifs[best].name);
                snprintf(g_eg_ip, sizeof g_eg_ip, "%s", ifs[best].addr);
                g_eg_pub = why_public;
                ok_log("info", "出口网卡 %s %s（%s，%s）", g_eg_name, g_eg_ip,
                       why_kind == 1 ? "物理口" : "ppp",
                       why_public ? "带公网地址" : "私网地址");
            } else {
                char def[32] = "";
                if (ok_ident_default_iface(def, sizeof def) == 0 && def[0]) {
                    for (int i = 0; i < n; i++)
                        if (!strcmp(ifs[i].name, def)) { snprintf(g_eg_ip, sizeof g_eg_ip, "%s", ifs[i].addr); break; }
                    snprintf(g_eg_name, sizeof g_eg_name, "%s", def);
                    ok_log("info", "没有物理口或公网 ppp，退到默认路由网卡 %s%s%s", g_eg_name,
                           g_eg_ip[0] ? " " : "", g_eg_ip);
                } else {
                    ok_log("info", "没有可选出口网卡，socket 交给系统路由");
                }
            }
        }
    }
    if (name && ncap) snprintf(name, ncap, "%s", g_eg_name);
    if (ip && icap) snprintf(ip, icap, "%s", g_eg_ip);
    return g_eg_name[0] ? 0 : -1;
}

/* 选中的出口地址本身是不是公网地址。绑源地址只在公网口上做：私网口绑源会把落到
   本机其它地址的入包挡在门外（比如 GNB 隧道的 10.80.x），得不偿失。 */
int ok_netif_egress_public(void)
{
    char n[32] = "", i[32] = "";
    if (ok_netif_egress(n, sizeof n, i, sizeof i) != 0) return 0;
    return g_eg_pub;
}

/* 铆住 socket 的出口：先 SO_BINDTOIFINDEX（内核 5.7+，不要特权），
   再 SO_BINDTODEVICE（需 CAP_NET_RAW）。都失败就返回 0，由调用方绑源地址兜底。 */
int ok_net_lock_fd(int fd)
{
    char name[32] = "", ip[32] = "";
    if (fd < 0) return 0;
    if (ok_netif_egress(name, sizeof name, ip, sizeof ip) != 0) return 0;
    {
        unsigned int idx = if_nametoindex(name);
        if (idx > 0 && setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &idx, sizeof idx) == 0) return 1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t)(strlen(name) + 1)) == 0) return 2;
    return 0;
}

/* ---------------- 内网地址列表（<key_dir>/lan.list） ---------------- */

/* 一行一条 `网卡:地址`；自动生成的行带 `#auto` 标记，刷新时只重写这些，
   人工加的行原样保留。它不进种子、不进签名，只作本机自述与上报用。 */
static char g_lan_dir[600];

void ok_lanlist_setdir(const char *dir)
{
    if (dir && dir[0]) snprintf(g_lan_dir, sizeof g_lan_dir, "%s", dir);
}

static void ltrim(char *s)
{
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
}

static void chomp(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
}

int ok_lanlist_lines(char out[][64], int max)
{
    char base[600] = "", path[700] = "";
    if (g_lan_dir[0]) snprintf(base, sizeof base, "%s", g_lan_dir);
    else if (ok_local_dir(base, sizeof base) != 0) return 0;
    snprintf(path, sizeof path, "%s/lan.list", base);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char ln[128];
    int n = 0;
    while (n < max && fgets(ln, sizeof ln, f)) {
        char *h = strchr(ln, '#');
        if (h) *h = 0;
        chomp(ln); ltrim(ln);
        if (!ln[0]) continue;
        snprintf(out[n], 64, "%s", ln);
        n++;
    }
    fclose(f);
    return n;
}

int ok_lanlist_sync(void)
{
    char dir[600] = "", path[700] = "";
    if (g_lan_dir[0]) snprintf(dir, sizeof dir, "%s", g_lan_dir);
    else if (ok_local_dir(dir, sizeof dir) != 0) return -1;
    snprintf(path, sizeof path, "%s/lan.list", dir);

    /* 先留人工行（不含 #auto 的非空行） */
    static char keep[32][128];
    int nk = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        char ln[128];
        while (nk < 32 && fgets(ln, sizeof ln, f)) {
            if (strstr(ln, "#auto")) continue;
            chomp(ln); ltrim(ln);
            if (!ln[0]) continue;
            snprintf(keep[nk++], sizeof keep[0], "%s", ln);
        }
        fclose(f);
    }

    ok_if_t ifs[16];
    int ni = ok_netif_list(ifs, 16);
    f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "# 本机内网地址列表，一行一条 网卡:地址；带 #auto 的行每次启动重写，人工行保留\n");
    for (int i = 0; i < nk; i++) fprintf(f, "%s\n", keep[i]);
    int na = 0;
    for (int i = 0; i < ni; i++) {
        const char *a = ifs[i].addr;
        if (!a || !a[0]) continue;
        if (!strncmp(a, "127.", 4) || !strcmp(a, "::1") || !strcmp(a, "0.0.0.0")) continue;
        fprintf(f, "%s:%s  #auto\n", ifs[i].name, a);
        na++;
    }
    fclose(f);
    ok_log("info", "内网地址列表 %s：人工 %d 条 + 自动 %d 条", path, nk, na);
    return nk + na;
}

int ok_lanlist_text(char *out, size_t cap)
{
    static char ln[16][64];
    int n = ok_lanlist_lines(ln, 16);
    size_t o = 0;
    if (cap) out[0] = 0;
    for (int i = 0; i < n && o < cap; i++)
        o += (size_t)snprintf(out + o, cap - o, "%s%s", i ? "|" : "", ln[i]);
    return n;
}
