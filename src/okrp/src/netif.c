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
