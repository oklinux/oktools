/* ident.c —— 设备标识：默认路由网卡 → 物理网卡 → MAC 哈希（对齐 okrp_ident.py） */
#include "okrp.h"
#include <sys/random.h>
#include <stdlib.h>

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *VIRT[] = {
    "lo", "gnb", "opengnb", "docker", "veth", "br-", "virbr", "tun", "tap",
    "wg", "vmnet", "zt", "tailscale", "utun", "dummy", "bond", "vlan",
    "sit", "ip6", "gre", "erspan", "nflog", "ifb", "macvlan", "ipvlan",
    "vxlan", "ppp", NULL
};

static int is_virtual(const char *n)
{
    char low[64];
    snprintf(low, sizeof low, "%s", n);
    for (char *p = low; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
    for (int i = 0; VIRT[i]; i++) {
        if (strcmp(VIRT[i], "lo") == 0) {
            if (strcmp(low, "lo") == 0 || strcmp(low, "lo0") == 0) return 1;
            continue;
        }
        if (strncmp(low, VIRT[i], strlen(VIRT[i])) == 0) return 1;
    }
    return 0;
}

static int read_line(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(out, (int)cap, f)) { fclose(f); return -1; }
    fclose(f);
    size_t n = strlen(out);
    while (n && (out[n - 1] == '\n' || out[n - 1] == ' ')) out[--n] = 0;
    return 0;
}

/* 读 MAC，规范化成 aa:bb:cc:dd:ee:ff；全零返回空 */
int ok_ident_mac(const char *name, char *out, size_t cap)
{
    char p[128], raw[64] = "";
    snprintf(p, sizeof p, "/sys/class/net/%s/address", name);
    if (read_line(p, raw, sizeof raw) != 0) { out[0] = 0; return -1; }
    char hex[13];
    int hn = 0;
    for (char *q = raw; *q; q++) {
        if (*q == ':') continue;
        if ((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F')) {
            if (hn < 12) hex[hn++] = (char)((*q >= 'A' && *q <= 'F') ? *q + 32 : *q);
        }
    }
    if (hn != 12) { out[0] = 0; return -1; }
    hex[12] = 0;
    if (strcmp(hex, "000000000000") == 0) { out[0] = 0; return -1; }
    snprintf(out, cap, "%.2s:%.2s:%.2s:%.2s:%.2s:%.2s",
             hex, hex + 2, hex + 4, hex + 6, hex + 8, hex + 10);
    return 0;
}

/* /proc/net/route 里有默认路由的接口（dest=00000000 且 RTF_UP） */
int ok_ident_default_iface(char *out, size_t cap)
{
    out[0] = 0;
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return -1;
    char line[256];
    if (!fgets(line, sizeof line, f)) { fclose(f); return -1; }   /* 表头 */
    int best_metric = -1;
    while (fgets(line, sizeof line, f)) {
        char iface[64], dest[16], flags_s[16], metric_s[32];
        if (sscanf(line, "%63s %15s %*s %15s %*s %*s %31s", iface, dest, flags_s, metric_s) != 4)
            continue;
        if (strcmp(dest, "00000000") != 0) continue;
        unsigned flags = (unsigned)strtoul(flags_s, NULL, 16);
        if (!(flags & 0x1)) continue;
        int metric = atoi(metric_s);
        if (best_metric < 0 || metric < best_metric) {
            best_metric = metric;
            snprintf(out, cap, "%s", iface);
        }
    }
    fclose(f);
    return out[0] ? 0 : -1;
}

/* 代表本机的那块网卡：默认路由 → 物理网卡 → 其它非虚拟 */
int ok_ident_primary_iface(char *out, size_t cap)
{
    out[0] = 0;
    char def[64] = "", mac[32];
    ok_ident_default_iface(def, sizeof def);
    if (def[0] && !is_virtual(def) && ok_ident_mac(def, mac, sizeof mac) == 0) {
        snprintf(out, cap, "%s", def);
        return 0;
    }
    char names[64][32];
    int n = 0;
    FILE *f = popen("ls /sys/class/net 2>/dev/null", "r");
    if (f) {
        char line[64];
        while (n < 64 && fgets(line, sizeof line, f)) {
            size_t l = strlen(line);
            while (l && (line[l - 1] == '\n' || line[l - 1] == ' ')) line[--l] = 0;
            if (l) snprintf(names[n++], 32, "%s", line);
        }
        pclose(f);
    }
    char first[64] = "";
    for (int i = 0; i < n; i++) {
        if (is_virtual(names[i])) continue;
        if (ok_ident_mac(names[i], mac, sizeof mac) != 0) continue;
        char dev[160];
        snprintf(dev, sizeof dev, "/sys/class/net/%s/device", names[i]);
        struct stat st;
        if (stat(dev, &st) == 0) { snprintf(out, cap, "%s", names[i]); return 0; }
        if (!first[0]) snprintf(first, sizeof first, "%s", names[i]);
    }
    if (first[0]) { snprintf(out, cap, "%s", first); return 0; }
    if (def[0]) { snprintf(out, cap, "%s", def); return 0; }
    return -1;
}

/* 本机标识 = base32(sha256("okrp-id1"|hex(salt)|mac)[:8])，13 字符小写。
   盐取本机私钥种子，目的：MAC 只有 48 位，任何公开盐都能离线枚举反推 MAC；
   用私钥做盐后，外人既算不出该 ID，也无法由 ID 反查 MAC，配置里只出现结果。 */
int ok_ident_mac_id_ex(const char *mac, const uint8_t *salt, size_t saltlen,
                       char *out, size_t cap)
{
    static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
    if (out && cap) out[0] = 0;
    if (!mac || !mac[0] || !salt || !saltlen || !out || cap < 14) return -1;
    char salt_hex[65];
    ok_hex(salt, saltlen > 32 ? 32 : saltlen, salt_hex);
    char buf[160];
    snprintf(buf, sizeof buf, "okrp-id1|%s|%s", salt_hex, mac);
    uint8_t h[32];
    if (ok_sha256((const uint8_t *)buf, strlen(buf), h) != 0) return -1;
    uint32_t acc = 0;
    int bits = 0, oi = 0;
    for (int i = 0; i < 8 && oi + 1 < (int)cap; i++) {
        acc = (acc << 8) | h[i];
        bits += 8;
        while (bits >= 5 && oi + 1 < (int)cap) {
            bits -= 5;
            out[oi++] = B32[(acc >> bits) & 31];
        }
    }
    if (bits > 0 && oi + 1 < (int)cap) out[oi++] = B32[(acc << (5 - bits)) & 31];
    out[oi] = 0;
    return 0;
}

/* 主网卡 MAC + 本机私钥种子 → ID；没有密钥就拿不到盐，直接失败（不退回无盐版本） */
int ok_ident_mac_id(char *out, size_t cap)
{
    if (out && cap) out[0] = 0;
    const ok_key_t *k = ok_ctl_key();
    if (!k) return -1;
    char name[64], mac[32];
    if (ok_ident_primary_iface(name, sizeof name) != 0) return -1;
    if (ok_ident_mac(name, mac, sizeof mac) != 0) return -1;
    return ok_ident_mac_id_ex(mac, k->seed, sizeof k->seed, out, cap);
}

/* ---------------- 新标识：uid（身份，稳定） + iid（接入点，随机持久） ---------------- */

static int b32_enc(const uint8_t *h, int nbytes, char *out, size_t cap)
{
    static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
    if (!out || cap < 2) return -1;
    uint32_t acc = 0;
    int bits = 0, oi = 0;
    for (int i = 0; i < nbytes && oi + 1 < (int)cap; i++) {
        acc = (acc << 8) | h[i];
        bits += 8;
        while (bits >= 5 && oi + 1 < (int)cap) {
            bits -= 5;
            out[oi++] = B32[(acc >> bits) & 31];
        }
    }
    if (bits > 0 && oi + 1 < (int)cap) out[oi++] = B32[(acc << (5 - bits)) & 31];
    out[oi] = 0;
    return 0;
}

/* uid = base32(sha256("okrp-uid1"|pubkey)[0:10])，16 字符；只跟私钥走，换网卡不变 */
int ok_uid_from_pub(const uint8_t pub[32], char *out, size_t cap)
{
    if (out && cap) out[0] = 0;
    if (!pub) return -1;
    char buf[128];
    size_t o = (size_t)snprintf(buf, sizeof buf, "okrp-uid1|");
    ok_hex(pub, 32, buf + o);
    uint8_t h[32];
    if (ok_sha256((const uint8_t *)buf, strlen(buf), h) != 0) return -1;
    return b32_enc(h, 10, out, cap);
}

int ok_uid(char *out, size_t cap)
{
    if (out && cap) out[0] = 0;
    const ok_key_t *k = ok_ctl_key();
    if (!k) return -1;
    return ok_uid_from_pub(k->pub, out, cap);
}

/* iid = base32(sha256("okrp-iid1"|hex(inst))[0:8])，13 字符；
   inst 是 ~/.okrp/inst_id 里的 16 字节随机数，第一次用就生成，之后不变 */
int ok_iid(char *out, size_t cap)
{
    if (out && cap) out[0] = 0;
    char dir[512];
    if (ok_local_dir(dir, sizeof dir) != 0) return -1;
    char path[600];
    snprintf(path, sizeof path, "%s/inst_id", dir);
    uint8_t inst[16];
    int got = 0;
    FILE *f = fopen(path, "rb");
    if (f) {
        if (fread(inst, 1, sizeof inst, f) == sizeof inst) got = 1;
        fclose(f);
    }
    if (!got) {
        ssize_t r = getrandom(inst, sizeof inst, 0);
        if (r != (ssize_t)sizeof inst) return -1;
        FILE *w = fopen(path, "wb");
        if (!w) return -1;
        if (fwrite(inst, 1, sizeof inst, w) != sizeof inst) { fclose(w); return -1; }
        fclose(w);
        chmod(path, 0600);
    }
    char hex[48];
    ok_hex(inst, sizeof inst, hex);
    char buf[96];
    snprintf(buf, sizeof buf, "okrp-iid1|%s", hex);
    uint8_t h[32];
    if (ok_sha256((const uint8_t *)buf, strlen(buf), h) != 0) return -1;
    return b32_enc(h, 8, out, cap);
}

/* 显式换一个接入点标识（不碰私钥），用于克隆机分家 */
int ok_iid_regen(char *out, size_t cap)
{
    char dir[512];
    if (ok_local_dir(dir, sizeof dir) != 0) return -1;
    char path[600];
    snprintf(path, sizeof path, "%s/inst_id", dir);
    unlink(path);
    return ok_iid(out, cap);
}
