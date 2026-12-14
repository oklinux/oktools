/* ctl.c —— 本机控制面：Unix socket + 单行 JSON 请求/应答
 *
 * 协议（一行一条）：
 *   请求  {"cmd":"key.info"}
 *   应答  {"ok":true,...}\n
 * Python 侧 okrpc/ctl.py 只依赖这个，不需要任何 C 绑定。
 */
#include "okrp.h"
#include <dirent.h>
#include <pthread.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>

#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <stdarg.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define jget ok_jget


/* ---------------- 多配置注册表 ---------------- */
#define OKR_MAX_CONF 16
#define OKR_MAX_RULE 16

typedef struct {
    char name[64];
    int cport, sport, upnp;
    int conflict;
    int started;          /* 隧道已在跑 */
} okr_rule_t;

typedef struct {
    char path[512];
    char role[8];
    char uid[64], iid[64];
    int nrule;
    okr_rule_t rule[OKR_MAX_RULE];
    char link_name[64];
    char peers[8][64];     /* [link] peer：对端 uid，可多行 */
    int npeer;
    char fp[80];
    int server_port, server_conflict;
    int lport;             /* [link] lport：客户端隧道监听口（-1=不监听） */
    int dialed;            /* 服务端已主动连过客户端 */
    int proxy_port, proxy_conflict;
    char proxy_bind[64];
    int state;             /* 0 已加载 1 部分冲突 2 解析失败 */
    char note[128];
} okr_ent_t;

static okr_ent_t g_okr[OKR_MAX_CONF];
static int g_okrn = 0;

static int okr_cport_used(int cport, int self)
{
    if (cport <= 0) return 0;
    for (int i = 0; i < g_okrn; i++) {
        if (i == self || g_okr[i].state == 2) continue;
        for (int j = 0; j < g_okr[i].nrule; j++)
            if (!g_okr[i].rule[j].conflict && g_okr[i].rule[j].cport == cport) return 1;
        if (g_okr[i].proxy_port == cport && !g_okr[i].proxy_conflict) return 1;
        if (g_okr[i].server_port == cport && !g_okr[i].server_conflict) return 1;
    }
    return 0;
}

static int okr_proxy_used(int port, int self)
{
    if (port <= 0) return 0;
    for (int i = 0; i < g_okrn; i++) {
        if (i == self || g_okr[i].state == 2) continue;
        if (g_okr[i].proxy_port == port && !g_okr[i].proxy_conflict) return 1;
        for (int j = 0; j < g_okr[i].nrule; j++)
            if (!g_okr[i].rule[j].conflict && g_okr[i].rule[j].cport == port) return 1;
    }
    return 0;
}

/* "HOST:PORT" → peer */
static int okr_parse_addr(const char *s, ok_peer_t *p)
{
    if (!s || !s[0]) return 0;
    const char *c = strchr(s, ':');
    if (!c) return 0;
    size_t hl = (size_t)(c - s);
    if (hl == 0 || hl >= sizeof p->ip) return 0;
    memcpy(p->ip, s, hl);
    p->ip[hl] = 0;
    int port = atoi(c + 1);
    if (port <= 0 || port > 65535) return 0;
    p->port = (uint16_t)port;
    return 1;
}

/* 本机有没有网卡与服务端内网地址同网段：同网段说明双方公网出口相同，优先走内网 */
static int okr_lan_same_net(const char *ip)
{
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return 0;
    ok_if_t ifs[16];
    int n = ok_netif_list(ifs, 16);
    for (int i = 0; i < n; i++) {
        struct in_addr na, ma;
        if (!ifs[i].net[0] || !ifs[i].mask[0]) continue;
        if (inet_pton(AF_INET, ifs[i].net, &na) != 1) continue;
        if (inet_pton(AF_INET, ifs[i].mask, &ma) != 1) continue;
        if (ma.s_addr == 0) continue;
        if ((a.s_addr & ma.s_addr) == (na.s_addr & ma.s_addr)) return 1;
    }
    return 0;
}

static void conf_stem(const char *path, char *out, size_t cap);

/* 加一份配置。同一路径幂等；解析失败也入表（state=2）好让 okr list 看得见。 */
static int okr_reg_add(const char *path, char *note, size_t ncap)
{
    if (note && ncap) note[0] = 0;
    if (!path || !path[0]) { if (note) snprintf(note, ncap, "path required"); return -1; }
    char rp[PATH_MAX];
    if (!realpath(path, rp)) { if (note) snprintf(note, ncap, "no such file: %s", path); return -1; }
    for (int i = 0; i < g_okrn; i++)
        if (!strcmp(g_okr[i].path, rp)) return 1;          /* 幂等 */
    if (g_okrn >= OKR_MAX_CONF) { if (note) snprintf(note, ncap, "too many configs"); return -1; }

    okr_ent_t *e = &g_okr[g_okrn];
    memset(e, 0, sizeof *e);
    snprintf(e->path, sizeof e->path, "%s", rp);
    ok_seed_t s;
    if (ok_parse_okr(rp, &s) != 0) {
        e->state = 2;
        snprintf(e->note, sizeof e->note, "parse failed");
        g_okrn++;
        if (note) snprintf(note, ncap, "parse failed");
        return -1;
    }
    snprintf(e->role, sizeof e->role, "%s", s.role);
    snprintf(e->uid, sizeof e->uid, "%s", s.uid);
    snprintf(e->iid, sizeof e->iid, "%s", s.iid);
    if (s.link_name[0]) snprintf(e->link_name, sizeof e->link_name, "%s", s.link_name);
    else conf_stem(rp, e->link_name, sizeof e->link_name);
    memcpy(e->peers, s.peers, sizeof e->peers);
    e->npeer = s.npeer;
    snprintf(e->fp, sizeof e->fp, "%s", s.fingerprint);
    e->lport = s.lport[0] ? atoi(s.lport) : -1;   /* -1 = 这份配置不开隧道监听口 */

    int bad = 0;
    {   /* [port] 段不分角色：谁当发起方，谁就用它做本地入口与出口端口 */
        int n = ok_okr_port_count(rp);
        if (n > OKR_MAX_RULE) n = OKR_MAX_RULE;
        for (int i = 0; i < n; i++) {
            int cp = 0;
            char sp[16] = "", nm[64] = "", up[16] = "";
            if (!ok_okr_port_at(rp, i, &cp, sp, sizeof sp, nm, sizeof nm)) continue;
            okr_rule_t *r = &e->rule[e->nrule];
            snprintf(r->name, sizeof r->name, "%s", nm[0] ? nm : "ssh");
            r->cport = cp;
            r->sport = atoi(sp);
            r->upnp = ok_okr_port_upnp(rp, cp, up, sizeof up) ? atoi(up) : 0;
            if (cp <= 0 || okr_cport_used(cp, g_okrn)) { r->conflict = 1; bad = 1; }
            e->nrule++;
        }
    }
    if (!strcmp(s.role, "client")) {
        if (s.proxy_port[0]) {
            e->proxy_port = atoi(s.proxy_port);
            snprintf(e->proxy_bind, sizeof e->proxy_bind, "%s",
                     s.proxy_bind[0] ? s.proxy_bind : "127.0.0.1");
            if (okr_proxy_used(e->proxy_port, g_okrn)) { e->proxy_conflict = 1; bad = 1; }
        }
    } else {
        e->server_port = atoi(s.server_port);   /* 0 = 随机取 50000-65000 */
        if (e->server_port > 0 && okr_cport_used(e->server_port, g_okrn)) {
            e->server_conflict = 1;
            bad = 1;
        }
    }
    e->state = bad ? 1 : 0;
    if (bad) snprintf(e->note, sizeof e->note, "port conflict");
    g_okrn++;
    if (note) snprintf(note, ncap, "%s", e->note);
    return 0;
}

static int okr_reg_del(const char *path)
{
    if (!path || !path[0]) return -1;
    char rp[PATH_MAX];
    if (!realpath(path, rp)) snprintf(rp, sizeof rp, "%s", path);
    for (int i = 0; i < g_okrn; i++) {
        if (strcmp(g_okr[i].path, rp)) continue;
        for (int j = i; j + 1 < g_okrn; j++) g_okr[j] = g_okr[j + 1];
        g_okrn--;
        return 0;
    }
    return -1;
}

static int okr_reg_find(const char *path)
{
    if (!path || !path[0]) return -1;
    for (int i = 0; i < g_okrn; i++)
        if (!strcmp(g_okr[i].path, path)) return i;
    return -1;
}

static daemon_opts_t g_opts;
static ok_key_t g_key;
static int g_have_key = 0;

/* 网络侧运行态：M2 只有一条 UDP 通道与一条 TCP 通道 */
static int g_udpfd = -1;
static int g_tunnels = 0;
static int g_max_tunnels = 100;

const ok_key_t *ok_ctl_key(void) { return g_have_key ? &g_key : NULL; }
const char *ok_ctl_keydir(void) { return g_opts.key_dir ? g_opts.key_dir : ""; }

void ok_ctl_set_opts(const daemon_opts_t *o, const ok_key_t *k)
{
    g_opts = *o;
    if (k) { g_key = *k; g_have_key = 1; }
    for (int i = 0; i < o->n_okr; i++) {
        char note[128] = "";
        if (okr_reg_add(o->okr_list[i], note, sizeof note) != 0)
            ok_log("ERR", "配置 %s 未加载：%s", o->okr_list[i], note);
        else
            ok_log("info", "载入配置 %s%s%s", o->okr_list[i], note[0] ? "：" : "", note);
    }
}

static void json_str(char *dst, size_t cap, const char *src)
{
    size_t o = 0;
    if (cap < 2) return;
    for (const char *p = src; *p && o + 2 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { dst[o++] = '\\'; dst[o++] = (char)c; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c < 0x20) {
            if (o + 6 >= cap) break;
            snprintf(dst + o, cap - o, "\\u%04x", c);
            o += 6;
        } else dst[o++] = (char)c;
    }
    dst[o] = 0;
}

static int hex20(const char *s, uint8_t out[20])
{
    for (int i = 0; i < 20; i++) {
        int a, b;
        char c1 = s[i * 2], c2 = s[i * 2 + 1];
        if (!c1 || !c2) return -1;
        a = (c1 >= '0' && c1 <= '9') ? c1 - '0' : (c1 >= 'a' && c1 <= 'f') ? c1 - 'a' + 10 : (c1 >= 'A' && c1 <= 'F') ? c1 - 'A' + 10 : -1;
        b = (c2 >= '0' && c2 <= '9') ? c2 - '0' : (c2 >= 'a' && c2 <= 'f') ? c2 - 'a' + 10 : (c2 >= 'A' && c2 <= 'F') ? c2 - 'A' + 10 : -1;
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}



/* 公网主机判定：1=公网侧（只听不发），0=NAT 后（监听与发起同时做）。
   OKRP_PUBLIC 可强制指定。 */
static int okr_pub_host(void)
{
    int pub = ok_netif_is_public_host();
    const char *pv = getenv("OKRP_PUBLIC");
    if (pv && *pv) pub = atoi(pv);
    return pub;
}

static pid_t g_extra_pids[16];
static int g_extra_n = 0;

/* 第二条以后的规则：fork+exec 出一个独立客户端进程（守护进程内的 client 只有单实例） */

/* 服务端发起的链路要对方自证：按种子 role/peers 打开认证开关（进程内直调路径用） */
static void ctl_auth_prepare(const char *ln)
{
    ok_mux_auth_need(0);
    const char *dir = g_opts.key_dir;
    if (!dir || !dir[0] || !ln || !ln[0]) return;
    char p[700], ids[520] = "";
    ok_seed_t sd;
    snprintf(p, sizeof p, "%s/%s.okr", dir, ln);
    if (ok_seed_load(p, &sd) != 0) {
        snprintf(p, sizeof p, "%s/%s.seed", dir, ln);
        if (ok_seed_load(p, &sd) != 0) {
            snprintf(p, sizeof p, "%s/%s", dir, ln);
            if (ok_seed_load(p, &sd) != 0) return;
        }
    }
    if (strcmp(sd.role, "server") != 0) return;
    size_t o = 0;
    for (int i = 0; i < sd.npeer && o < sizeof ids; i++)
        o += (size_t)snprintf(ids + o, sizeof ids - o, "%s%s", i ? "," : "", sd.peers[i]);
    ok_mux_auth_need(1);
    ok_mux_auth_ids(ids);
}

/* 反向发起前置探测：TCP 真连得上才 spawn。ok_cli_start 连不上会回落只听并返回 0，
   直接 spawn 会把"回落监听"误当成功，占住 dialed 不再试后面的候选 */
static int tcp_reachable(const char *ip, int port, int ms)
{
    struct sockaddr_in a4; struct sockaddr_in6 a6;
    struct sockaddr *sa; socklen_t sl;
    memset(&a4, 0, sizeof a4); memset(&a6, 0, sizeof a6);
    if (inet_pton(AF_INET, ip, &a4.sin_addr) == 1) {
        a4.sin_family = AF_INET; a4.sin_port = htons((unsigned short)port);
        sa = (struct sockaddr *)&a4; sl = sizeof a4;
    } else if (inet_pton(AF_INET6, ip, &a6.sin6_addr) == 1) {
        a6.sin6_family = AF_INET6; a6.sin6_port = htons((unsigned short)port);
        sa = (struct sockaddr *)&a6; sl = sizeof a6;
    } else return 0;
    int fd = socket(sa->sa_family, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int ok = 0;
    if (connect(fd, sa, sl) == 0) ok = 1;
    else if (errno == EINPROGRESS) {
        struct pollfd pf; pf.fd = fd; pf.events = POLLOUT; pf.revents = 0;
        if (poll(&pf, 1, ms) > 0 && (pf.revents & POLLOUT)) {
            int err = 0; socklen_t el = sizeof err;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) ok = 1;
        }
    }
    close(fd);
    return ok;
}

/* 配置文件名（去目录与扩展名）作 link 名：连接后认证按这个名字找到本机服务端种子 */
static void conf_stem(const char *path, char *out, size_t cap)
{
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    snprintf(out, cap, "%s", b);
    char *dot = strrchr(out, '.');
    if (dot && (!strcmp(dot, ".okr") || !strcmp(dot, ".seed"))) *dot = 0;
}

static int spawn_oneshot(const char *host, int sport, const char *ln, int lport,
                         int tlport, const char *bh, int bport, int active)
{
    if (g_extra_n >= 16) return -1;
    char exe[300] = "";
    ssize_t rl = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (rl <= 0) return -1;
    exe[rl] = 0;
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    char sp[16], lps[16], tps[16], bps[16], aps[8];
    snprintf(sp, sizeof sp, "%d", sport);
    snprintf(lps, sizeof lps, "%d", lport);
    snprintf(tps, sizeof tps, "%d", tlport);
    snprintf(bps, sizeof bps, "%d", bport);
    snprintf(aps, sizeof aps, "%d", active);
    pid_t p = fork();
    if (p < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (p == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        close(pfd[1]);
        char kd[600] = "";
        if (g_opts.key_dir && g_opts.key_dir[0])
            snprintf(kd, sizeof kd, "--key-dir=%s", g_opts.key_dir);
        if (!kd[0]) {
            char *av[] = { exe, "cli", "oneshot", "--host", (char *)host, "--sport", sp,
                           "--link", (char *)ln, "--cport", lps, "--tlport", tps,
                           "--bhost", (char *)bh, "--bport", bps, "--active", aps, NULL };
            execv(exe, av);
        } else {
            char *av[] = { exe, "cli", "oneshot", "--host", (char *)host, "--sport", sp,
                           "--link", (char *)ln, "--cport", lps, "--tlport", tps,
                           "--bhost", (char *)bh, "--bport", bps, "--active", aps,
                           kd, NULL };
            execv(exe, av);
        }
        _exit(127);
    }
    close(pfd[1]);
    char rb = '0';
    ssize_t n = read(pfd[0], &rb, 1);
    close(pfd[0]);
    if (n == 1 && rb == '1') { g_extra_pids[g_extra_n++] = p; return 0; }
    int st = 0;
    waitpid(p, &st, 0);
    return -2;
}

static int reply(int fd, const char *fmt, ...);

/* 就地改写第一个 [port] 段里的 fport/lport/upnp/name；只碰这一段，签名段不动 */
static int okr_edit_port(const char *path, const char *setname, const char *cport,
                         const char *sport, const char *upnp, char *err, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f) { snprintf(err, cap, "open failed"); return -1; }
    char *b = malloc(1 << 20);
    if (!b) { fclose(f); snprintf(err, cap, "oom"); return -1; }
    size_t n = fread(b, 1, (1 << 20) - 1, f);
    b[n] = 0;
    fclose(f);

    static char *lines[4096];
    int nl = 0;
    for (size_t p = 0; p < n && nl < 4096; ) {
        lines[nl++] = b + p;
        while (p < n && b[p] != '\n') p++;
        if (p < n) { b[p] = 0; p++; }
    }

    int i0 = -1, i1 = -1;
    for (int i = 0; i < nl; i++) {
        char *s = lines[i];
        while (*s == ' ' || *s == '\t') s++;
        if (!strncmp(s, "[port]", 6) || !strncmp(s, "[template]", 10)) {
            if (i0 < 0) i0 = i; else if (i1 < 0) i1 = i;
        }
    }
    if (i0 < 0) { free(b); snprintf(err, cap, "no [port] section"); return -1; }
    if (i1 < 0) i1 = nl;

    char *out = malloc(1 << 20);
    if (!out) { free(b); snprintf(err, cap, "oom"); return -1; }
    size_t o = 0;
    int sf = 0, sl = 0, su = 0, sn = 0;
    const size_t OC = 1 << 20;

    for (int i = 0; i < nl; i++) {
        if (i == i1) {   /* 段尾补没出现的键，顺序和 seed.issue 一致 */
            if (cport[0] && !sf) o += (size_t)snprintf(out + o, OC - o, "cport=%s\n", cport);
            if (upnp[0] && !su)  o += (size_t)snprintf(out + o, OC - o, "upnp=%s\n", upnp);
            if (sport[0] && !sl) o += (size_t)snprintf(out + o, OC - o, "sport=%s\n", sport);
            if (setname[0] && !sn) o += (size_t)snprintf(out + o, OC - o, "name=%s\n", setname);
        }
        if (i > i0 && i < i1) {
            char tmp[512];
            snprintf(tmp, sizeof tmp, "%s", lines[i]);
            char *s = tmp;
            while (*s == ' ' || *s == '\t') s++;
            char *sep = strchr(s, '=');
            if (!sep) sep = strchr(s, ':');
            if (sep) {
                *sep = 0;
                char *k = s, *e = k + strlen(k);
                while (e > k && (e[-1] == ' ' || e[-1] == '\t')) e--;
                *e = 0;
                char *v = sep + 1;
                while (*v == ' ' || *v == '\t') v++;
                if (!strcmp(k, "cport") && cport[0]) { o += (size_t)snprintf(out + o, OC - o, "cport=%s\n", cport); sf = 1; continue; }
                if (!strcmp(k, "sport") && sport[0]) { o += (size_t)snprintf(out + o, OC - o, "sport=%s\n", sport); sl = 1; continue; }
                if (!strcmp(k, "upnp") && upnp[0])   { o += (size_t)snprintf(out + o, OC - o, "upnp=%s\n", upnp); su = 1; continue; }
                if (!strcmp(k, "name") && setname[0]){ o += (size_t)snprintf(out + o, OC - o, "name=%s\n", setname); sn = 1; continue; }
                /* 保留原行（含缩进与注释） */
                o += (size_t)snprintf(out + o, OC - o, "%s\n", lines[i]);
                continue;
            }
        }
        o += (size_t)snprintf(out + o, OC - o, "%s\n", lines[i]);
    }

    char tpath[600];
    snprintf(tpath, sizeof tpath, "%s.tmp%d", path, (int)getpid());
    FILE *w = fopen(tpath, "w");
    if (!w) { free(b); free(out); snprintf(err, cap, "write failed"); return -1; }
    fwrite(out, 1, o, w);
    fclose(w);
    chmod(tpath, 0600);
    if (rename(tpath, path) != 0) {
        unlink(tpath); free(b); free(out);
        snprintf(err, cap, "rename failed");
        return -1;
    }
    free(b); free(out);
    return 0;
}



/* 按名字取候选：tracker 优先、DHT 补位；排序按第六节规则。
   对方候选里出现本机公网出口 IP = 同一 NAT → 内网候选排前；否则公网在前、内网垫后。 */
static int okr_resolve_cands(const char *name, ok_peer_t *out, int max, char *used, size_t ucap)
{
    if (!name || !name[0] || max <= 0) return 0;
    ok_peer_t raw[32];
    int nraw = 0;
    uint8_t h[20];
    ok_tracker_hash(name, h);
    int nt = ok_tracker_any(h, 0, 2000, raw, 32, used, ucap);
    if (nt > 0) {
        nraw = nt;
    } else {
        char csv[2048] = "";
        if (ok_bt_resolve(name, 20, NULL, csv, sizeof csv) == 0) {
            char *sv = NULL;
            for (char *t = strtok_r(csv, ",", &sv); t && nraw < 32; t = strtok_r(NULL, ",", &sv)) {
                char s2[80];
                snprintf(s2, sizeof s2, "%s", t);
                char *b = s2;
                while (*b == ' ' || *b == '"') b++;
                char *qq = strrchr(b, '"');
                if (qq) *qq = 0;
                char *c = strchr(b, ':');
                int pp = c ? atoi(c + 1) : 0;
                if (!c || pp <= 0 || pp > 65535) continue;
                *c = 0;
                ok_peer_t *d = &raw[nraw];
                snprintf(d->ip, sizeof d->ip, "%s", b);
                d->port = (uint16_t)pp;
                int dup = 0;
                for (int k = 0; k < nraw; k++)
                    if (!strcmp(raw[k].ip, d->ip) && raw[k].port == d->port) { dup = 1; break; }
                if (dup) continue;
                nraw++;
            }
        }
    }
    /* 都不给就走 DHT：文件是按 uid 存的内网地址文本，读出来当候选 */
    if (nraw == 0) {
        char lan[16][64];
        int pt = 0;
        int nl = ok_dht_fetch_lan(name, lan, 16, &pt);
        for (int i = 0; i < nl && nraw < 32; i++) {
            if (pt <= 0) continue;      /* 不知道端口就不当候选：端口 0 连不上 */
            int dup = 0;
            for (int k = 0; k < nraw; k++)
                if (!strcmp(raw[k].ip, lan[i])) { dup = 1; break; }
            if (dup) continue;
            snprintf(raw[nraw].ip, sizeof raw[nraw].ip, "%s", lan[i]);
            raw[nraw].port = (uint16_t)pt;
            nraw++;
        }
        if (nl > 0) ok_log("info", "DHT 取回 %d 条内网地址（隧道口 %d）", nl, pt);
    }
    char mywan[64] = "";
    ok_netif_public_ip(mywan, sizeof mywan);
    int same_out = 0;
    if (mywan[0])
        for (int k = 0; k < nraw; k++)
            if (!strcmp(raw[k].ip, mywan)) { same_out = 1; break; }
    int np = 0;
    /* 四档排序：想要的非自身 → 想要的自身 → 不想要的非自身 → 不想要的自身。
       自身候选（公网 IP 与本机相同）排最后，否则对端会优先连自己，白耗一轮。 */
    for (int pass = 0; pass < 4; pass++) {
        for (int k = 0; k < nraw && np < max; k++) {
            int islan = okr_lan_same_net(raw[k].ip);
            int want = same_out ? islan : !islan;
            int self = mywan[0] && !strcmp(raw[k].ip, mywan);
            int pi = (want ? 0 : 2) + (self ? 1 : 0);
            if (pi != pass) continue;
            out[np++] = raw[k];
        }
    }
    return np;
}

/* 按配置文件里的每个 [port] 段逐条建隧道；地址优先用命令行的 host:sport，
   没给就按 id 去 tracker 解析。返回内联 JSON 数组。 */
static int cli_start_cfg(int fd, const char *path, const char *id,
                         const char *bh, const char *ln, const char *fp)
{
    ok_peer_t peers[32];
    char used[160] = "";
    ok_seed_t sd;
    int tlport = -1;
    if (ok_parse_okr(path, &sd) == 0 && sd.lport[0]) tlport = atoi(sd.lport);
    int active = okr_pub_host() == 0;
    int np = okr_resolve_cands(id, peers, 32, used, sizeof used);

    char out[2048];
    size_t o = 0;
    int nok = 0, nfail = 0;
    o += (size_t)snprintf(out + o, sizeof out - o, "{\"ok\":true,\"iid\":\"%s\",\"ports\":[", id);
    int cf = 0;
    char cl[16] = "", cn[64] = "";
    for (int i = 0; ok_okr_port_at(path, i, &cf, cl, sizeof cl, cn, sizeof cn); i++) {
        int rc = -2;
        int bpv = atoi(cl) > 0 ? atoi(cl) : cf;
        if (i == 0) {
            for (int j = 0; j < np && rc != 0; j++)
                if (peers[j].port > 0)
                    rc = ok_cli_start(peers[j].ip, peers[j].port, ln, cf, tlport, bh, bpv,
                                      fp[0] ? fp : NULL, active);
        } else {
            if (np > 0)
                rc = spawn_oneshot(peers[0].ip, peers[0].port, ln, cf, tlport, bh, bpv, active);
        }
        char nm[80];
        json_str(nm, sizeof nm, cn);
        o += (size_t)snprintf(out + o, sizeof out - o,
                              "%s{\"name\":\"%s\",\"cport\":%d,\"sport\":%d,\"ok\":%s}",
                              i ? "," : "", nm, cf, atoi(cl), rc == 0 ? "true" : "false");
        if (rc == 0) nok++; else nfail++;
    }
    snprintf(out + o, sizeof out - o, "],\"n\":%d,\"failed\":%d}", nok, nfail);
    return reply(fd, "%s", out);
}


/* 带配置启动（--okr / --okr-dir）时：role=server 的配置直接起监听。
   客户端那条由 daemon 启动时 fork 的 cli start 负责。 */
int ok_okr_auto_server(void)
{
    /* 发起方向按方案第七条：公网侧只听、NAT 后侧监听与发起同时做。
       所以这里不再按"非公网就不监听"提前退出——NAT 后的服务端照样起监听。 */

    /* 端口只由服务端决定：配置写 0 或省略就在 50000-65000 里随机取一个，
       取到后记在密钥目录的 srv-port，重启沿用；客户端不感知这个端口。 */
    char portfile[512] = "";
    if (g_opts.key_dir && g_opts.key_dir[0])
        snprintf(portfile, sizeof portfile, "%s/srv-port", g_opts.key_dir);

    for (int i = 0; i < g_okrn; i++) {
        okr_ent_t *e = &g_okr[i];
        if (e->state == 2 || strcmp(e->role, "server")) continue;
        if (e->server_conflict) continue;
        if (ok_srv_active()) return ok_srv_lport();
        int want = e->server_port;
        if (want <= 0 && portfile[0]) {
            FILE *f = fopen(portfile, "r");
            if (f) {
                char b[32] = "";
                if (fgets(b, sizeof b, f)) want = atoi(b);
                fclose(f);
            }
            if (want <= 0 || want > 65535) want = 0;
        }
        int rc = ok_srv_start(want, "0.0.0.0");
        if (rc == 0 || rc == -1) {
            int got = ok_srv_lport();
            if (got > 0 && portfile[0]) {
                FILE *f = fopen(portfile, "w");
                if (f) { fprintf(f, "%d\n", got); fclose(f); }
            }
            ok_srv_track(e->iid);
            return got;
        }
    }
    return -1;
}

/* 注册表里有没有带 [port] 规则的配置（不管角色：NAT 后面的 server 也会当发起方） */
static int okr_reg_has_client(void)
{
    for (int i = 0; i < g_okrn; i++)
        if (g_okr[i].state != 2 && g_okr[i].nrule > 0) return 1;
    return 0;
}

/* 有没有需要自动建链的配置：client 规则或 NAT 后 server 的反向发起都算。
   纯 server 以前被这个入口漏掉，落进下面按 uid 解析的旧分支。 */
static int okr_reg_has_startable(void)
{
    for (int i = 0; i < g_okrn; i++) {
        okr_ent_t *e = &g_okr[i];
        if (e->state == 2) continue;
        if (e->nrule > 0) return 1;
        if (!strcmp(e->role, "server") && e->npeer > 0) return 1;
    }
    return 0;
}

static int cli_start_all(int fd);

/* 服务端周期补拨：oneshot 子进程退出后 e->dialed 仍为 1，没这条线程
   就永远没人再拨。每 20 秒扫一遍：拨过的条目若子进程已死则重置，
   再借 cli_start_all 按 iid 重新解析发起。 */
static void *okr_redial_thread(void *arg)
{
    (void)arg;
    for (;;) {
        for (int t = 0; t < 20; t++) sleep(1);
        for (int i = 0; i < g_extra_n; ) {
            int st = 0;
            pid_t p = g_extra_pids[i];
            if (waitpid(p, &st, WNOHANG) == p || kill(p, 0) != 0) {
                g_extra_pids[i] = g_extra_pids[--g_extra_n];
            } else i++;
        }
        int dirty = 0;
        for (int i = 0; i < g_okrn; i++) {
            okr_ent_t *e = &g_okr[i];
            if (strcmp(e->role, "server") || e->nrule || e->npeer <= 0) continue;
            if (e->dialed) {
                char pat[200];
                char stem[128]; conf_stem(e->path, stem, sizeof stem);
                snprintf(pat, sizeof pat, "oneshot --host .* --link %s ", stem);
                DIR *d = opendir("/proc");
                int alive = 0;
                if (d) {
                    struct dirent *de;
                    while ((de = readdir(d))) {
                        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                        char cp[300], buf[2048];
                        snprintf(cp, sizeof cp, "/proc/%s/cmdline", de->d_name);
                        int fd2 = open(cp, O_RDONLY);
                        if (fd2 < 0) continue;
                        ssize_t n = read(fd2, buf, sizeof buf - 1);
                        close(fd2);
                        if (n <= 0) continue;
                        buf[n] = 0;
                        for (ssize_t k = 0; k < n; k++) if (!buf[k]) buf[k] = ' ';
                        if (strstr(buf, "cli oneshot") && strstr(buf, stem)) { alive = 1; break; }
                    }
                    closedir(d);
                }
                if (!alive) { e->dialed = 0; dirty = 1; }
            } else dirty = 1;
        }
        if (dirty) cli_start_all(-1);
    }
    return NULL;
}

/* 遍历注册表里所有 client 配置的每条规则建隧道：首条进程内，其余 fork oneshot */
static int cli_start_all(int fd)
{
    char out[8192];
    size_t o = 0;
    int nok = 0, nfail = 0, nskip = 0, started = 0;
    o += (size_t)snprintf(out + o, sizeof out - o, "{\"ok\":true,\"ports\":[");
    for (int i = 0; i < g_okrn; i++) {
        okr_ent_t *e = &g_okr[i];
        if (e->state == 2) continue;
        if (e->nrule == 0) {
            /* 服务端在 NAT 后：按 peer uid 解析候选，主动连客户端的 [link] lport。
               连上后不开流，等客户端发 OPEN（由接受方路径连本机 sport）。
               公网侧的服务端只监听，这里不发起。 */
            if (!strcmp(e->role, "server") && okr_pub_host() == 0 && e->npeer > 0 && !e->dialed) {
                ok_peer_t ps[32];
                char us[160] = "";
                int np2 = 0;
                /* 按本链路 iid 解析：uid 是整机身份，同机多条链路共用，
                   按 uid 会拿回别的链路的隧道口 */
                if (e->iid[0])
                    np2 += okr_resolve_cands(e->iid, ps, 32, us, sizeof us);
                /* 不再回落按 peer uid 解析：uid 是整机身份，同机多条链路
                   共用，回落会把别的链路的隧道口拿回来，连上就被白名单拒 */
                for (int k = 0; k < np2; k++) {
                    if (ps[k].port <= 0) continue;
                    if (!tcp_reachable(ps[k].ip, ps[k].port, 3000)) continue;
                    char stem[128]; conf_stem(e->path, stem, sizeof stem);
                    if (spawn_oneshot(ps[k].ip, ps[k].port, stem, 0, -1,
                                      "127.0.0.1", 0, 1) == 0) { e->dialed = 1; break; }
                }
                if (e->dialed) {
                    ok_log("info", "服务端已主动连客户端（peer=%d 候选）", np2);
                    o += (size_t)snprintf(out + o, sizeof out - o,
                        "%s{\"conf\":\"%s\",\"role\":\"server\",\"dialed\":true}",
                        nok + nfail + nskip ? "," : "", e->path);
                    nok++;
                }
            }
            continue;
        }
        if (e->proxy_port > 0 && !e->proxy_conflict) {
            int pp = 0, cc = 0; int64_t bb = 0;
            ok_proxy_stat(&pp, &cc, &bb);
            if (pp <= 0) ok_proxy_start(e->proxy_port, e->proxy_bind);
        }
        int act = okr_pub_host() == 0;   /* 公网侧只听，NAT 后侧听+发 */
        ok_peer_t peers[32];
        int np = 0;
        char used[160] = "";
        if (act) {
            /* 组播发现排在 tracker 前面：设了 OKRP_MDISC 才扫（多客户端、同一网段） */
            if (getenv("OKRP_MDISC")) {
                ok_peer_t md[16];
                int nm = ok_mdisc_scan(0, 700, md, 16);
                for (int k = 0; k < nm && np < 32; k++) peers[np++] = md[k];
            }
            /* 候选：tracker 优先，DHT 补位；名字按角色取，种子不带地址 */
            char qs[8][64];
            int nq = 0;
            if (!strcmp(e->role, "client")) {
                if (e->iid[0]) snprintf(qs[nq++], sizeof qs[0], "%s", e->iid);
            } else {
                for (int p = 0; p < e->npeer && nq < 8; p++)
                    snprintf(qs[nq++], sizeof qs[0], "%s", e->peers[p]);
            }
            for (int q = 0; q < nq && np < 32; q++)
                np += okr_resolve_cands(qs[q], peers + np, 32 - np, used, sizeof used);
        }
        for (int j = 0; j < e->nrule; j++) {
            okr_rule_t *r = &e->rule[j];
            char nm[80];
            json_str(nm, sizeof nm, r->name);
            if (r->started) continue;
            if (r->conflict) {
                o += (size_t)snprintf(out + o, sizeof out - o,
                    "%s{\"conf\":\"%s\",\"name\":\"%s\",\"cport\":%d,\"ok\":false,\"why\":\"conflict\"}",
                    (nok + nfail + nskip) ? "," : "", e->path, nm, r->cport);
                nskip++;
                continue;
            }
            int bport = r->sport > 0 ? r->sport : r->cport;
            int rc = -2;
            if (!act) {
                /* 公网侧只监听：隧道口和本地入口都开，链路等对端连入 */
                if (started == 0)
                    rc = ok_cli_start(NULL, 0, e->link_name, r->cport, e->lport,
                                      "127.0.0.1", bport, NULL, 0);
                else
                    rc = spawn_oneshot("", 0, e->link_name, r->cport, e->lport,
                                       "127.0.0.1", bport, 0);
            } else if (np <= 0 || peers[0].port <= 0) {
                /* 暂时没有候选：先监听，等对端连入，下一轮再按候选发起 */
                if (started == 0)
                    rc = ok_cli_start(NULL, 0, e->link_name, r->cport, e->lport,
                                      "127.0.0.1", bport, NULL, 1);
                else
                    rc = spawn_oneshot("", 0, e->link_name, r->cport, e->lport,
                                       "127.0.0.1", bport, 1);
            } else if (started == 0) {
                /* 两端启动顺序不定：首条链路连不上就按候选轮换重试几次 */
                for (int attempt = 0; attempt < 5 && rc != 0; attempt++) {
                    for (int k = 0; k < np && rc != 0; k++)
                        if (peers[k].port > 0)
                            rc = ok_cli_start(peers[k].ip, peers[k].port, e->link_name, r->cport,
                                              e->lport, "127.0.0.1", bport,
                                              (!strcmp(e->role, "client") && e->fp[0]) ? e->fp : NULL,
                                              okr_pub_host() == 0);
                    if (rc != 0 && attempt < 4) sleep(2);
                }
            } else {
                rc = spawn_oneshot(peers[0].ip, peers[0].port, e->link_name, r->cport,
                                   e->lport, "127.0.0.1", bport, okr_pub_host() == 0);
            }
            char pj[600];
            json_str(pj, sizeof pj, e->path);
            int firstent = (nok + nfail + nskip) > 0;
            if (rc == 0) {
                started++; nok++; r->started = 1;
                if (r->upnp > 0) {
                    char d[256] = "";
                    int ext = r->upnp == 1 ? r->cport : r->upnp;
                    ok_upnp_map(ext, r->cport, "TCP", 0, NULL, d, sizeof d);
                }
                o += (size_t)snprintf(out + o, sizeof out - o,
                    "%s{\"conf\":\"%s\",\"name\":\"%s\",\"cport\":%d,\"sport\":%d,\"peers\":%d,\"ok\":true}",
                    firstent ? "," : "", pj, nm, r->cport, r->sport, np);
            } else {
                nfail++;
                o += (size_t)snprintf(out + o, sizeof out - o,
                    "%s{\"conf\":\"%s\",\"name\":\"%s\",\"cport\":%d,\"sport\":%d,\"peers\":%d,\"ok\":false,\"why\":\"%s\"}",
                    firstent ? "," : "", pj, nm, r->cport, r->sport, np,
                    np <= 0 ? "no peer" : "connect failed");
            }
        }
    }
    o += (size_t)snprintf(out + o, sizeof out - o, "],\"n\":%d,\"failed\":%d,\"skipped\":%d}",
                          nok, nfail, nskip);
    return reply(fd, "%s", out);
}

static int reply(int fd, const char *fmt, ...)
{
    if (fd < 0) return 0;   /* 内部调用（周期补拨）没有应答对象 */
    char *buf = malloc(300000);
    if (!buf) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, 300000 - 2, fmt, ap);
    va_end(ap);
    if (n < 0) { free(buf); return -1; }
    if (n > 300000 - 2) n = 300000 - 2;
    buf[n++] = '\n';
    int w = (int)write(fd, buf, (size_t)n);
    free(buf);
    return w;
}

/* 直接写一条已构造好的 JSON 行（长回复用） */
static int reply_raw(int fd, const char *js)
{
    size_t n = strlen(js);
    char *b = malloc(n + 2);
    if (!b) return -1;
    memcpy(b, js, n);
    b[n] = '\n';
    int w = (int)write(fd, b, n + 1);
    free(b);
    return w;
}

static int key_path(char *out, size_t cap)
{
    const char *dir = g_opts.key_dir ? g_opts.key_dir : getenv(OKRP_KEYDIR_ENV);
    if (!dir || !*dir) dir = NULL;
    if (dir) return snprintf(out, cap, "%s/%s", dir, OKRP_DEFAULT_KEY);
    char base[400] = "";
    if (ok_local_dir(base, sizeof base) != 0) return -1;
    return snprintf(out, cap, "%s/%s", base, OKRP_DEFAULT_KEY);
}

static int handle(int fd, const char *req)
{
    char cmd[64] = "";
    char path[512] = "";
    jget(req, "cmd", cmd, sizeof cmd);
    jget(req, "path", path, sizeof path);

    if (!strcmp(cmd, "version")) {
        return reply(fd, "{\"ok\":true,\"version\":\"%s\"}", OKRP_VERSION);
    }
    if (!strcmp(cmd, "status")) {
        return reply(fd, "{\"ok\":true,\"pid\":%d,\"version\":\"%s\",\"sock\":\"%s\","
                     "\"tunnels\":%d,\"max\":%d}",
                     (int)getpid(), OKRP_VERSION, g_opts.sock ? g_opts.sock : "",
                     g_tunnels, g_max_tunnels);
    }
    if (!strcmp(cmd, "udp.bind")) {
        char sport[32] = "0";
        int port = 0;
        jget(req, "port", sport, sizeof sport);
        port = atoi(sport);
        if (g_udpfd >= 0) close(g_udpfd);
        g_udpfd = ok_udp_bind(port);
        if (g_udpfd < 0) return reply(fd, "{\"ok\":false,\"err\":\"udp bind failed\"}");
        struct sockaddr_in sa;
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        getsockname(g_udpfd, (struct sockaddr *)&ss, &sl);
        sa = *(struct sockaddr_in *)&ss;
        return reply(fd, "{\"ok\":true,\"port\":%d}", ntohs(sa.sin_port));
    }
    if (!strcmp(cmd, "udp.stun")) {
        char server[128] = "", sport[32] = "0";
        jget(req, "server", server, sizeof server);
        jget(req, "port", sport, sizeof sport);
        if (g_udpfd < 0) g_udpfd = ok_udp_bind(0);
        if (g_udpfd < 0) return reply(fd, "{\"ok\":false,\"err\":\"udp not bound\"}");
        char ip[64] = "";
        uint16_t p = 0;
        int rc = -1;
        if (server[0]) {
            rc = ok_udp_stun(g_udpfd, server, atoi(sport), ip, sizeof ip, &p);
        } else {
            /* 与 Python 版一致的自动顺序，单个公共服务不可用不阻塞发现。 */
            static const char *names[] = { "stun.nextcloud.com", "stun.hot-chilli.net", "stun.l.google.com" };
            static const int ports[] = { 443, 3478, 19302 };
            for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
                rc = ok_udp_stun(g_udpfd, names[i], ports[i], ip, sizeof ip, &p);
                if (rc == 0) break;
            }
        }
        if (rc != 0) return reply(fd, "{\"ok\":false,\"err\":\"stun no reply\"}");
        return reply(fd, "{\"ok\":true,\"ip\":\"%s\",\"port\":%d}", ip, p);
    }
    if (!strcmp(cmd, "udp.punch")) {
        char host[128] = "", sport[32] = "0", stmo[32] = "15000";
        jget(req, "host", host, sizeof host);
        jget(req, "port", sport, sizeof sport);
        jget(req, "timeout", stmo, sizeof stmo);
        if (!host[0]) return reply(fd, "{\"ok\":false,\"err\":\"host required\"}");
        /* 本地端口由内核分配：对端端口不是本地绑定口。
           多路径探测命中辅助 socket 时，g_udpfd 会被换成真实映射那条。 */
        int rc = ok_udp_punch_multi(&g_udpfd, host, atoi(sport), atoi(stmo));
        if (rc != 0) return reply(fd, "{\"ok\":false,\"err\":\"punch timeout\"}");
        g_tunnels++;
        /* 自动端口预测可能打中相邻端口，应答必须报告实际锁定的回包地址。 */
        struct sockaddr_in pa;
        socklen_t pal = sizeof pa;
        char pip[46] = "";
        int pport = atoi(sport);
        if (getpeername(g_udpfd, (struct sockaddr *)&pa, &pal) == 0) {
            inet_ntop(AF_INET, &pa.sin_addr, pip, sizeof pip);
            pport = ntohs(pa.sin_port);
        }
        if (!pip[0]) snprintf(pip, sizeof pip, "%s", host);
        return reply(fd, "{\"ok\":true,\"via\":\"udp\",\"peer\":\"%s:%d\"}", pip, pport);
    }
    if (!strcmp(cmd, "udp.send")) {
        char host[128] = "", sport[32] = "0", data[1024] = "", stype[32] = "2";
        jget(req, "host", host, sizeof host);
        jget(req, "port", sport, sizeof sport);
        jget(req, "data", data, sizeof data);
        jget(req, "type", stype, sizeof stype);
        if (g_udpfd < 0) return reply(fd, "{\"ok\":false,\"err\":\"udp not bound\"}");
        uint8_t raw[768];
        ssize_t rl = ok_b64_decode(data, strlen(data), raw);
        int fam = -1; socklen_t fl = sizeof fam;
        getsockopt(g_udpfd, SOL_SOCKET, SO_DOMAIN, &fam, &fl);
        ok_log("info", "udp.send host=[%s] port=[%s] type=[%s] fd=%d dom=%d rl=%zd",
               host, sport, stype, g_udpfd, fam, rl);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"bad data\"}");
        int rc = ok_udp_send_frame(g_udpfd, host, atoi(sport), atoi(stype), 0, raw, (size_t)rl);
        if (rc < 0) {
            ok_log("ERR", "udp.send %s:%s type=%s 失败: %s", host, sport, stype, strerror(errno));
            return reply(fd, "{\"ok\":false,\"err\":\"send failed\",\"detail\":\"%s\"}", strerror(errno));
        }
        return reply(fd, "{\"ok\":true,\"sent\":%d}", rc);
    }
    if (!strcmp(cmd, "udp.recv")) {
        char stmo[32] = "3000";
        jget(req, "timeout", stmo, sizeof stmo);
        if (g_udpfd < 0) return reply(fd, "{\"ok\":false,\"err\":\"udp not bound\"}");
        uint8_t buf[1500];
        int type = 0;
        uint32_t seq = 0;
        ssize_t n = ok_udp_recv_frame(g_udpfd, atoi(stmo), &type, &seq, buf, sizeof buf);
        if (n < 0) return reply(fd, "{\"ok\":false,\"err\":\"recv timeout\"}");
        char b64[2200];
        ok_b64_encode(buf, (size_t)n, b64);
        return reply(fd, "{\"ok\":true,\"type\":%d,\"seq\":%u,\"len\":%zd,\"data\":\"%s\"}",
                     type, seq, n, b64);
    }
    if (!strcmp(cmd, "tunnel.list")) {
        return reply(fd, "{\"ok\":true,\"tunnels\":%d,\"max\":%d,\"udp_bound\":%s}",
                     g_tunnels, g_max_tunnels, g_udpfd >= 0 ? "true" : "false");
    }
    if (!strcmp(cmd, "key.ensure") || !strcmp(cmd, "key.info")) {
        char kp[512];
        if (key_path(kp, sizeof kp) < 0) return reply(fd, "{\"ok\":false,\"err\":\"no home\"}");
        if (!g_have_key || strcmp(cmd, "key.ensure") == 0) {
            if (ok_ensure_key(kp, &g_key) != 0)
                return reply(fd, "{\"ok\":false,\"err\":\"key load failed\"}");
            g_have_key = 1;
        }
        char pub[160], fp[80], pj[256], fj[128];
        ok_pub_to_ssh(g_key.pub, "okrp", pub, sizeof pub);
        ok_fingerprint(g_key.pub, fp, sizeof fp);
        json_str(pj, sizeof pj, pub);
        json_str(fj, sizeof fj, fp);
        return reply(fd, "{\"ok\":true,\"path\":\"%s\",\"pub\":\"%s\",\"fingerprint\":\"%s\"}",
                     kp, pj, fj);
    }
    if (!strcmp(cmd, "seed.issue")) {
        const ok_key_t *k = ok_ctl_key();
        if (!k) return reply(fd, "{\"ok\":false,\"err\":\"no key\"}");
        ok_seed_t tpl;
        memset(&tpl, 0, sizeof tpl);
        char role[16] = "client", nm[64] = "", cp[16] = "", sp[16] = "", un[16] = "";
        char sprt[16] = "", pub[64] = "", pbnd[64] = "", pport[16] = "", lpp[16] = "";
        char uid[64] = "", iid[64] = "", peer[128] = "";
        jget(req, "role", role, sizeof role);
        jget(req, "name", nm, sizeof nm);
        jget(req, "cport", cp, sizeof cp);
        jget(req, "sport", sp, sizeof sp);
        jget(req, "upnp", un, sizeof un);
        jget(req, "server_port", sprt, sizeof sprt);
        jget(req, "publish", pub, sizeof pub);
        jget(req, "proxy_bind", pbnd, sizeof pbnd);
        jget(req, "proxy_port", pport, sizeof pport);
        jget(req, "lport", lpp, sizeof lpp);   /* [link] lport：客户端隧道监听口 */
        jget(req, "uid", uid, sizeof uid);
        jget(req, "iid", iid, sizeof iid);
        jget(req, "peer", peer, sizeof peer);
        if (!peer[0]) jget(req, "peer_uid", peer, sizeof peer);
        if (strcmp(role, "client") && strcmp(role, "server"))
            return reply(fd, "{\"ok\":false,\"err\":\"role must be client or server\"}");
        if (!uid[0]) ok_uid(uid, sizeof uid);
        if (!iid[0]) ok_iid(iid, sizeof iid);
        if (!uid[0] || !iid[0]) return reply(fd, "{\"ok\":false,\"err\":\"identity failed\"}");
        snprintf(tpl.role, sizeof tpl.role, "%s", role);
        snprintf(tpl.uid, sizeof tpl.uid, "%s", uid);
        snprintf(tpl.iid, sizeof tpl.iid, "%s", iid);
        snprintf(tpl.link_id, sizeof tpl.link_id, "%s", iid);
        snprintf(tpl.name, sizeof tpl.name, "%s", nm[0] ? nm : "ssh");
        snprintf(tpl.cport, sizeof tpl.cport, "%s", cp);
        snprintf(tpl.sport, sizeof tpl.sport, "%s", sp);
        snprintf(tpl.port_upnp, sizeof tpl.port_upnp, "%s", un);
        snprintf(tpl.server_port, sizeof tpl.server_port, "%s", sprt);
        snprintf(tpl.server_publish, sizeof tpl.server_publish, "%s", pub);
        snprintf(tpl.proxy_bind, sizeof tpl.proxy_bind, "%s", pbnd);
        snprintf(tpl.proxy_port, sizeof tpl.proxy_port, "%s", pport);
        snprintf(tpl.lport, sizeof tpl.lport, "%s", lpp);
        /* [link] peer：对端 uid，多个用逗号分隔；种子不含任何地址 */
        if (peer[0]) {
            char pc[256];
            snprintf(pc, sizeof pc, "%s", peer);
            char *sv = NULL;
            for (char *t = strtok_r(pc, ",", &sv); t && tpl.npeer < 8; t = strtok_r(NULL, ",", &sv)) {
                while (*t == ' ') t++;
                if (!*t) continue;
                snprintf(tpl.peers[tpl.npeer], sizeof tpl.peers[0], "%s", t);
                tpl.npeer++;
            }
        }
        if (!strcmp(role, "client") && !tpl.npeer)
            return reply(fd, "{\"ok\":false,\"err\":\"client seed needs peer (server uid)\"}");
        char seed[4096];
        if (ok_seed_issue(k, &tpl, seed, sizeof seed) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"issue failed\"}");
        char outp[512] = "";
        jget(req, "out", outp, sizeof outp);
        if (!outp[0]) jget(req, "path", outp, sizeof outp);
        if (outp[0]) {
            FILE *of = fopen(outp, "wb");
            if (!of) return reply(fd, "{\"ok\":false,\"err\":\"open out failed\"}");
            fwrite(seed, 1, strlen(seed), of);
            fclose(of);
            chmod(outp, 0600);
            return reply(fd, "{\"ok\":true,\"role\":\"%s\",\"uid\":\"%s\",\"iid\":\"%s\",\"lport\":%d,\"path\":\"%s\"}",
                         role, uid, iid, tpl.lport[0] ? atoi(tpl.lport) : 0, outp);
        }
        char sj[8192];
        json_str(sj, sizeof sj, seed);
        return reply(fd, "{\"ok\":true,\"role\":\"%s\",\"uid\":\"%s\",\"iid\":\"%s\",\"seed\":\"%s\"}",
                     role, uid, iid, sj);
    }
    if (!strcmp(cmd, "seed.verify")) {
        if (!path[0]) return reply(fd, "{\"ok\":false,\"err\":\"path required\"}");
        FILE *f = fopen(path, "rb");
        if (!f) return reply(fd, "{\"ok\":false,\"err\":\"open failed\"}");
        char text[4096];
        size_t n = fread(text, 1, sizeof text - 1, f);
        fclose(f);
        text[n] = 0;
        ok_seed_t s;
        if (ok_parse_seed(text, &s) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"parse failed\"}");
        if (ok_verify_seed(&s) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"verify failed\"}");
        return reply(fd, "{\"ok\":true,\"role\":\"%s\",\"uid\":\"%s\",\"iid\":\"%s\",\"fingerprint\":\"%s\"}",
                     s.role, s.uid, s.iid, s.fingerprint);
    }
    if (!strcmp(cmd, "okr.set")) {
        char pth[512] = "", fp[16] = "", lp[16] = "", up[16] = "", nm[64] = "";
        jget(req, "okr", pth, sizeof pth);
        if (!pth[0]) jget(req, "path", pth, sizeof pth);
        if (!pth[0]) return reply(fd, "{\"ok\":false,\"err\":\"okr path required\"}");
        jget(req, "cport", fp, sizeof fp);
        jget(req, "sport", lp, sizeof lp);
        jget(req, "upnp", up, sizeof up);
        jget(req, "name", nm, sizeof nm);
        if (!fp[0] && !lp[0] && !up[0] && !nm[0])
            return reply(fd, "{\"ok\":false,\"err\":\"nothing to set\"}");
        if (fp[0] && (atoi(fp) <= 0 || atoi(fp) > 65535)) return reply(fd, "{\"ok\":false,\"err\":\"bad cport\"}");
        if (lp[0] && (atoi(lp) <= 0 || atoi(lp) > 65535)) return reply(fd, "{\"ok\":false,\"err\":\"bad sport\"}");
        char err[128] = "";
        if (okr_edit_port(pth, nm, fp, lp, up, err, sizeof err) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"%s\"}", err);
        ok_seed_t s;
        if (ok_parse_okr(pth, &s) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"written but parse failed\"}");
        return reply(fd, "{\"ok\":true,\"name\":\"%s\",\"cport\":\"%s\",\"port_upnp\":\"%s\",\"sport\":\"%s\"}",
                     s.name, s.cport, s.port_upnp, s.sport);
    }
    if (!strcmp(cmd, "okr.info")) {
        if (!path[0]) return reply(fd, "{\"ok\":false,\"err\":\"path required\"}");
        ok_seed_t s;
        if (ok_parse_okr(path, &s) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"parse failed\"}");
        return reply(fd, "{\"ok\":true,\"role\":\"%s\",\"uid\":\"%s\",\"iid\":\"%s\",\"link_id\":\"%s\","
                     "\"name\":\"%s\",\"cport\":\"%s\",\"sport\":\"%s\",\"port_upnp\":\"%s\","
                     "\"server_port\":\"%s\",\"server_publish\":\"%s\",\"server_upnp\":\"%s\","
                     "\"proxy_bind\":\"%s\",\"proxy_port\":\"%s\","
                     "\"upnp\":\"%s\",\"upnp_ext\":\"%s\",\"upnp_ttl\":\"%s\",\"upnp_client\":\"%s\"}",
                     s.role, s.uid, s.iid, s.link_id, s.name, s.cport, s.sport, s.port_upnp,
                     s.server_port, s.server_publish, s.server_upnp, s.proxy_bind, s.proxy_port,
                     s.upnp, s.upnp_ext, s.upnp_ttl, s.upnp_client);
    }
    if (!strcmp(cmd, "okr.load")) {
        char pth[512] = "";
        jget(req, "path", pth, sizeof pth);
        if (!pth[0]) jget(req, "okr", pth, sizeof pth);
        char note[128] = "";
        int rc = okr_reg_add(pth, note, sizeof note);
        if (rc < 0) return reply(fd, "{\"ok\":false,\"err\":\"%s\",\"n\":%d}", note, g_okrn);
        if (rc == 1) return reply(fd, "{\"ok\":true,\"idempotent\":true,\"n\":%d}", g_okrn);
        int started = 0;
        if (okr_reg_has_client()) {
            char tmp[8192];
            int dummy[2] = { -1, -1 };   /* 不用真 fd：直接调内部建隧道并丢弃应答 */
            (void)tmp; (void)dummy;
            for (int i = 0; i < g_okrn; i++) {
                okr_ent_t *e = &g_okr[i];
                if (e->state == 2 || strcmp(e->role, "client")) continue;
                if (e->proxy_port > 0 && !e->proxy_conflict) {
                    int pp = 0, cc = 0; int64_t bb = 0;
                    ok_proxy_stat(&pp, &cc, &bb);
                    if (pp <= 0) ok_proxy_start(e->proxy_port, e->proxy_bind);
                }
                ok_peer_t peers[32];
                int np = 0, pick = -1;
                char used[160] = "";
                if (e->iid[0]) {
                    uint8_t h[20];
                    ok_tracker_hash(e->iid, h);
                    np = ok_tracker_any(h, 0, 2000, peers, 32, used, sizeof used);
                }
                /* 取第一个端口有效的候选：tracker 里可能有端口 0 的自记录，不能直接用 peers[0] */
                for (int k = 0; k < np; k++)
                    if (peers[k].port > 0) { pick = k; break; }
                for (int j = 0; j < e->nrule; j++) {
                    okr_rule_t *r = &e->rule[j];
                    if (r->started || r->conflict || pick < 0) continue;
                    int rc2;
                    if (g_extra_n == 0 && !ok_cli_active()) {
                        ctl_auth_prepare(e->link_name);
                        rc2 = ok_cli_start(peers[pick].ip, peers[pick].port, e->link_name, r->cport,
                                           e->lport, "127.0.0.1", r->sport > 0 ? r->sport : r->cport,
                                           (!strcmp(e->role, "client") && e->fp[0]) ? e->fp : NULL,
                                           okr_pub_host() == 0);
                    }
                    else
                        rc2 = spawn_oneshot(peers[pick].ip, peers[pick].port, e->link_name, r->cport,
                                            e->lport, "127.0.0.1", r->sport > 0 ? r->sport : r->cport,
                                            okr_pub_host() == 0);
                    if (rc2 == 0) { r->started = 1; started++; }
                }
            }
        }
        return reply(fd, "{\"ok\":true,\"n\":%d,\"started\":%d}", g_okrn, started);
    }
    if (!strcmp(cmd, "okr.unload")) {
        char pth[512] = "";
        jget(req, "path", pth, sizeof pth);
        if (!pth[0]) jget(req, "okr", pth, sizeof pth);
        if (okr_reg_find(pth) < 0) {
            /* 传相对名时按 basename 再试一次 */
            const char *b = strrchr(pth, '/');
            b = b ? b + 1 : pth;
            int found = -1;
            for (int i = 0; i < g_okrn; i++) {
                const char *e2 = strrchr(g_okr[i].path, '/');
                e2 = e2 ? e2 + 1 : g_okr[i].path;
                if (!strcmp(e2, b)) { found = i; break; }
            }
            if (found < 0) return reply(fd, "{\"ok\":false,\"err\":\"not loaded\"}");
            for (int j = found; j + 1 < g_okrn; j++) g_okr[j] = g_okr[j + 1];
            g_okrn--;
            return reply(fd, "{\"ok\":true,\"n\":%d}", g_okrn);
        }
        if (okr_reg_del(pth) != 0) return reply(fd, "{\"ok\":false,\"err\":\"not loaded\"}");
        return reply(fd, "{\"ok\":true,\"n\":%d}", g_okrn);
    }
    if (!strcmp(cmd, "okr.list")) {
        char *out = malloc(16384);
        if (!out) return reply(fd, "{\"ok\":false,\"err\":\"oom\"}");
        size_t o = (size_t)snprintf(out, 16384, "{\"ok\":true,\"n\":%d,\"confs\":[", g_okrn);
        for (int i = 0; i < g_okrn; i++) {
            okr_ent_t *e = &g_okr[i];
            char pj[700], nj[160];
            json_str(pj, sizeof pj, e->path);
            json_str(nj, sizeof nj, e->note);
            o += (size_t)snprintf(out + o, 16384 - o,
                "%s{\"path\":\"%s\",\"role\":\"%s\",\"uid\":\"%s\",\"iid\":\"%s\",\"state\":%d,\"note\":\"%s\","
                "\"proxy_port\":%d,\"server_port\":%d,\"rules\":[",
                i ? "," : "", pj, e->role, e->uid, e->iid, e->state, nj, e->proxy_port, e->server_port);
            for (int j = 0; j < e->nrule; j++) {
                okr_rule_t *r = &e->rule[j];
                char nm[80];
                json_str(nm, sizeof nm, r->name);
                o += (size_t)snprintf(out + o, 16384 - o,
                    "%s{\"name\":\"%s\",\"cport\":%d,\"sport\":%d,\"upnp\":%d,\"conflict\":%s,\"started\":%s}",
                    j ? "," : "", nm, r->cport, r->sport, r->upnp,
                    r->conflict ? "true" : "false", r->started ? "true" : "false");
            }
            o += (size_t)snprintf(out + o, 16384 - o, "]}");
        }
        snprintf(out + o, 16384 - o, "]}");
        int rr = reply(fd, "%s", out);
        free(out);
        return rr;
    }

    if (!strcmp(cmd, "crypto.selftest")) {
        /* 本地往返自测：X25519 协商 → HKDF 派生 → ChaCha20 加解密 */
        uint8_t apub[32], apriv[32], bpub[32], bpriv[32];
        uint8_t s1[32], s2[32], k1[64], k2[64];
        ok_x25519_keypair(apub, apriv);
        ok_x25519_keypair(bpub, bpriv);
        ok_x25519(apriv, bpub, s1);
        ok_x25519(bpriv, apub, s2);
        uint8_t salt[8] = {0}, info[] = "okrp-v1";
        ok_hkdf_sha256(s1, 32, salt, 8, info, 7, k1, 64);
        ok_hkdf_sha256(s2, 32, salt, 8, info, 7, k2, 64);
        int same = memcmp(s1, s2, 32) == 0 && memcmp(k1, k2, 64) == 0;
        uint8_t nonce[12] = {0}, pt[17] = "hello-okrp-c-0001", ct[17], rt[17];
        ok_chacha20(k1, nonce, pt, ct, 17);
        ok_chacha20(k1, nonce, ct, rt, 17);
        int echo = memcmp(pt, rt, 17) == 0;
        return reply(fd, "{\"ok\":true,\"shared\":%s,\"chacha20\":%s}",
                     same ? "true" : "false", echo ? "true" : "false");
    }
    if (!strcmp(cmd, "link.connect")) {
        char host[64] = "", sp[16] = "0", efp[64] = "", fp[64] = "";
        jget(req, "host", host, sizeof host);
        jget(req, "port", sp, sizeof sp);
        jget(req, "fp", efp, sizeof efp);
        if (!host[0]) return reply(fd, "{\"ok\":false,\"err\":\"host required\"}");
        if (!ok_ctl_key()) return reply(fd, "{\"ok\":false,\"err\":\"no key\"}");
        int cry = 0, mux = 0;
        if (ok_mux_connect(host, atoi(sp), efp, fp, sizeof fp, &cry, &mux) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"connect failed\"}");
        return reply(fd, "{\"ok\":true,\"fp\":\"%s\",\"crypto\":%s,\"mux\":%s}",
                     fp, cry ? "true" : "false", mux ? "true" : "false");
    }
    if (!strcmp(cmd, "link.status")) {
        int con = 0, enc = 0, mx = 0, ss = 0; char err[128] = "";
        ok_mux_status(&con, &enc, &mx, &ss, err, sizeof err);
        return reply(fd, "{\"ok\":true,\"connected\":%s,\"encrypted\":%s,\"mux\":%s,"
                         "\"single\":%d,\"err\":\"%s\"}",
                     con ? "true" : "false", enc ? "true" : "false",
                     mx ? "true" : "false", ss, err);
    }
    if (!strcmp(cmd, "link.close")) { ok_mux_disconnect(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "tunnel.open")) {
        char sp[16] = "0"; jget(req, "lport", sp, sizeof sp);
        char st[16] = "8000"; jget(req, "timeout", st, sizeof st);
        int rc = ok_mux_tunnel_open(atoi(sp), atoi(st));
        if (rc == 0) return reply(fd, "{\"ok\":true,\"tunnel\":1}");
        if (rc == -2) { int c2,e2,m2,s2; char er[128]="";
            ok_mux_status(&c2,&e2,&m2,&s2,er,sizeof er);
            char ej[256] = ""; json_str(ej, sizeof ej, er);
            return reply(fd, "{\"ok\":false,\"err\":\"remote refused\",\"detail\":\"%s\"}", ej); }
        if (rc == -3) return reply(fd, "{\"ok\":false,\"err\":\"timeout\"}");
        return reply(fd, "{\"ok\":false,\"err\":\"not connected\"}");
    }
    if (!strcmp(cmd, "tunnel.send")) {
        char data[150000] = ""; jget(req, "data", data, sizeof data);
        uint8_t raw[72000]; ssize_t rl = ok_b64_decode(data, strlen(data), raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"bad data\"}");
        if (ok_mux_tunnel_send(raw, (size_t)rl) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"send failed\"}");
        return reply(fd, "{\"ok\":true,\"sent\":%zd}", rl);
    }
    if (!strcmp(cmd, "tunnel.recv")) {
        char st[16] = "2000"; jget(req, "timeout", st, sizeof st);
        uint8_t raw[65536]; ssize_t rl = ok_mux_tunnel_recv(atoi(st), raw, sizeof raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"no tunnel\"}");
        if (rl == 0) return reply(fd, "{\"ok\":false,\"err\":\"timeout\"}");
        char b64[150000]; ok_b64_encode(raw, (size_t)rl, b64);
        return reply(fd, "{\"ok\":true,\"n\":%zd,\"data\":\"%s\"}", rl, b64);
    }
    if (!strcmp(cmd, "tunnel.close")) {
        ok_mux_tunnel_close(); return reply(fd, "{\"ok\":true}");
    }
    if (!strcmp(cmd, "stream.open")) {
        char ss[16] = "0", sp[16] = "0"; jget(req, "sid", ss, sizeof ss); jget(req, "lport", sp, sizeof sp);
        if (ok_mux_stream_open(atoi(ss), atoi(sp)) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"open failed\"}");
        return reply(fd, "{\"ok\":true,\"sid\":%d}", atoi(ss));
    }
    if (!strcmp(cmd, "stream.state")) {
        char ss[16] = "0"; jget(req, "sid", ss, sizeof ss);
        return reply(fd, "{\"ok\":true,\"state\":%d}", ok_mux_stream_state(atoi(ss)));
    }
    if (!strcmp(cmd, "stream.send")) {
        char ss[16] = "0", data[150000] = ""; jget(req, "sid", ss, sizeof ss); jget(req, "data", data, sizeof data);
        uint8_t raw[72000]; ssize_t rl = ok_b64_decode(data, strlen(data), raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"bad data\"}");
        if (ok_mux_stream_send(atoi(ss), raw, (size_t)rl) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"send failed\"}");
        return reply(fd, "{\"ok\":true,\"sent\":%zd}", rl);
    }
    if (!strcmp(cmd, "stream.recv")) {
        char ss[16] = "0", st[16] = "2000"; jget(req, "sid", ss, sizeof ss); jget(req, "timeout", st, sizeof st);
        uint8_t raw[65536]; ssize_t rl = ok_mux_stream_recv(atoi(ss), atoi(st), raw, sizeof raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"no stream\"}");
        if (rl == 0) return reply(fd, "{\"ok\":false,\"err\":\"timeout\"}");
        char b64[150000]; ok_b64_encode(raw, (size_t)rl, b64);
        return reply(fd, "{\"ok\":true,\"n\":%zd,\"data\":\"%s\"}", rl, b64);
    }
    if (!strcmp(cmd, "stream.close")) {
        char ss[16] = "0"; jget(req, "sid", ss, sizeof ss);
        ok_mux_stream_close(atoi(ss));
        return reply(fd, "{\"ok\":true}");
    }
    if (!strcmp(cmd, "us.open")) {
        char host[64] = "127.0.0.1", sp[16] = "0";
        jget(req, "host", host, sizeof host); jget(req, "port", sp, sizeof sp);
        if (g_udpfd < 0) g_udpfd = ok_udp_bind(0);
        if (g_udpfd < 0) return reply(fd, "{\"ok\":false,\"err\":\"udp not bound\"}");
        if (ok_us_open(g_udpfd, host, atoi(sp)) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"open failed\"}");
        struct sockaddr_in ss; socklen_t sl = sizeof ss;
        getsockname(g_udpfd, (struct sockaddr *)&ss, &sl);
        return reply(fd, "{\"ok\":true,\"lport\":%d,\"peer\":\"%s:%s\"}",
                     ntohs(ss.sin_port), host, sp);
    }
    if (!strcmp(cmd, "us.send")) {
        char data[150000] = ""; jget(req, "data", data, sizeof data);
        uint8_t raw[72000]; ssize_t rl = ok_b64_decode(data, strlen(data), raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"bad data\"}");
        if (ok_us_send(raw, (size_t)rl) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"send failed\"}");
        return reply(fd, "{\"ok\":true,\"sent\":%zd}", rl);
    }
    if (!strcmp(cmd, "us.recv")) {
        char st[16] = "2000"; jget(req, "timeout", st, sizeof st);
        uint8_t raw[65536]; ssize_t rl = ok_us_recv(atoi(st), raw, sizeof raw);
        if (rl < 0) return reply(fd, "{\"ok\":false,\"err\":\"closed\"}");
        if (rl == 0) return reply(fd, "{\"ok\":false,\"err\":\"timeout\"}");
        char b64[150000]; ok_b64_encode(raw, (size_t)rl, b64);
        return reply(fd, "{\"ok\":true,\"n\":%zd,\"data\":\"%s\"}", rl, b64);
    }
    if (!strcmp(cmd, "us.stat")) {
        int64_t bi = 0, bo = 0; int b1 = 0, e1 = 0, cl = 0; char er[128] = "";
        ok_us_stat(&bi, &bo, &b1, &e1, &cl, er, sizeof er);
        return reply(fd, "{\"ok\":true,\"active\":%s,\"in\":%lld,\"out\":%lld,\"base\":%d,\"expect\":%d,"
                         "\"closed\":%s,\"err\":\"%s\"}",
                     ok_us_active() ? "true" : "false", (long long)bi, (long long)bo, b1, e1,
                     cl ? "true" : "false", er);
    }
    if (!strcmp(cmd, "us.close")) { ok_us_close(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "netif.list")) {
        ok_if_t ifs[32];
        int n = ok_netif_list(ifs, 32);
        if (n < 0) return reply(fd, "{\"ok\":false,\"err\":\"list failed\"}");
        char out[8192]; size_t o = 0;
        o += (size_t)snprintf(out + o, sizeof out - o, "{\"ok\":true,\"n\":%d,\"ifaces\":[", n);
        for (int i = 0; i < n; i++) {
            o += (size_t)snprintf(out + o, sizeof out - o,
                "%s{\"name\":\"%s\",\"addr\":\"%s\",\"mask\":\"%s\",\"net\":\"%s\","
                "\"mtu\":%d,\"p2p\":%s,\"gnb\":%s}",
                i ? "," : "", ifs[i].name, ifs[i].addr, ifs[i].mask, ifs[i].net,
                ifs[i].mtu, ifs[i].p2p ? "true" : "false", ifs[i].gnb ? "true" : "false");
            if (o > sizeof out - 256) break;
        }
        o += (size_t)snprintf(out + o, sizeof out - o, "]}");
        return reply(fd, "%s", out);
    }
    if (!strcmp(cmd, "netif.isgnb")) {
        char ip[32] = "", extra[256] = "", hit[64] = "";
        jget(req, "ip", ip, sizeof ip);
        jget(req, "extra", extra, sizeof extra);
        int yes = ok_netif_is_gnb_ip(ip, extra, hit, sizeof hit);
        return reply(fd, "{\"ok\":true,\"ip\":\"%s\",\"gnb\":%s,\"net\":\"%s\"}",
                     ip, yes ? "true" : "false", hit);
    }
    if (!strcmp(cmd, "ident.show")) {
        char name[64] = "", mac[32] = "", uid[64] = "", iid[64] = "", def[64] = "";
        ok_ident_primary_iface(name, sizeof name);
        ok_ident_mac(name, mac, sizeof mac);
        ok_uid(uid, sizeof uid);
        ok_iid(iid, sizeof iid);
        ok_ident_default_iface(def, sizeof def);
        char ej[128] = ""; json_str(ej, sizeof ej, name);
        return reply(fd, "{\"ok\":true,\"uid\":\"%s\",\"iid\":\"%s\",\"iface\":\"%s\",\"mac\":\"%s\","
                         "\"default_route\":\"%s\"}",
                     uid[0] ? uid : "unknown", iid[0] ? iid : "unknown", ej, mac, def);
    }
    if (!strcmp(cmd, "iid.regen")) {
        char iid[64] = "";
        if (ok_iid_regen(iid, sizeof iid) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"regen failed\"}");
        return reply(fd, "{\"ok\":true,\"iid\":\"%s\"}", iid);
    }
    if (!strcmp(cmd, "vhost.parse")) {
        char text[512] = ""; jget(req, "text", text, sizeof text);
        char dl[16] = "0"; jget(req, "lport", dl, sizeof dl);
        ok_vhost_rule r[32];
        int n = ok_vhost_parse(text, atoi(dl), r, 32);
        char out[1024]; size_t o = (size_t)snprintf(out, sizeof out, "{\"ok\":true,\"n\":%d,\"rules\":[", n);
        for (int i = 0; i < n; i++)
            o += (size_t)snprintf(out + o, sizeof out - o, "%s{\"name\":\"%s\",\"lport\":%d}",
                                  i ? "," : "", r[i].name, r[i].lport);
        snprintf(out + o, sizeof out - o, "]}");
        return reply(fd, "%s", out);
    }
    if (!strcmp(cmd, "vhost.match")) {
        char host[128] = "", text[512] = "", dl[16] = "0";
        jget(req, "host", host, sizeof host);
        jget(req, "text", text, sizeof text);
        jget(req, "lport", dl, sizeof dl);
        ok_vhost_rule r[32];
        int n = ok_vhost_parse(text, atoi(dl), r, 32);
        int lp = ok_vhost_match(host, r, n);
        return reply(fd, "{\"ok\":true,\"host\":\"%s\",\"lport\":%d}", host, lp);
    }
    if (!strcmp(cmd, "vhost.host")) {
        /* 从原始首包文本里解析 Host / SNI */
        char head[1024] = ""; jget(req, "head", head, sizeof head);
        char host[128] = "";
        if (head[0] == 'H' || head[0] == 'G' || head[0] == 'P' || head[0] == 'D')
            ok_vhost_http_host((const uint8_t *)head, strlen(head), host, sizeof host);
        else ok_vhost_sni((const uint8_t *)head, strlen(head), host, sizeof host);
        return reply(fd, "{\"ok\":true,\"host\":\"%s\"}", host);
    }
    if (!strcmp(cmd, "net.iface")) {
        char name[32] = "", ip[32] = "";
        int r = ok_netif_egress(name, sizeof name, ip, sizeof ip);
        /* 实试一把锁，报告这份内核/这份权限实际能用哪一级手段（1 ifindex、2 设备名、0 未锁） */
        int lock = 0;
        int probe = socket(AF_INET, SOCK_DGRAM, 0);
        if (probe >= 0) { lock = ok_net_lock_fd(probe); close(probe); }
        return reply(fd, "{\"ok\":true,\"iface\":\"%s\",\"ip\":\"%s\",\"selected\":%s,\"lock\":%d}",
                     name, ip, r == 0 ? "true" : "false", lock);
    }
    if (!strcmp(cmd, "net.public")) {
        char ip[46] = "";
        ok_netif_public_ip(ip, sizeof ip);
        int same = ok_netif_is_public_host();
        return reply(fd, "{\"ok\":true,\"ip\":\"%s\",\"public_host\":%s}",
                     ip, same == 1 ? "true" : same == 0 ? "false" : "null");
    }
    if (!strcmp(cmd, "tracker.hash")) {
        char swarm[256] = ""; jget(req, "swarm", swarm, sizeof swarm);
        uint8_t h[20]; char hex[41];
        ok_tracker_hash(swarm, h); ok_hex(h, 20, hex);
        return reply(fd, "{\"ok\":true,\"swarm\":\"%s\",\"info_hash\":\"%s\"}", swarm, hex);
    }
    if (!strcmp(cmd, "tracker.announce")) {
        char host[128] = "", sp[16] = "0", swarm[256] = "", mp[16] = "0", to[16] = "5000";
        jget(req, "host", host, sizeof host); jget(req, "port", sp, sizeof sp);
        jget(req, "swarm", swarm, sizeof swarm); jget(req, "my_port", mp, sizeof mp);
        jget(req, "timeout", to, sizeof to);
        uint8_t h[20];
        if (swarm[0]) ok_tracker_hash(swarm, h);
        else { char hx[64] = ""; jget(req, "info_hash", hx, sizeof hx);
               for (int i = 0; i < 20; i++) { char b[3] = {hx[i*2], hx[i*2+1], 0}; h[i] = (uint8_t)strtoul(b, NULL, 16); } }
        ok_peer_t peers[64];
        char used[160] = "";
        int n;
        if (host[0]) {
            n = ok_tracker_announce(host, atoi(sp), h, atoi(mp), atoi(to), peers, 64, NULL);
        } else {
            /* 没给 host 就用内置的五个公共 tracker，按顺序试 */
            n = ok_tracker_any(h, atoi(mp), atoi(to), peers, 64, used, sizeof used);
            if (used[0]) snprintf(host, sizeof host, "%s", used);
        }
        if (n < 0) return reply(fd, "{\"ok\":false,\"err\":\"announce failed\",\"code\":%d}", n);
        char out[4096]; size_t o = (size_t)snprintf(out, sizeof out,
            "{\"ok\":true,\"n\":%d,\"tracker\":\"%s\",\"peers\":[", n, host);
        for (int i = 0; i < n; i++)
            o += (size_t)snprintf(out + o, sizeof out - o, "%s{\"ip\":\"%s\",\"port\":%d}",
                                  i ? "," : "", peers[i].ip, peers[i].port);
        snprintf(out + o, sizeof out - o, "]}");
        return reply(fd, "%s", out);
    }
    if (!strcmp(cmd, "link.resolve")) {
        /* 按服务端 ID 走内置 tracker，拿 peers；id 就是 swarm 名 */
        char id[128] = "", to[16] = "3000", mp[16] = "0";
        jget(req, "id", id, sizeof id);
        jget(req, "timeout", to, sizeof to);
        jget(req, "my_port", mp, sizeof mp);
        if (!id[0]) return reply(fd, "{\"ok\":false,\"err\":\"id required\"}");
        uint8_t h[20];
        ok_tracker_hash(id, h);
        ok_peer_t peers[64];
        char used[160] = "";
        int n = ok_tracker_any(h, atoi(mp), atoi(to), peers, 64, used, sizeof used);
        if (n < 0) return reply(fd, "{\"ok\":false,\"err\":\"no tracker answered\"}");
        char out[4096];
        size_t o = (size_t)snprintf(out, sizeof out,
            "{\"ok\":true,\"id\":\"%s\",\"tracker\":\"%s\",\"n\":%d,\"peers\":[", id, used, n);
        for (int i = 0; i < n; i++)
            o += (size_t)snprintf(out + o, sizeof out - o, "%s{\"ip\":\"%s\",\"port\":%d}",
                                  i ? "," : "", peers[i].ip, peers[i].port);
        snprintf(out + o, sizeof out - o, "]}");
        return reply(fd, "%s", out);
    }
    if (!strcmp(cmd, "proxy.start")) {
        char sp[16] = "0", bi[64] = "127.0.0.1";
        jget(req, "port", sp, sizeof sp); jget(req, "bind", bi, sizeof bi);
        if (ok_proxy_start(atoi(sp), bi) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"bind failed\"}");
        int port = 0, conns = 0; int64_t b = 0;
        ok_proxy_stat(&port, &conns, &b);
        return reply(fd, "{\"ok\":true,\"port\":%d,\"bind\":\"%s\"}", port, bi);
    }
    if (!strcmp(cmd, "proxy.stat")) {
        int port = 0, conns = 0; int64_t b = 0;
        ok_proxy_stat(&port, &conns, &b);
        return reply(fd, "{\"ok\":true,\"port\":%d,\"conns\":%d,\"bytes\":%lld}", port, conns, (long long)b);
    }
    if (!strcmp(cmd, "proxy.stop")) { ok_proxy_stop(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "dht.open")) {
        char sp[16] = "0", bd[64] = "::";
        jget(req, "port", sp, sizeof sp); jget(req, "bind", bd, sizeof bd);
        if (ok_dht_open(atoi(sp), bd) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"bind failed\"}");
        char idh[41], ad[64]; int pt = 0, nn = 0, sn = 0;
        ok_dht_stat(idh, sizeof idh, ad, sizeof ad, &pt, &nn, &sn);
        return reply(fd, "{\"ok\":true,\"id\":\"%s\",\"addr\":\"%s\",\"port\":%d}", idh, ad, pt);
    }
    if (!strcmp(cmd, "dht.stat")) {
        if (!ok_dht_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        char idh[41], ad[64]; int pt = 0, nn = 0, sn = 0;
        ok_dht_stat(idh, sizeof idh, ad, sizeof ad, &pt, &nn, &sn);
        return reply(fd, "{\"ok\":true,\"id\":\"%s\",\"addr\":\"%s\",\"port\":%d,\"nodes\":%d,\"store\":%d}", idh, ad, pt, nn, sn);
    }
    if (!strcmp(cmd, "dht.ping")) {
        char host[64] = "127.0.0.1"; int port = 0;
        if (jget(req, "host", host, sizeof host) < 0) return reply(fd, "{\"ok\":false,\"err\":\"host\"}");
        char ps[16] = "0"; jget(req, "port", ps, sizeof ps); port = atoi(ps);
        char id[41];
        if (ok_dht_ping(host, port, id, sizeof id) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"no reply\"}");
        return reply(fd, "{\"ok\":true,\"id\":\"%s\"}", id);
    }
    if (!strcmp(cmd, "dht.observe")) {
        char host[64] = "127.0.0.1", ps[16] = "0";
        jget(req, "host", host, sizeof host); jget(req, "port", ps, sizeof ps);
        char oh[64]; int op = 0;
        if (ok_dht_observe(host, atoi(ps), oh, sizeof oh, &op) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"no reply\"}");
        return reply(fd, "{\"ok\":true,\"host\":\"%s\",\"port\":%d}", oh, op);
    }
    if (!strcmp(cmd, "dht.find")) {
        char host[64] = "127.0.0.1", ps[16] = "0", tg[64] = "";
        jget(req, "host", host, sizeof host); jget(req, "port", ps, sizeof ps); jget(req, "target", tg, sizeof tg);
        int found = 0;
        if (ok_dht_find_node(host, atoi(ps), tg, &found) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"no reply\"}");
        return reply(fd, "{\"ok\":true,\"nodes\":%d}", found);
    }
    if (!strcmp(cmd, "dht.peers")) {
        char *buf = malloc(400000);
        int n = ok_dht_peers_dump(buf, 400000);
        char *r2 = malloc(400100);
        snprintf(r2, 400100, "{\"ok\":true,\"count\":%d,\"nodes\":%s}", n, buf);
        free(buf); { int w = reply_raw(fd, r2); free(r2); return w; }
    }
    if (!strcmp(cmd, "dht.bootstrap")) {
        char host[64] = "127.0.0.1", ps[16] = "0";
        jget(req, "host", host, sizeof host); jget(req, "port", ps, sizeof ps);
        int ok = 0;
        ok_dht_bootstrap(host, atoi(ps), &ok);
        return reply(fd, "{\"ok\":%s,\"nodes\":%d}", ok ? "true" : "false", ok);
    }
    if (!strcmp(cmd, "dht.publish")) {
        char dev[80] = "", ps[16] = "0", ttl[16] = "3600", ad[256] = "";
        jget(req, "dev", dev, sizeof dev); jget(req, "port", ps, sizeof ps);
        jget(req, "ttl", ttl, sizeof ttl); jget(req, "addrs", ad, sizeof ad);
        char *addrs[8]; int na = 0;
        char *tok = strtok(ad, ",");
        while (tok && na < 8) { addrs[na++] = tok; tok = strtok(NULL, ","); }
        int st = 0, fa = 0;
        int rc = ok_dht_publish(dev, addrs, na, atoi(ps), atoi(ttl), &st, &fa);
        return reply(fd, "{\"ok\":%s,\"stored\":%d,\"failed\":%d}", rc == 0 ? "true" : "false", st, fa);
    }
    if (!strcmp(cmd, "dht.lookup")) {
        char dev[80] = "";
        jget(req, "dev", dev, sizeof dev);
        char *buf = malloc(400000);
        int n = ok_dht_lookup(dev, buf, 400000);
        char *r2 = malloc(400100);
        snprintf(r2, 400100, "{\"ok\":true,\"count\":%d,\"records\":%s}", n, buf);
        free(buf); { int w = reply_raw(fd, r2); free(r2); return w; }
    }
    if (!strcmp(cmd, "dht.signal.put") || !strcmp(cmd, "dht.signal.announce")) {
        char tg[96] = "", dev[80] = "", host[64] = "127.0.0.1", ps[16] = "0";
        char ph[64] = "", pp[16] = "0";
        jget(req, "target", tg, sizeof tg); jget(req, "dev", dev, sizeof dev);
        jget(req, "host", host, sizeof host); jget(req, "port", ps, sizeof ps);
        jget(req, "phost", ph, sizeof ph); jget(req, "pport", pp, sizeof pp);
        int sent = 0;
        if (ph[0] && atoi(pp))
            sent = ok_dht_signal_announce_peer(tg, dev, host, atoi(ps), ph, atoi(pp), &sent);
        else
            sent = ok_dht_signal_announce(tg, dev, host, atoi(ps), &sent);
        return reply(fd, "{\"ok\":true,\"sent\":%d}", sent);
    }
    if (!strcmp(cmd, "dht.signal.fetch")) {
        char tg[96] = "";
        jget(req, "target", tg, sizeof tg);
        char *buf = malloc(400000);
        int n = ok_dht_signal_fetch(tg, buf, 400000);
        char *r2 = malloc(400100);
        snprintf(r2, 400100, "{\"ok\":true,\"count\":%d,\"signals\":%s}", n, buf);
        free(buf); { int w = reply_raw(fd, r2); free(r2); return w; }
    }
    if (!strcmp(cmd, "dht.attach")) {
        char dev[80] = "", host[64] = "127.0.0.1", ps[16] = "0", ph[64] = "127.0.0.1", pp[16] = "0";
        jget(req, "dev", dev, sizeof dev); jget(req, "host", host, sizeof host);
        jget(req, "port", ps, sizeof ps); jget(req, "phost", ph, sizeof ph); jget(req, "pport", pp, sizeof pp);
        int ok = ok_dht_attach(dev, host, atoi(ps), ph, atoi(pp));
        return reply(fd, "{\"ok\":%s}", ok ? "true" : "false");
    }
    if (!strcmp(cmd, "dht.inbox")) {
        char dev[80] = "";
        jget(req, "dev", dev, sizeof dev);
        uint8_t *pl = NULL; size_t n = 0; int seq = 0;
        if (ok_dht_inbox_pop(dev, &pl, &n, &seq) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"empty\"}");
        char b64[8192];
        ok_b64_encode(pl, n > 6000 ? 6000 : n, b64);
        free(pl);
        return reply(fd, "{\"ok\":true,\"seq\":%d,\"len\":%zu,\"data\":\"%s\"}", seq, n, b64);
    }
    if (!strcmp(cmd, "dht.state.save")) {
        int ok = ok_dht_save_state();
        return reply(fd, "{\"ok\":%s}", ok ? "true" : "false");
    }
    if (!strcmp(cmd, "dht.state.load")) {
        int n = 0;
        ok_dht_load_state(&n);
        return reply(fd, "{\"ok\":true,\"nodes\":%d}", n);
    }
    if (!strcmp(cmd, "dht.close")) { ok_dht_close(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "btdht.open")) {
        char ps[16] = "0"; jget(req, "port", ps, sizeof ps);
        char idh[41]; int pt = 0;
        if (ok_bt_open(atoi(ps), idh, sizeof idh, &pt) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"bind failed\"}");
        return reply(fd, "{\"ok\":true,\"id\":\"%s\",\"port\":%d}", idh, pt);
    }
    if (!strcmp(cmd, "btdht.close")) { ok_bt_close(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "btdht.stat")) {
        if (!ok_bt_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        char st[512]; int nn = 0, nnp = 0;
        ok_bt_stat(st, sizeof st, &nn, &nnp);
        return reply(fd, "{\"ok\":true,\"stat\":%s}", st);
    }
    if (!strcmp(cmd, "btdht.bootstrap")) {
        if (!ok_bt_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        char seeds[256] = ""; jget(req, "seeds", seeds, sizeof seeds);
        int nn = 0;
        if (ok_bt_bootstrap(seeds, &nn) != 0) return reply(fd, "{\"ok\":false,\"err\":\"bootstrap\"}");
        return reply(fd, "{\"ok\":true,\"nodes\":%d}", nn);
    }
    if (!strcmp(cmd, "btdht.nameih")) {
        char name[96] = ""; jget(req, "name", name, sizeof name);
        if (!name[0]) return reply(fd, "{\"ok\":false,\"err\":\"name\"}");
        uint8_t ih[20]; char hx[41];
        ok_bt_name_ih(name, "okrp", ih);
        for (int i = 0; i < 20; i++) sprintf(hx + i * 2, "%02x", ih[i]);
        hx[40] = 0;
        return reply(fd, "{\"ok\":true,\"infohash\":\"%s\"}", hx);
    }
    if (!strcmp(cmd, "btdht.getpeers")) {
        if (!ok_bt_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        char hex[64] = "", name[96] = "", ts[16] = "20";
        jget(req, "ih", hex, sizeof hex); jget(req, "name", name, sizeof name); jget(req, "timeout", ts, sizeof ts);
        uint8_t ih[20];
        if (hex[0]) { if (hex20(hex, ih) != 0) return reply(fd, "{\"ok\":false,\"err\":\"ih\"}"); }
        else if (name[0]) ok_bt_name_ih(name, "okrp", ih);
        else return reply(fd, "{\"ok\":false,\"err\":\"ih/name\"}");
        char *peers = calloc(1, 8192);
        int nf = 0;
        int rc = ok_bt_getpeers(ih, atoi(ts), peers, 8192, &nf);
        if (rc == -1) { free(peers); return reply(fd, "{\"ok\":false,\"err\":\"not running\"}"); }
        snprintf(peers + strlen(peers), 8192 - strlen(peers), "");
        char *r = malloc(16384);
        snprintf(r, 16384, "{\"ok\":true,\"peers\":[%s],\"count\":%d}", peers, nf);
        free(peers);
        int rr = reply(fd, r);
        free(r);
        return rr;
    }
    if (!strcmp(cmd, "btdht.announce")) {
        if (!ok_bt_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        char hex[64] = "", name[96] = "", ps[16] = "0";
        jget(req, "ih", hex, sizeof hex); jget(req, "name", name, sizeof name); jget(req, "port", ps, sizeof ps);
        uint8_t ih[20];
        if (hex[0]) { if (hex20(hex, ih) != 0) return reply(fd, "{\"ok\":false,\"err\":\"ih\"}"); }
        else if (name[0]) ok_bt_name_ih(name, "okrp", ih);
        else return reply(fd, "{\"ok\":false,\"err\":\"ih/name\"}");
        int okc = 0;
        if (ok_bt_announce(ih, atoi(ps), &okc) != 0) return reply(fd, "{\"ok\":false,\"err\":\"announce\"}");
        return reply(fd, "{\"ok\":true,\"announced\":%d}", okc);
    }
    if (!strcmp(cmd, "btdht.publish")) {
        char name[96] = "", ps[16] = "0", ts[16] = "20", seeds[256] = "";
        jget(req, "name", name, sizeof name); jget(req, "port", ps, sizeof ps);
        jget(req, "timeout", ts, sizeof ts); jget(req, "seeds", seeds, sizeof seeds);
        if (!name[0]) return reply(fd, "{\"ok\":false,\"err\":\"name\"}");
        int okc = 0, tokc = 0;
        if (ok_bt_publish(name, atoi(ps), atoi(ts), seeds, &okc, &tokc) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"dht\"}");
        return reply(fd, "{\"ok\":true,\"announced\":%d,\"tokens\":%d}", okc, tokc);
    }
    if (!strcmp(cmd, "btdht.resolve")) {
        char name[96] = "", ts[16] = "20", seeds[256] = "";
        jget(req, "name", name, sizeof name); jget(req, "timeout", ts, sizeof ts); jget(req, "seeds", seeds, sizeof seeds);
        if (!name[0]) return reply(fd, "{\"ok\":false,\"err\":\"name\"}");
        char *peers = calloc(1, 8192);
        int rc = ok_bt_resolve(name, atoi(ts), seeds, peers, 8192);
        char *r = malloc(16384);
        snprintf(r, 16384, "{\"ok\":%s,\"peers\":[%s]}", rc == 0 ? "true" : "false", peers);
        free(peers);
        int rr = reply(fd, r);
        free(r);
        return rr;
    }
    if (!strcmp(cmd, "tstun.discover")) {
        char lp[16] = "0", sv[256] = "", tt[16] = "5000";
        jget(req, "lport", lp, sizeof lp); jget(req, "servers", sv, sizeof sv); jget(req, "timeout", tt, sizeof tt);
        char ip[46] = ""; int pt = 0;
        if (ok_tstun_discover(atoi(lp), sv, atoi(tt), ip, sizeof ip, &pt) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"no stun reply\"}");
        return reply(fd, "{\"ok\":true,\"ip\":\"%s\",\"port\":%d}", ip, pt);
    }
    if (!strcmp(cmd, "srv.start")) {
        char lp[16] = "0", bd[64] = "0.0.0.0";
        if (jget(req, "cport", lp, sizeof lp) < 0) jget(req, "lport", lp, sizeof lp);
        if (atoi(lp) <= 0) return reply(fd, "{\"ok\":false,\"err\":\"cport\"}");
        jget(req, "bind", bd, sizeof bd);
        int rc = ok_srv_start(atoi(lp), bd);
        if (rc == -1) return reply(fd, "{\"ok\":false,\"err\":\"already running\"}");
        if (rc != 0) return reply(fd, "{\"ok\":false,\"err\":\"listen failed\"}");
        char pub[8] = "", to[16] = "3000";
        jget(req, "publish", pub, sizeof pub);
        jget(req, "timeout", to, sizeof to);
        if (pub[0] && strcmp(pub, "0") != 0) {
            /* 用自己的 ID 当 swarm 名注册，客户端就能按 ID 找到这台设备 */
            char id[64] = "";
            if (ok_iid(id, sizeof id) != 0)
                return reply(fd, "{\"ok\":true,\"port\":%d,\"publish\":false,\"publish_err\":\"no id\"}", atoi(lp));
            uint8_t h[20];
            ok_tracker_hash(id, h);
            ok_peer_t peers[8];
            char used[160] = "";
            int n = ok_tracker_any(h, atoi(lp), atoi(to), peers, 8, used, sizeof used);
            if (n < 0)
                return reply(fd, "{\"ok\":true,\"port\":%d,\"id\":\"%s\",\"publish\":false,\"publish_err\":\"no tracker answered\"}", atoi(lp), id);
            return reply(fd, "{\"ok\":true,\"port\":%d,\"id\":\"%s\",\"publish\":true,\"tracker\":\"%s\"}", atoi(lp), id, used);
        }
        return reply(fd, "{\"ok\":true,\"port\":%d}", atoi(lp));
    }
    if (!strcmp(cmd, "srv.stop")) { ok_srv_stop(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "srv.stat")) {
        if (!ok_srv_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        int p = 0, c = 0, st = 0; int64_t by = 0;
        ok_srv_stat(&p, &c, &by, &st);
        return reply(fd, "{\"ok\":true,\"port\":%d,\"conns\":%d,\"bytes\":%lld,\"streams\":%d}", p, c, (long long)by, st);
    }
    if (!strcmp(cmd, "cli.start")) {
        char lp[16] = "0", bh[64] = "127.0.0.1", bp[16] = "0", ln[64] = "c", fp[80] = "";
        jget(req, "cport", lp, sizeof lp);     /* 本地监听 */
        jget(req, "sport", bp, sizeof bp);     /* 目标端口 */
        jget(req, "bhost", bh, sizeof bh);
        jget(req, "link", ln, sizeof ln); jget(req, "fp", fp, sizeof fp);
        /* 客户端模式导入配置种子：请求里可以带 --okr/--seed，优先生效于守护进程的默认 */
        char okfp[512] = "", sdpath[512] = "";
        jget(req, "okr", okfp, sizeof okfp);
        jget(req, "seed", sdpath, sizeof sdpath);
        const char *OKRS = okfp[0] ? okfp : (g_opts.okr ? g_opts.okr : "");
        const char *SEED = sdpath[0] ? sdpath : (g_opts.seed ? g_opts.seed : "");
        /* 配置优先：先算 id，再决定批量还是单条 */
        char rid[128] = "";
        if (OKRS && OKRS[0]) {
            ok_seed_t sd;
            if (ok_parse_okr(OKRS, &sd) == 0) {
                const char *cv = sd.crypto[0] ? sd.crypto : "1";
                const char *mv = sd.mux[0] ? sd.mux : "1";
                if (strcmp(cv, "1") && strcmp(cv, "on"))
                    return reply(fd, "{\"ok\":false,\"err\":\"crypto=0 unsupported (协议固定加密）\"}");
                if (strcmp(mv, "1") && strcmp(mv, "on"))
                    return reply(fd, "{\"ok\":false,\"err\":\"mux=0 unsupported（协议固定多路）\"}");
            }
            if (ok_parse_okr(OKRS, &sd) == 0 && sd.link_id[0]) {
                snprintf(rid, sizeof rid, "%s", sd.link_id);
                if (!strcmp(ln, "c") && sd.link_name[0]) snprintf(ln, sizeof ln, "%s", sd.link_name);
            }
        }
        if (!rid[0] && SEED && SEED[0]) {
            ok_seed_t sd;
            if (ok_seed_load(SEED, &sd) == 0 && sd.link_id[0])
                snprintf(rid, sizeof rid, "%s", sd.link_id);
        }

        /* 没显式指定配置、也没给本地端口：按注册表里所有 client 配置建 */
        if (!okfp[0] && !sdpath[0] && atoi(lp) <= 0 && okr_reg_has_startable())
            return cli_start_all(fd);

        /* 命令行没给本地端口：按配置的每个 [port] 段逐条建 */
        if (OKRS && OKRS[0] && atoi(lp) <= 0) {
            int cf = 0;
            char cl[16] = "", cnm[64] = "";
            if (ok_okr_port_at(OKRS, 0, &cf, cl, sizeof cl, cnm, sizeof cnm))
                return cli_start_cfg(fd, OKRS, rid, bh, ln, fp);
        }

        /* 单条：端口缺省值也从配置取 */
        if (OKRS && OKRS[0]) {
            ok_seed_t sd;
            if (ok_parse_okr(OKRS, &sd) == 0) {
                int cf = 0;
                char cl[16] = "", cnm[64] = "";
                if (ok_okr_port_first(OKRS, &cf, cl, sizeof cl, cnm, sizeof cnm)) {
                    /* 命令行显式给了就用命令行的，只补缺省的那一半 */
                    if (atoi(bp) <= 0 && cl[0]) snprintf(bp, sizeof bp, "%s", cl);
                    if (atoi(lp) <= 0 && cf > 0) snprintf(lp, sizeof lp, "%d", cf);
                }
            }
        }

        int rc = -2;
        char tried[512] = "";
        if (rid[0]) {
            ok_peer_t peers[32];
            char used[160] = "";
            int n = okr_resolve_cands(rid, peers, 32, used, sizeof used);
            size_t to = 0;
            for (int i = 0; i < n && rc != 0; i++) {
                if (peers[i].port <= 0) continue;
                to += (size_t)snprintf(tried + to, sizeof tried - to, "%s%s:%d",
                                       to ? "," : "", peers[i].ip, peers[i].port);
                for (int attempt = 0; attempt < 3 && rc != 0; attempt++) {
                    rc = ok_cli_start(peers[i].ip, peers[i].port, ln, atoi(lp), -1, bh, atoi(bp),
                                      fp[0] ? fp : NULL, 1);
                    if (rc != 0) sleep(1);
                }
            }
        }
        /* 服务端在 NAT 后：没有本地入口可建，按 [link] peer 反向发起，隧道建好等对方来请求 */
        if (rc == -2 && OKRS && OKRS[0]) {
            ok_seed_t sd;
            if (ok_parse_okr(OKRS, &sd) == 0 && !strcmp(sd.role, "server") && sd.npeer > 0) {
                ok_peer_t ps[32]; int np = 0; char us[160] = "";
                if (sd.iid[0]) np = okr_resolve_cands(sd.iid, ps, 32, us, sizeof us);
                for (int k = 0; k < np; k++) {
                    if (ps[k].port <= 0) continue;
                    if (!tcp_reachable(ps[k].ip, ps[k].port, 3000)) continue;
                    char stem[128]; conf_stem(OKRS, stem, sizeof stem);
                    if (spawn_oneshot(ps[k].ip, ps[k].port, stem,
                                      0, -1, "127.0.0.1", 0, 1) == 0)
                        return reply(fd, "{\"ok\":true,\"role\":\"server\",\"dialed\":true,\"peer\":\"%s:%d\",\"cands\":%d}",
                                     ps[k].ip, ps[k].port, np);
                }
                return reply(fd, "{\"ok\":false,\"err\":\"server dial failed\",\"cands\":%d}", np);
            }
        }
        if (rc == -1) return reply(fd, "{\"ok\":false,\"err\":\"already running\"}");
        if (rc == -2) {
            char tj[600];
            json_str(tj, sizeof tj, tried);
            return reply(fd, "{\"ok\":false,\"err\":\"connect failed\",\"id\":\"%s\",\"tried\":\"%s\"}", rid, tj);
        }
        if (rc != 0) return reply(fd, "{\"ok\":false,\"err\":\"listen failed\"}");
        /* --upnp：起来之后顺手让路由器开个映射，失败只报不撤 */
        char up[8] = "", ttl[16] = "", cli_ip[46] = "", ext[16] = "";
        jget(req, "upnp", up, sizeof up);
        jget(req, "ttl", ttl, sizeof ttl);
        jget(req, "client", cli_ip, sizeof cli_ip);
        jget(req, "ext", ext, sizeof ext);
        /* 配置优先：配置里（含种子）写了 upnp 就以配置为准，命令行只作兜底 */
        int cfg_set = 0;
        if (OKRS && OKRS[0] && atoi(lp) > 0) {
            char pun[16] = "";
            if (ok_okr_port_upnp(OKRS, atoi(lp), pun, sizeof pun)) {
                cfg_set = 1;
                if (!strcmp(pun, "0") || !strcmp(pun, "off")) {
                    up[0] = 0;              /* 端口级写 0：这个端口不映射，也不再回落到别的来源 */
                } else {
                    snprintf(up, sizeof up, "on");
                    if (strcmp(pun, "1") && strcmp(pun, "on"))
                        snprintf(ext, sizeof ext, "%s", pun);   /* 数字当外网端口 */
                }
            }
        }
        if (!cfg_set && OKRS && OKRS[0]) {
            ok_seed_t sd;
            if (ok_parse_okr(OKRS, &sd) == 0 && sd.upnp[0]) {
                cfg_set = 1;
                snprintf(up, sizeof up, "%s", sd.upnp);
                if (sd.upnp_ttl[0]) snprintf(ttl, sizeof ttl, "%s", sd.upnp_ttl);
                if (sd.upnp_client[0]) snprintf(cli_ip, sizeof cli_ip, "%s", sd.upnp_client);
                if (sd.upnp_ext[0]) snprintf(ext, sizeof ext, "%s", sd.upnp_ext);
            }
        }
        if (!cfg_set && SEED && SEED[0]) {
            ok_seed_t sd;
            if (ok_seed_load(SEED, &sd) == 0 && sd.upnp[0]) {
                cfg_set = 1;
                snprintf(up, sizeof up, "%s", sd.upnp);
                if (sd.upnp_ttl[0]) snprintf(ttl, sizeof ttl, "%s", sd.upnp_ttl);
                if (sd.upnp_client[0]) snprintf(cli_ip, sizeof cli_ip, "%s", sd.upnp_client);
                if (sd.upnp_ext[0]) snprintf(ext, sizeof ext, "%s", sd.upnp_ext);
            }
        }
        int ext_port = ext[0] ? atoi(ext) : atoi(lp);
        if (up[0] && strcmp(up, "off") != 0 && strcmp(up, "0") != 0 && atoi(lp) > 0) {
            char d[512];
            if (ok_upnp_map(ext_port, atoi(lp), "TCP", atoi(ttl), cli_ip[0] ? cli_ip : NULL, d, sizeof d) != 0)
                return reply(fd, "{\"ok\":true,\"cport\":%d,\"upnp\":false,\"upnp_err\":\"map failed\"}", atoi(lp));
            return reply(fd, "{\"ok\":true,\"cport\":%d,\"upnp\":true,\"ext\":%d}", atoi(lp), ext_port);
        }
        return reply(fd, "{\"ok\":true,\"cport\":%d,\"sport\":%d,\"bhost\":\"%s\",\"link\":\"%s\"}", atoi(lp), atoi(bp), bh, ln);
    }
    if (!strcmp(cmd, "cli.stop")) {
        /* 停客户端时把顺带开的映射撤掉 */
        int lp = 0, ext = 0, in = 0;
        char pr[8] = "TCP";
        if (ok_cli_active()) {
            ok_cli_stat(&lp, NULL, NULL, NULL, NULL, NULL);
            if (ok_upnp_port(&ext, &in, pr, sizeof pr) == 0 && in == lp) ok_upnp_unmap(ext, pr);
        }
        ok_cli_stop();
        int nk = g_extra_n;
        for (int i = 0; i < g_extra_n; i++) {
            kill(g_extra_pids[i], SIGKILL);      /* 必死，顺带阻塞回收，避免僵尸 */
            int st = 0;
            waitpid(g_extra_pids[i], &st, 0);
        }
        g_extra_n = 0;
        for (int i = 0; i < g_okrn; i++)
            for (int j = 0; j < g_okr[i].nrule; j++) g_okr[i].rule[j].started = 0;
        return reply(fd, "{\"ok\":true,\"stopped\":%d}", nk);
    }
    if (!strcmp(cmd, "cli.stat")) {
        if (!ok_cli_active()) return reply(fd, "{\"ok\":false,\"err\":\"not running\"}");
        int lp = 0, c = 0, ce = 0, en = 0, mx = 0; int64_t by = 0;
        ok_cli_stat(&lp, &c, &by, &ce, &en, &mx);
        return reply(fd, "{\"ok\":true,\"lport\":%d,\"conns\":%d,\"bytes\":%lld,\"connected\":%d,\"crypto\":%d,\"mux\":%d}",
                     lp, c, (long long)by, ce, en, mx);
    }
    if (!strcmp(cmd, "small.open")) {
        char peer[80] = "", dev[80] = "", bh[64] = "", mtu[16] = "512", rate[16] = "65536";
        char idle[16] = "60", win[16] = "8", bp[16] = "0";
        jget(req, "peer", peer, sizeof peer); jget(req, "dev", dev, sizeof dev);
        jget(req, "bhost", bh, sizeof bh); jget(req, "bport", bp, sizeof bp);
        jget(req, "mtu", mtu, sizeof mtu); jget(req, "rate", rate, sizeof rate);
        jget(req, "idle", idle, sizeof idle); jget(req, "window", win, sizeof win);
        if (!peer[0] || !dev[0]) return reply(fd, "{\"ok\":false,\"err\":\"peer/dev required\"}");
        if (ok_small_open(peer, dev, bh, atoi(bp), atoi(mtu), atoi(rate), atoi(idle), atoi(win)) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"dht not running\"}");
        return reply(fd, "{\"ok\":true,\"peer\":\"%s\",\"dev\":\"%s\"}", peer, dev);
    }
    if (!strcmp(cmd, "small.attach")) {
        char ph[64] = "127.0.0.1", pp[16] = "0";
        jget(req, "phost", ph, sizeof ph); jget(req, "pport", pp, sizeof pp);
        int n = ok_small_attach(ph, atoi(pp));
        if (n < 0) return reply(fd, "{\"ok\":false,\"err\":\"attach failed\"}");
        return reply(fd, "{\"ok\":true,\"reachable\":%d}", n);
    }
    if (!strcmp(cmd, "small.send")) {
        char data[180000] = "";
        if (jget(req, "data", data, sizeof data) < 0) return reply(fd, "{\"ok\":false,\"err\":\"data\"}");
        size_t n = strlen(data);
        uint8_t *raw = malloc(n + 1);
        ssize_t rn = ok_b64_decode(data, n, raw);
        if (rn < 0) { free(raw); return reply(fd, "{\"ok\":false,\"err\":\"bad base64\"}"); }
        int rc = ok_small_send(raw, (size_t)rn);
        free(raw);
        if (rc < 0) return reply(fd, "{\"ok\":false,\"err\":\"send failed\"}");
        return reply(fd, "{\"ok\":true,\"len\":%zd}", rn);
    }
    if (!strcmp(cmd, "small.recv")) {
        if (!ok_small_active()) return reply(fd, "{\"ok\":false,\"err\":\"not open\"}");
        char ns[16] = "512", ts[16] = "10000";
        jget(req, "n", ns, sizeof ns); jget(req, "timeout", ts, sizeof ts);
        int want = atoi(ns);
        if (want <= 0) want = 512;
        if (want > 40000) want = 40000;
        uint8_t *buf = malloc((size_t)want);
        ssize_t got = ok_small_recv(atoi(ts), buf, (size_t)want);
        if (got <= 0) {
            free(buf);
            return reply(fd, "{\"ok\":false,\"err\":\"%s\"}", got == 0 ? "closed" : "timeout");
        }
        char *b64 = malloc((size_t)want * 2 + 8);
        ok_b64_encode(buf, (size_t)got, b64);
        free(buf);
        int w = reply(fd, "{\"ok\":true,\"len\":%zd,\"data\":\"%s\"}", got, b64);
        free(b64);
        return w;
    }
    if (!strcmp(cmd, "small.stat")) {
        int64_t s = 0, g = 0; int inf = 0, seq = 0, exp = 0, cl = 0; char err[128] = "";
        ok_small_stat(&s, &g, &inf, &seq, &exp, &cl, err, sizeof err);
        return reply(fd, "{\"ok\":true,\"sent\":%lld,\"got\":%lld,\"inflight\":%d,\"seq\":%d,\"expect\":%d,\"closed\":%d,\"err\":\"%s\"}",
                     (long long)s, (long long)g, inf, seq, exp, cl, err);
    }
    if (!strcmp(cmd, "small.close")) { ok_small_close(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "symnat.run")) {
        char rd[16] = "10", md[16] = "both";
        jget(req, "rounds", rd, sizeof rd); jget(req, "mode", md, sizeof md);
        char *res = malloc(200000);
        if (!res) return reply(fd, "{\"ok\":false,\"err\":\"oom\"}");
        ok_symnat_run(atoi(rd), md, res, 200000);
        char *r2 = malloc(200100);
        snprintf(r2, 200100, "{\"ok\":true,\"result\":%s}", res);
        free(res);
        int w = reply_raw(fd, r2);
        free(r2);
        return w;
    }
    if (!strcmp(cmd, "hp.relay")) {
        char ps[16] = "9101", pps[16] = "9102";
        jget(req, "port", ps, sizeof ps); jget(req, "probe_port", pps, sizeof pps);
        int rc = ok_hp_relay_start(atoi(ps), atoi(pps));
        if (rc != 0) return reply(fd, "{\"ok\":false,\"err\":\"relay bind %d\"}", rc);
        return reply(fd, "{\"ok\":true,\"port\":%d,\"probe_port\":%d}", atoi(ps), atoi(pps));
    }
    if (!strcmp(cmd, "hp.relay.stop")) { ok_hp_relay_stop(); return reply(fd, "{\"ok\":true}"); }
    if (!strcmp(cmd, "hp.relay.stat")) {
        char *lg = malloc(20000);
        int n = ok_hp_relay_stat(lg, 20000);
        char *r2 = malloc(20100);
        snprintf(r2, 20100, "{\"ok\":true,\"peers\":%d,\"log\":\"%s\"}", n, lg);
        free(lg);
        int w = reply_raw(fd, r2);
        free(r2);
        return w;
    }
    if (!strcmp(cmd, "hp.peer")) {
        char id[32] = "A", rh[64] = "127.0.0.1", ph[64] = "127.0.0.1";
        char rp[16] = "9101", pp[16] = "9102", lp[16] = "7791";
        jget(req, "id", id, sizeof id); jget(req, "relay_host", rh, sizeof rh);
        jget(req, "relay_port", rp, sizeof rp); jget(req, "probe_host", ph, sizeof ph);
        jget(req, "probe_port", pp, sizeof pp); jget(req, "lport", lp, sizeof lp);
        if (ok_hp_peer_start(id, rh, atoi(rp), ph, atoi(pp), atoi(lp)) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"peer already running\"}");
        return reply(fd, "{\"ok\":true,\"started\":true,\"id\":\"%s\"}", id);
    }
    if (!strcmp(cmd, "hp.peer.state")) {
        char *buf = malloc(1000);
        ok_hp_peer_state(buf, 1000);
        char *r2 = malloc(1100);
        snprintf(r2, 1100, "{\"ok\":true,\"peer\":%s}", buf);
        free(buf);
        int w = reply_raw(fd, r2);
        free(r2);
        return w;
    }
    if (!strcmp(cmd, "upnp.discover")) {
        char loc[256] = "", tm[16] = "3000";
        jget(req, "timeout", tm, sizeof tm);
        if (ok_upnp_discover(loc, sizeof loc, atoi(tm)) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"no igd\"}");
        return reply(fd, "{\"ok\":true,\"location\":\"%s\"}", loc);
    }
    if (!strcmp(cmd, "upnp.map")) {
        char ext[16] = "0", in[16] = "0", proto[8] = "TCP", ttl[16] = "0", cli_ip[46] = "";
        if (jget(req, "ext", ext, sizeof ext) < 0) return reply(fd, "{\"ok\":false,\"err\":\"ext\"}");
        jget(req, "in", in, sizeof in); jget(req, "proto", proto, sizeof proto);
        jget(req, "ttl", ttl, sizeof ttl); jget(req, "client", cli_ip, sizeof cli_ip);
        char desc[512];
        if (ok_upnp_map(atoi(ext), atoi(in), proto, atoi(ttl), cli_ip[0] ? cli_ip : NULL, desc, sizeof desc) != 0)
            return reply(fd, "{\"ok\":false,\"err\":\"map failed\"}");
        return reply(fd, "%s", desc);
    }
    if (!strcmp(cmd, "upnp.unmap")) {
        char ext[16] = "0", proto[8] = "TCP";
        jget(req, "ext", ext, sizeof ext); jget(req, "proto", proto, sizeof proto);
        if (ok_upnp_unmap(atoi(ext), proto) != 0) return reply(fd, "{\"ok\":false,\"err\":\"unmap failed\"}");
        return reply(fd, "{\"ok\":true}");
    }
    if (!strcmp(cmd, "upnp.extip")) {
        char ip[46] = "";
        if (ok_upnp_ext_ip(ip, sizeof ip) != 0) {
            char e[200] = "";
            ok_upnp_last_err(e, sizeof e);
            char ej[260];
            json_str(ej, sizeof ej, e[0] ? e : "ensure_gateway failed");
            return reply(fd, "{\"ok\":false,\"err\":\"no igd\",\"detail\":\"%s\"}", ej);
        }
        return reply(fd, "{\"ok\":true,\"ip\":\"%s\"}", ip);
    }
    if (!strcmp(cmd, "upnp.stat")) {
        char d[600];
        ok_upnp_stat(d, sizeof d);
        return reply(fd, "%s", d);
    }
    if (!strcmp(cmd, "shutdown")) {
        reply(fd, "{\"ok\":true}");
        return -2;
    }
    return reply(fd, "{\"ok\":false,\"err\":\"unknown cmd\"}");
}

int ok_ctl_serve(int listen_fd)
{
    pthread_t rt;
    if (pthread_create(&rt, NULL, okr_redial_thread, NULL) == 0) pthread_detach(rt);
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        static char req[262144];
        size_t got = 0;
        while (got < sizeof req - 1) {
            ssize_t n = read(fd, req + got, sizeof req - 1 - got);
            if (n <= 0) break;
            got += (size_t)n;
            if (memchr(req, '\n', got)) break;
        }
        if (got == 0) { close(fd); continue; }
        req[got] = 0;
        int rc = handle(fd, req);
        close(fd);
        if (rc == -2) return 0;
    }
}
