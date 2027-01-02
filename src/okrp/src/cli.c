/* src/cli.c —— 纯 C 的命令行前端（不依赖 Python）
 *
 * 让 okrpc 单二进制自带全部实用命令：起停守护、看状态、跑服务端/客户端、
 * DHT/BT-DHT/TCP-STUN/中继打洞、HTTP 代理、链路与流操作，以及装自启。
 * 所有动作最终都是往控制 socket 发一行 JSON。
 */
#define _GNU_SOURCE
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLI_MAXPOS 8

static char g_sock[512];
static char g_keydir[512];

/* 服务端发起的链路：建链后要对方自证。种子 role=server 且带 [link] peer 时才启用。
   返回 1 表示已启用，ids 里是对端 uid 白名单（逗号分隔）。 */
static int auth_prepare(const char *dir, const char *link, char *ids, size_t cap)
{
    if (ids && cap) ids[0] = 0;
    if (!dir || !dir[0] || !link || !link[0]) return 0;
    char p[700];
    ok_seed_t sd;
    snprintf(p, sizeof p, "%s/%s.okr", dir, link);
    if (ok_seed_load(p, &sd) != 0) {
        snprintf(p, sizeof p, "%s/%s.seed", dir, link);
        if (ok_seed_load(p, &sd) != 0) {
            snprintf(p, sizeof p, "%s/%s", dir, link);
            if (ok_seed_load(p, &sd) != 0) return 0;
        }
    }
    if (strcmp(sd.role, "server") != 0) return 0;
    size_t o = 0;
    for (int i = 0; i < sd.npeer && o < cap; i++)
        o += (size_t)snprintf(ids + o, cap - o, "%s%s", i ? "," : "", sd.peers[i]);
    return 1;
}

static char g_log[512];

static void cli_defaults(void)
{
    const char *e = getenv(OKRP_SOCK_ENV);
    const char *kd = getenv(OKRP_KEYDIR_ENV);
    char base[400] = "";
    int have = ok_local_dir(base, sizeof base) == 0;
    if (e && *e) snprintf(g_sock, sizeof g_sock, "%s", e);
    else if (have) snprintf(g_sock, sizeof g_sock, "%s/okrp.sock", base);
    else snprintf(g_sock, sizeof g_sock, "%s", OKRP_DEFAULT_SOCK);
    if (kd && *kd) snprintf(g_keydir, sizeof g_keydir, "%s", kd);
    else if (have) snprintf(g_keydir, sizeof g_keydir, "%s", base);
    else snprintf(g_keydir, sizeof g_keydir, "/tmp/okrp");
    if (have) snprintf(g_log, sizeof g_log, "%s/okrpc.log", base);
    else snprintf(g_log, sizeof g_log, "/tmp/okrpc.log");
}

static int ctl_call(const char *json, char *out, size_t cap)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g_sock);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { 120, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -2; }
    size_t n = strlen(json);
    if (write(fd, json, n) != (ssize_t)n || write(fd, "\n", 1) != 1) { close(fd); return -3; }
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t r = read(fd, out + got, cap - got - 1);
        if (r <= 0) break;
        got += (size_t)r;
        if (memchr(out, '\n', got)) break;
    }
    close(fd);
    out[got] = 0;
    if (!got) return -4;
    return 0;
}

static int send_or_die(const char *json, char *out, size_t cap)
{
    int rc = ctl_call(json, out, cap);
    if (rc == -2) {
        fprintf(stderr, "守护进程没在跑（%s）。先 okrpc start\n", g_sock);
        exit(1);
    }
    if (rc != 0) {
        fprintf(stderr, "控制面通信失败 rc=%d\n", rc);
        exit(1);
    }
    return 0;
}

/* 转义并追加一个 JSON 值：纯数字/布尔原样，其它当字符串 */
static void json_kv(char *buf, size_t cap, const char *k, const char *v, int *first)
{
    size_t cur = strlen(buf);
    size_t kl = strlen(k);
    int isnum = (*v == '-' || (*v >= '0' && *v <= '9'));
    for (const char *p = v; *p && isnum; p++) if (!((*p >= '0' && *p <= '9') || *p == '.' || *p == '-')) isnum = 0;
    if (!strcmp(v, "true") || !strcmp(v, "false")) isnum = 2;
    snprintf(buf + cur, cap - cur, "%s\"%.*s\":", *first ? "" : ",", (int)kl, k);
    *first = 0;
    cur = strlen(buf);
    if (isnum) snprintf(buf + cur, cap - cur, "%s", v);
    else {
        snprintf(buf + cur, cap - cur, "\"");
        cur = strlen(buf);
        for (const char *p = v; *p && cur + 8 < cap; p++) {
            if (*p == '"' || *p == '\\') { buf[cur++] = '\\'; buf[cur++] = *p; }
            else if (*p == '\n') { buf[cur++] = '\\'; buf[cur++] = 'n'; }
            else buf[cur++] = *p;
        }
        buf[cur] = 0;
        snprintf(buf + cur, cap - cur, "\"");
    }
}

/* 解析：--k v 成对，其余为位置参数 */
typedef struct {
    int argc;
    char **argv;
    char *pos[CLI_MAXPOS];
    int npos;
} args_t;

static void args_parse(args_t *a, int argc, char **argv)
{
    a->argc = argc;
    a->argv = argv;
    a->npos = 0;
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "--", 2)) { i++; continue; }
        if (a->npos < CLI_MAXPOS) a->pos[a->npos++] = argv[i];
    }
}

static const char *a_str(args_t *a, const char *name, const char *def)
{
    for (int i = 0; i < a->argc - 1; i++)
        if (!strcmp(a->argv[i], name)) return a->argv[i + 1];
    return def;
}

static int a_int(args_t *a, const char *name, int def)
{
    const char *v = a_str(a, name, NULL);
    return v ? atoi(v) : def;
}

static int a_pos_int(args_t *a, int idx, int def)
{
    if (idx < a->npos && a->pos[idx]) return atoi(a->pos[idx]);
    return def;
}

static const char *a_pos_str(args_t *a, int idx, const char *def)
{
    if (idx < a->npos && a->pos[idx]) return a->pos[idx];
    return def;
}

static void strip_json(char *s)
{
    /* 只把最外层 {"ok":true,...} 打印出来，顺手去掉结尾的 "ok" 噪声不做处理 */
    (void)s;
}

/* ---------------- 命令实现 ---------------- */
static int c_status(void)
{
    char out[4096];
    send_or_die("{\"cmd\":\"status\"}", out, sizeof out);
    printf("%s", out);
    return 0;
}

static int c_key(void)
{
    char out[4096];
    send_or_die("{\"cmd\":\"key.ensure\"}", out, sizeof out);
    char path[256] = "", pub[512] = "", fp[128] = "";
    ok_jget(out, "path", path, sizeof path);
    ok_jget(out, "pub", pub, sizeof pub);
    ok_jget(out, "fingerprint", fp, sizeof fp);
    printf("私钥  %s\n公钥  %s\n指纹  %s\n", path, pub, fp);
    return 0;
}

static int c_selftest(void)
{
    char out[4096];
    send_or_die("{\"cmd\":\"crypto.selftest\"}", out, sizeof out);
    printf("%s", out);
    return 0;
}

static int spawn_daemon(args_t *a)
{
    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) snprintf(self, sizeof self, "%s", "okrpc");
    else self[n] = 0;

    pid_t p = fork();
    if (p < 0) { perror("fork"); return 1; }
    if (p > 0) {
        printf("已启动 pid=%d sock=%s\n", (int)p, g_sock);
        return 0;
    }
    setsid();
    pid_t p2 = fork();
    if (p2 > 0) _exit(0);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2); if (devnull > 2) close(devnull); }
    char *av[64];
    int i = 0;
    av[i++] = self;
    av[i++] = "--sock"; av[i++] = g_sock;
    av[i++] = "--key-dir"; av[i++] = g_keydir;
    av[i++] = "--log"; av[i++] = g_log;
    for (int j = 0; j < a->argc && i < 58; j++)
        if (!strcmp(a->argv[j], "--okr") && j + 1 < a->argc) {
            av[i++] = "--okr"; av[i++] = a->argv[j + 1];
        }
    for (int j = 0; j < a->argc && i < 60; j++)
        if (!strcmp(a->argv[j], "--okr-dir") && j + 1 < a->argc) {
            av[i++] = "--okr-dir"; av[i++] = a->argv[j + 1];
        }
    av[i] = NULL;
    execv(self, av);
    _exit(127);
    return 0;
}

static int c_start(args_t *a)
{
    /* 守护进程自举的子进程：别再看 version，直接让守护把配置里的规则建起来 */
    if (getenv("OKRP_AUTOCLI")) {
        char o2[8192];
        if (ctl_call("{\"cmd\":\"cli.start\"}", o2, sizeof o2) == 0) { printf("%s", o2); return 0; }
        return 0;
    }
    /* 已在跑就跳过 */
    char out[2048];
    if (ctl_call("{\"cmd\":\"version\"}", out, sizeof out) == 0) {
        printf("已在运行：%s", out);
        return 0;
    }
    char mk[512];
    snprintf(mk, sizeof mk, "%s", g_keydir);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "mkdir -p %s 2>/dev/null", mk);
    if (system(cmd) != 0) { /* 目录建不出来就让守护自己报错 */ }
    return spawn_daemon(a);
}

static int c_stop(void)
{
    char out[2048];
    if (ctl_call("{\"cmd\":\"shutdown\"}", out, sizeof out) != 0) {
        printf("没在运行\n");
        return 0;
    }
    printf("已停止：%s", out);
    return 0;
}

static int c_restart(args_t *a)
{
    c_stop();
    sleep(1);
    return c_start(a);
}

static int c_mux(args_t *a)
{
    char req[512], out[8192];
    const char *host = a_pos_str(a, 0, "127.0.0.1");
    int port = a_pos_int(a, 1, 0);
    int lport = a_int(a, "--lport", 0);
    if (!port) { fprintf(stderr, "用法：okrpc mux HOST PORT --lport N\n"); return 2; }
    snprintf(req, sizeof req, "{\"cmd\":\"link.connect\",\"host\":\"%s\",\"port\":%d,\"fp\":\"\"}", host, port);
    send_or_die(req, out, sizeof out);
    snprintf(req, sizeof req, "{\"cmd\":\"stream.open\",\"sid\":1,\"lport\":%d}", lport);
    send_or_die(req, out, sizeof out);
    int st = 0;
    for (int i = 0; i < 60; i++) {
        char o2[1024];
        send_or_die("{\"cmd\":\"stream.state\",\"sid\":1}", o2, sizeof o2);
        char s[32] = "0";
        ok_jget(o2, "state", s, sizeof s);
        st = atoi(s);
        if (st == 1 || st == 2) break;
        usleep(50000);
    }
    if (st != 1) { fprintf(stderr, "流没开起来（state=%d）\n", st); return 1; }
    const char *payload = "okrp-mux-selftest-0123456789";
    char b64[128];
    ok_b64_encode((const uint8_t *)payload, strlen(payload), b64);
    snprintf(req, sizeof req, "{\"cmd\":\"stream.send\",\"sid\":1,\"data\":\"%s\"}", b64);
    send_or_die(req, out, sizeof out);
    char got[4096];
    size_t gl = 0;
    for (int i = 0; i < 6; i++) {
        char o2[2048];
        snprintf(req, sizeof req, "{\"cmd\":\"stream.recv\",\"sid\":1,\"timeout\":800}");
        if (ctl_call(req, o2, sizeof o2) != 0) continue;
        char d[1024] = "";
        ok_jget(o2, "data", d, sizeof d);
        uint8_t raw[512];
        ssize_t rn = ok_b64_decode(d, strlen(d), raw);
        if (rn > 0) { memcpy(got + gl, raw, (size_t)rn); gl += (size_t)rn; }
        if (gl >= strlen(payload)) break;
    }
    send_or_die("{\"cmd\":\"stream.close\",\"sid\":1}", out, sizeof out);
    printf("回环 %zu 字节，%s\n", gl, (gl == strlen(payload) && !memcmp(got, payload, gl)) ? "一致" : "不一致");
    return 0;
}

static const struct { const char *sub, *pfx; } NSMAP[] = {
    { "bt", "btdht" }, { "dht", "dht" }, { "small", "small" }, { "us", "us" },
    { "proxy", "proxy" }, { "netif", "netif" }, { "ident", "ident" }, { "vhost", "vhost" },
    { "tracker", "tracker" }, { "link", "link" }, { "tunnel", "tunnel" }, { "stream", "stream" },
    { "srv", "srv" }, { "cli", "cli" }, { "okr", "okr" }, { "tstun", "tstun" }, { "hp", "hp" },
    { "symnat", "symnat" }, { "upnp", "upnp" },
};

/* srv start --lport 9201 / cli start 127.0.0.1 9201 --lport 18101 --bport 8080 / bt publish name --rport 7799 */
static int c_ns(const char *ns, args_t *a)
{
    const char *pfx = ns;
    for (size_t i = 0; i < sizeof NSMAP / sizeof NSMAP[0]; i++)
        if (!strcmp(NSMAP[i].sub, ns)) { pfx = NSMAP[i].pfx; break; }

    if (a->npos < 2) { fprintf(stderr, "%s 需要动作（start/stop/stat ...）\n", ns); return 2; }
    const char *act = a->pos[1];      /* pos[0] 是命名空间名本身 */
    static const struct { const char *ns, *act, *cmd; } SPECIAL[] = {
        { "hp", "relay", "hp.relay" }, { "hp", "stop", "hp.relay.stop" },
        { "hp", "state", "hp.peer.state" }, { "hp", "peer", "hp.peer" },
        { "bt", "open", "btdht.open" }, { "bt", "close", "btdht.close" },
        { "bt", "bootstrap", "btdht.bootstrap" }, { "bt", "publish", "btdht.publish" },
        { "bt", "resolve", "btdht.resolve" }, { "bt", "stat", "btdht.stat" },
        { "cli", "stat", "cli.stat" }, { "srv", "stat", "srv.stat" },
        { "upnp", "discover", "upnp.discover" }, { "upnp", "map", "upnp.map" },
        { "upnp", "unmap", "upnp.unmap" }, { "upnp", "extip", "upnp.extip" },
        { "upnp", "stat", "upnp.stat" }, { "upnp", "ip", "upnp.extip" },
    };
    char cmdname[128];
    cmdname[0] = 0;
    for (size_t i = 0; i < sizeof SPECIAL / sizeof SPECIAL[0]; i++)
        if (!strcmp(SPECIAL[i].ns, ns) && !strcmp(SPECIAL[i].act, act))
            snprintf(cmdname, sizeof cmdname, "%s", SPECIAL[i].cmd);
    if (!cmdname[0]) {
        if (!strcmp(act, "stat")) snprintf(cmdname, sizeof cmdname, "%s.stat", pfx);
        else snprintf(cmdname, sizeof cmdname, "%s.%s", pfx, act);
    }

    char req[2048];
    int first = 1;
    snprintf(req, sizeof req, "{\"cmd\":\"%s\"", cmdname);
    first = 0;

    /* 位置参数按命名空间各自的语义喂进去 */
    if (!strcmp(pfx, "btdht")) {
        if (!strcmp(act, "publish")) {
            json_kv(req, sizeof req, "name", a_pos_str(a, 2, ""), &first);
            char v[32];
            snprintf(v, sizeof v, "%d", a_int(a, "--rport", 0));
            json_kv(req, sizeof req, "port", v, &first);
        } else if (!strcmp(act, "resolve")) {
            json_kv(req, sizeof req, "name", a_pos_str(a, 2, ""), &first);
        }
    } else if (!strcmp(pfx, "okr") && (!strcmp(act, "load") || !strcmp(act, "unload") ||
               !strcmp(act, "set") || !strcmp(act, "info"))) {
        json_kv(req, sizeof req, "path", a_pos_str(a, 2, ""), &first);
    } else if (!strcmp(pfx, "hp") && !strcmp(act, "peer")) {
        json_kv(req, sizeof req, "id", a_pos_str(a, 2, "A"), &first);
        json_kv(req, sizeof req, "relay_host", a_str(a, "--addr", "127.0.0.1"), &first);
        json_kv(req, sizeof req, "probe_host", a_str(a, "--addr", "127.0.0.1"), &first);
    }

    /* --upnp / --publish 是开关（可以不带值），单独扫一遍 */
    for (int i = 1; i < a->argc; i++) {
        if (!strcmp(a->argv[i], "--upnp")) {
            /* 裸开关=1；后面紧跟 0/1/on/off/数字 时当值 */
            const char *nx = i + 1 < a->argc ? a->argv[i + 1] : NULL;
            const char *v = "1";
            if (nx && ((nx[0] >= '0' && nx[0] <= '9') || !strcmp(nx, "on") || !strcmp(nx, "off"))) v = nx;
            json_kv(req, sizeof req, "upnp", v, &first);
        }
        if (!strcmp(a->argv[i], "--publish")) {
            /* 裸开关=1，跟一个值（如 swarm 名）就用它 */
            const char *nx = i + 1 < a->argc ? a->argv[i + 1] : NULL;
            char v[64] = "1";
            if (nx && nx[0] != '-') snprintf(v, sizeof v, "%s", nx);
            json_kv(req, sizeof req, "publish", v, &first);
        }
    }

    /* 其余 --k v 统一转成 ctl 参数；个别名字做映射 */
    for (int i = 0; i < a->argc - 1; i++) {
        if (strncmp(a->argv[i], "--", 2)) continue;
        if (!strcmp(a->argv[i], "--upnp") || !strcmp(a->argv[i], "--publish")) continue;
        char kbuf[64];
        snprintf(kbuf, sizeof kbuf, "%s", a->argv[i] + 2);
        for (char *cp = kbuf; *cp; cp++) if (*cp == '-') *cp = '_';   /* --probe-port → probe_port */
        const char *k = kbuf;
        const char *v = a->argv[i + 1];
        if (!strcmp(k, "link")) k = "link";
        if (!strcmp(k, "peer_uid")) k = "peer";
        if (!strcmp(k, "addr")) k = "host";
        if (!strcmp(k, "rport")) k = "port";
        if (!strcmp(k, "timeout") && !strcmp(pfx, "tstun")) /* tstun.discover 用 ms */;
        if (!strcmp(k, "duration")) {
            /* 秒 → 毫秒 */
            char ms[32];
            snprintf(ms, sizeof ms, "%d", a_int(a, "--duration", 20) * 1000);
            json_kv(req, sizeof req, k, ms, &first);
            continue;
        }
        json_kv(req, sizeof req, k, v, &first);
    }
    snprintf(req + strlen(req), sizeof req - strlen(req), "}");

    char out[8192];
    int rc = ctl_call(req, out, sizeof out);
    if (rc == -2) { fprintf(stderr, "守护进程没在跑（%s）。先 okrpc start\n", g_sock); return 1; }
    if (rc != 0) { fprintf(stderr, "控制面通信失败 rc=%d\n", rc); return 1; }
    printf("%s", out);
    return strstr(out, "\"ok\":false") || strstr(out, "\"ok\": false") ? 1 : 0;
}

static int c_mksysd(void)
{
    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) snprintf(self, sizeof self, "%s", "okrpc");
    else self[n] = 0;

    /* 正式跑法不带参数：sock 和密钥目录都用默认（~/.okrp），配置也在这个目录里 */
    char cmd[1400];
    snprintf(cmd, sizeof cmd, "%s -f", self);

    if (access("/run/systemd/system", F_OK) == 0) {
        const char *unit = "/etc/systemd/system/okrp.service";
        FILE *f = fopen(unit, "w");
        if (!f) { fprintf(stderr, "写 %s 失败（要 root）\n", unit); return 1; }
        fprintf(f,
                "[Unit]\nDescription=okrp tunnel daemon (C)\nAfter=network-online.target\n"
                "Wants=network-online.target\n\n"
                "[Service]\nType=simple\nEnvironment=OKRP_CTL_SOCK=%s\nEnvironment=OKRP_KEY_DIR=%s\n"
                "ExecStart=%s\nRestart=always\nRestartSec=3\nLimitNOFILE=65535\n\n"
                "[Install]\nWantedBy=multi-user.target\n",
                g_sock, g_keydir, cmd);
        fclose(f);
        if (system("systemctl daemon-reload") != 0) {}
        if (system("systemctl enable --now okrp.service") != 0) {}
        printf("已装 systemd 单元 %s\n", unit);
        return 0;
    }
    const char *initd = "/etc/init.d/okrp";
    FILE *f = fopen(initd, "w");
    if (!f) { fprintf(stderr, "写 %s 失败（要 root）\n", initd); return 1; }
    fprintf(f,
            "#!/bin/sh\n### BEGIN INIT INFO\n# Provides: okrp\n# Required-Start: $network\n"
            "# Default-Start: 2 3 4 5\n# Default-Stop: 0 1 6\n### END INIT INFO\n"
            "export OKRP_CTL_SOCK=%s\nexport OKRP_KEY_DIR=%s\n"
            "case \"$1\" in\n  start) %s >/dev/null 2>&1 & ;;\n"
            "  stop) %s stop ;;\n  restart) %s restart ;;\n  status) %s status ;;\nesac\n",
            g_sock, g_keydir, cmd, self, self, self);
    fclose(f);
    chmod(initd, 0755);
    for (int lv = 2; lv <= 5; lv++) {
        char p[128], t[128];
        snprintf(p, sizeof p, "/etc/rc%d.d/S99okrp", lv);
        if (access(p, F_OK) != 0) {
            snprintf(t, sizeof t, "/etc/init.d/okrp");
            if (symlink(t, p) != 0) {}
        }
    }
    printf("无 systemd，已装 SysV %s\n", initd);
    return 0;
}

/* 二进制所在目录：自替换后 okrpc 就装在 $PREFIX/bin，按 /proc/self/exe 找最准 */
static void self_dir(char *out, size_t cap)
{
    char p[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", p, sizeof p - 1);
    if (n <= 0) { snprintf(out, cap, "."); return; }
    p[n] = 0;
    char *slash = strrchr(p, '/');
    if (!slash) { snprintf(out, cap, "."); return; }
    *slash = 0;
    snprintf(out, cap, "%s", p);
}

/* okrpc remove [--purge]
 * 停服务、删单元与自启链接、删本目录里的 okrpc/okrp；
 * --purge 再删配置与密钥目录。卸载逻辑放在 C 里，这样自替换成二进制后照样能卸。 */
static int c_remove(args_t *a)
{
    int purge = 0;
    for (int i = 0; i < a->argc; i++)
        if (!strcmp(a->argv[i], "--purge")) purge = 1;

    c_stop();

    if (access("/run/systemd/system", F_OK) == 0) {
        if (system("systemctl disable --now okrp.service >/dev/null 2>&1") != 0) {}
        if (system("systemctl daemon-reload >/dev/null 2>&1") != 0) {}
    } else if (access("/etc/init.d/okrp", X_OK) == 0) {
        if (system("/etc/init.d/okrp stop >/dev/null 2>&1") != 0) {}
    }

    const char *files[] = { "/etc/systemd/system/okrp.service", "/etc/init.d/okrp" };
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++)
        if (access(files[i], F_OK) == 0) unlink(files[i]);
    for (int lv = 2; lv <= 5; lv++) {
        char p[128];
        snprintf(p, sizeof p, "/etc/rc%d.d/S99okrp", lv);
        if (access(p, F_OK) == 0) unlink(p);
    }

    /* 只删 bin 目录里的二进制：在源码目录里跑 remove 不该动编译产物和脚本 */
    char dir[PATH_MAX], bin[PATH_MAX + 32];
    self_dir(dir, sizeof dir);
    const char *base = strrchr(dir, '/');
    base = base ? base + 1 : dir;
    int n = 0;
    if (!strcmp(base, "bin")) {
        snprintf(bin, sizeof bin, "%s/okrpc", dir);
        if (unlink(bin) == 0) n++;
        snprintf(bin, sizeof bin, "%s/okrp", dir);
        if (unlink(bin) == 0) n++;
    } else {
        fprintf(stderr, "本程序不在 bin 目录（%s），跳过删除二进制\n", dir);
    }

    if (purge) {
        if (system("rm -rf /etc/okrp") != 0) {}
        const char *home = getenv("HOME");
        if (home && home[0]) {
            char p[PATH_MAX + 32];
            snprintf(p, sizeof p, "rm -rf '%s/.okrp'", home);
            if (system(p) != 0) {}
        }
    }

    printf("已卸载：服务与启动项，二进制 %d 个（%s）%s\n", n, dir,
           purge ? "，配置与密钥一并删除" : "，配置与密钥保留（--purge 可删）");
    return 0;
}

/* 通用：命令名里带点（dht.stat / proxy.start / us.send ...）直接透传 */
static int c_generic(int argc, char **argv)
{
    char req[2048];
    int first = 0;
    snprintf(req, sizeof req, "{\"cmd\":\"%s\"", argv[0]);
    if (argc > 1 && strncmp(argv[1], "--", 2))
        json_kv(req, sizeof req, "path", argv[1], &first);
    for (int i = 1; i < argc - 1; i++) {
        if (strncmp(argv[i], "--", 2)) continue;
        char kbuf[64];
        snprintf(kbuf, sizeof kbuf, "%s", argv[i] + 2);
        for (char *cp = kbuf; *cp; cp++) if (*cp == '-') *cp = '_';
        json_kv(req, sizeof req, kbuf, argv[i + 1], &first);
    }
    snprintf(req + strlen(req), sizeof req - strlen(req), "}");
    char out[16384];
    int rc = ctl_call(req, out, sizeof out);
    if (rc == -2) { fprintf(stderr, "守护进程没在跑（%s）。先 okrpc start\n", g_sock); return 1; }
    if (rc != 0) { fprintf(stderr, "控制面通信失败 rc=%d\n", rc); return 1; }
    printf("%s", out);
    return 0;
}

static void cli_usage(void)
{
    printf("okrpc %s —— okrp 的 C 实现\n\n", OKRP_VERSION);
    printf("  okrpc start [--link FILE]   后台启动（自带守护化）\n"
           "  okrpc startsys              前台运行（给 systemd / init 用）\n"
           "  okrpc stop | restart | status\n"
           "  okrpc remove [--purge]      停服务、删单元与二进制（--purge 连配置密钥一起删）\n"
           "  okrpc key | selftest | conn\n"
           "  okrpc srv start --lport N [--bind IP] | srv stop | srv stat\n"
           "  okrpc cli start [HOST PORT] --cport N --sport M | cli stop | cli stat\n"
           "  okrpc okr load PATH | okr unload PATH | okr list | okr.info PATH\n"
           "  okrpc bt open --port N | bt bootstrap | bt publish NAME --rport N | bt resolve NAME | bt stat\n"
           "  okrpc tstun discover\n"
           "  okrpc hp relay --port N --probe-port M | hp peer --id A --addr H --lport N | hp state\n"
           "  okrpc dht open --port N | dht ping --host H --port P | dht.publish --dev X ...  (带点的命令直接透传)\n"
           "  okrpc proxy start --port N | proxy stat | proxy stop\n"
           "  okrpc link connect --host H --port P | link status | link close\n"
           "  okrpc stream open --sid N --lport N | stream send --sid N --data ... | stream close --sid N\n"
           "  okrpc mksysd | remove\n");
}

int ok_cli_main(int argc, char **argv)
{
    cli_defaults();
    /* 全局选项：--sock / --key-dir / --log 可放任意位置 */
    int rc_argc = 0;
    char *rc_argv[64];
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--sock") && i + 1 < argc) { snprintf(g_sock, sizeof g_sock, "%s", argv[++i]); }
        else if (!strcmp(argv[i], "--key-dir") && i + 1 < argc) { snprintf(g_keydir, sizeof g_keydir, "%s", argv[++i]); }
        else if (!strcmp(argv[i], "--log") && i + 1 < argc) { snprintf(g_log, sizeof g_log, "%s", argv[++i]); }
        else if (rc_argc < 63) rc_argv[rc_argc++] = argv[i];
    }
    if (rc_argc < 1) { cli_usage(); return 0; }

    args_t a;
    args_parse(&a, rc_argc, rc_argv);
    const char *sub = rc_argv[0];

    if (!strcmp(sub, "-h") || !strcmp(sub, "help")) { cli_usage(); return 0; }
    if (!strcmp(sub, "version")) { printf("okrpc %s\n", OKRP_VERSION); return 0; }
    if (!strcmp(sub, "status")) return c_status();
    if (!strcmp(sub, "key")) return c_key();
    if (!strcmp(sub, "selftest")) return c_selftest();
    if (!strcmp(sub, "conn")) {
        char out[2048] = "";
        send_or_die("{\"cmd\":\"status\"}", out, sizeof out);
        printf("%s", out);
        return 0;
    }
    if (!strcmp(sub, "cli") && rc_argc > 1 && !strcmp(rc_argv[1], "oneshot")) {
        /* 供守护进程为第二条以后的规则拉起的独立客户端：建好后原地守着 */
        const char *h = a_str(&a, "--host", "");
        int sp = a_int(&a, "--sport", 0);
        const char *ln = a_str(&a, "--link", "c");
        int lp = a_int(&a, "--cport", 0);
        int tl = a_int(&a, "--tlport", -1);
        const char *bh = a_str(&a, "--bhost", "127.0.0.1");
        int bp = a_int(&a, "--bport", 0);
        int act = a_int(&a, "--active", 1);
        ok_lanlist_setdir(g_keydir);
        ok_lanlist_sync();
        char kp[600];
        snprintf(kp, sizeof kp, "%s/id_ed25519", g_keydir);
        ok_key_t kk;
        ok_key_t *pk = ok_ensure_key(kp, &kk) == 0 ? &kk : NULL;
        daemon_opts_t oo;
        memset(&oo, 0, sizeof oo);
        oo.key_dir = g_keydir;   /* 接受方白名单按 key_dir 找本链路配置，不能为空 */
        ok_ctl_set_opts(&oo, pk);
        char ids[520] = "";
        if (act && auth_prepare(g_keydir, ln, ids, sizeof ids)) {
            ok_mux_auth_need(1);
            ok_mux_auth_ids(ids);
        }
        int rc = ok_cli_start(h, sp, ln, lp, tl, bh, bp, NULL, act);
        printf(rc == 0 ? "1\n" : "0\n");
        fflush(stdout);
        if (rc != 0) return 2;
        for (;;) pause();
    }
    if (!strcmp(sub, "start")) return c_start(&a);
    if (!strcmp(sub, "startsys")) {   /* 前台：把当前进程当守护跑 */
        return ok_daemon_main(5, (char *[]){ "okrpc", "--sock", g_sock, "--key-dir", g_keydir, "--log", g_log, NULL });
    }
    if (!strcmp(sub, "stop")) return c_stop();
    if (!strcmp(sub, "restart")) return c_restart(&a);
    if (!strcmp(sub, "shutdown")) return c_stop();
    if (!strcmp(sub, "mux")) return c_mux(&a);
    if (!strcmp(sub, "mksysd")) return c_mksysd();
    if (!strcmp(sub, "remove")) return c_remove(&a);
    if (strchr(sub, '.')) return c_generic(rc_argc, rc_argv);

    for (size_t i = 0; i < sizeof NSMAP / sizeof NSMAP[0]; i++)
        if (!strcmp(NSMAP[i].sub, sub)) {
            int r = c_ns(sub, &a);
            if (r == 0) {
                /* 给 stat 类输出补一次换行，读着顺 */
                printf("\n");
            }
            return r;
        }

    fprintf(stderr, "未知命令：%s\n\n", sub);
    cli_usage();
    return 2;
}
