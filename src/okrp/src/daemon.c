/* daemon.c —— okrpc 主程序：解析参数、起控制 socket、载入密钥 */
#include "okrp.h"
#include <dirent.h>
#include <execinfo.h>
#include <unistd.h>
static void dbg_abrt(int sig){ void*b[40]; int n=backtrace(b,40); (void)sig; backtrace_symbols_fd(b,n,2); _exit(3); }
#include <sys/types.h>

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

static const char *usage =
    "okrpc " OKRP_VERSION " —— okrp 的 C 守护进程\n"
    "\n"
    "用法：okrpc [选项]\n"
    "  --sock PATH   控制 socket 路径（默认 $OKRP_CTL_SOCK 或 /tmp/okrpc.sock）\n"
    "  --key-dir DIR 密钥目录（默认 ~/.okrp）\n"
    "  --log FILE    日志文件（默认 stderr）\n"
    "  --okr FILE    启动时载入 .okr 配置\n"
    "  --okr-dir DIR 启动时载入目录下全部 .okr，并按角色自动服务端/建隧道\n"
    "  --seed FILE   启动时载入签名种子（含 upnp 默认项）\n"
    "  -f, --foreground  前台运行（默认同前台，daemon 化交给 systemd）\n"
    "  -h, --help    显示帮助\n"
    "  --version     显示版本\n";

static int mk_listener(const char *path)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    chmod(path, 0600);
    if (listen(fd, 16) != 0) { close(fd); return -1; }
    return fd;
}

static int okr_file_filter(const struct dirent *d)
{
    const char *n = d->d_name;
    size_t l = strlen(n);
    return l > 4 && !strcmp(n + l - 4, ".okr");
}

int ok_daemon_main(int argc, char **argv)
{
    daemon_opts_t o;
    memset(&o, 0, sizeof o);
    o.foreground = 1;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--sock") && i + 1 < argc) o.sock = argv[++i];
        else if (!strcmp(a, "--key-dir") && i + 1 < argc) o.key_dir = argv[++i];
        else if (!strcmp(a, "--log") && i + 1 < argc) o.log_file = argv[++i];
        else if (!strcmp(a, "--okr") && i + 1 < argc) {
            const char *v = argv[++i];
            if (o.n_okr < 16) o.okr_list[o.n_okr++] = v;
            if (!o.okr) o.okr = v;
        }
        else if (!strcmp(a, "--okr-dir") && i + 1 < argc) o.okr_dir = argv[++i];
        else if (!strcmp(a, "--seed") && i + 1 < argc) o.seed = argv[++i];
        else if (!strcmp(a, "-f") || !strcmp(a, "--foreground")) o.foreground = 1;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { fputs(usage, stdout); return 0; }
        else if (!strcmp(a, "--version")) { printf("okrpc %s\n", OKRP_VERSION); return 0; }
        else { fprintf(stderr, "未知参数：%s\n", a); return 2; }
    }
    /* 不带 --key-dir 就用默认目录（~/.okrp），配置也在这个目录里，启动时扫一遍 */
    if (!o.key_dir || !o.key_dir[0]) {
        static char base[400];
        if (ok_local_dir(base, sizeof base) == 0) o.key_dir = base;
    }
    if (!o.okr_dir && o.key_dir) o.okr_dir = o.key_dir;
    if (!o.sock) {
        const char *e = getenv(OKRP_SOCK_ENV);
        if (e && *e) o.sock = e;
        else if (o.key_dir && o.key_dir[0]) {
            static char sp[600];
            snprintf(sp, sizeof sp, "%s/okrp.sock", o.key_dir);   /* 跟前端默认一致 */
            o.sock = sp;
        } else o.sock = OKRP_DEFAULT_SOCK;
    }
    signal(SIGABRT, dbg_abrt);
    ok_log_open(o.log_file);
    signal(SIGPIPE, SIG_IGN);
    ok_log("info", "okrpc %s 启动，sock=%s", OKRP_VERSION, o.sock);

    /* 内网地址列表：<key_dir>/lan.list，启动按网卡刷新（人工行保留） */
    if (o.key_dir && o.key_dir[0]) {
        ok_lanlist_setdir(o.key_dir);
        ok_lanlist_sync();
    }

    /* 密钥：有就加载，没有就生成，控制面 key.ensure 也会补 */
    char kp[512];
    char base[400] = "";
    if (o.key_dir) snprintf(kp, sizeof kp, "%s/%s", o.key_dir, OKRP_DEFAULT_KEY);
    else if (ok_local_dir(base, sizeof base) == 0)
        snprintf(kp, sizeof kp, "%s/%s", base, OKRP_DEFAULT_KEY);
    else kp[0] = 0;

    ok_key_t key;
    int have = 0;
    if (kp[0] && ok_ensure_key(kp, &key) == 0) {
        have = 1;
        char fp[80];
        ok_fingerprint(key.pub, fp, sizeof fp);
        ok_log("info", "身份指纹 %s", fp);
    } else {
        ok_log("ERR", "密钥不可用，等控制面补 key.ensure");
    }

    if (o.okr_dir) {
        struct dirent **nl = NULL;
        int n = scandir(o.okr_dir, &nl, okr_file_filter, alphasort);
        for (int i = 0; i < n; i++) {
            char p[700];
            snprintf(p, sizeof p, "%s/%s", o.okr_dir, nl[i]->d_name);
            if (o.n_okr < 16) o.okr_list[o.n_okr++] = strdup(p);
            else ok_log("ERR", "--okr-dir 超过 16 份，%s 忽略", p);
            free(nl[i]);
        }
        if (nl) free(nl);
        ok_log("info", "--okr-dir %s：%d 份配置", o.okr_dir, n > 0 ? n : 0);
    }

    if (o.seed) {
        ok_seed_t s;
        if (ok_seed_load(o.seed, &s) == 0)
            ok_log("info", "载入种子 %s：role=%s uid=%s iid=%s", o.seed, s.role, s.uid, s.iid);
        else
            ok_log("ERR", "种子 %s 不可用，忽略", o.seed);
    }

    int lfd = mk_listener(o.sock);
    if (lfd < 0) {
        ok_log("ERR", "控制 socket 建立失败 %s: %s", o.sock, strerror(errno));
        return 1;
    }
    ok_ctl_set_opts(&o, have ? &key : NULL);

    /* 带配置启动就自己把规则建起来：fork 一个客户端进程去发 cli start，
       它自己会按配置里的 id 解析服务端；失败只落日志，不影响守护进程 */
    /* 只要载入了配置就自举一次 cli start：客户端按 cport/peer 发起，服务端按 peer 反向发起 */
    int has_rule = (o.n_okr > 0);
    if (has_rule) {
        setenv("OKRP_AUTOCLI", "1", 1);   /* 让子进程别走 c_start 的“已在运行就退出”，直接发 cli.start */
        pid_t p = fork();
        if (p == 0) {
            /* 必须把本进程的 sock/key-dir 传下去，否则子进程连默认 /tmp 控制面 */
            char *av[10];
            int n = 0;
            av[n++] = "okrpc";
            av[n++] = "cli";
            av[n++] = "start";
            av[n++] = "--sock";
            av[n++] = (char *)o.sock;
            if (o.key_dir) { av[n++] = "--key-dir"; av[n++] = (char *)o.key_dir; }
            av[n] = NULL;
            execv("/proc/self/exe", av);
            _exit(0);
        }
        ok_log("info", "配置里有转发规则，已自动发起 cli start（pid=%d）", (int)p);
    }

    /* server 角色的配置：自己把监听起来，开机不需要再手工 srv start */
    int sport_auto = ok_okr_auto_server();
    if (sport_auto > 0) ok_log("info", "按配置起服务端 0.0.0.0:%d", sport_auto);

    ok_log("info", "控制面就绪，等待客户端");
    int rc = ok_ctl_serve(lfd);
    close(lfd);
    unlink(o.sock);
    ok_log("info", "okrpc 退出 rc=%d", rc);
    return rc == 0 ? 0 : 1;
}

/* 入口分派：argv[1] 以 - 开头就是守护参数，否则走 C 版命令行前端 */
int main(int argc, char **argv)
{
    /* 找第一个非选项参数：有就是子命令模式，否则按守护参数启动 */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--sock") || !strcmp(argv[i], "--key-dir") ||
            !strcmp(argv[i], "--log") || !strcmp(argv[i], "--okr") ||
            !strcmp(argv[i], "--okr-dir")) { i++; continue; }
        if (argv[i][0] != '-') return ok_cli_main(argc - 1, argv + 1);
        break;
    }
    return ok_daemon_main(argc, argv);
}
