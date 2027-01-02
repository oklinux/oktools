/* okget：从 okwebview 拆出的下载器（HTTP(S) 分段 / eD2K / BT / OKUDP） */
#include "ok.h"
#include "okproto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int is_ed2k(const char *t) { return t && !strncasecmp(t, "ed2k://", 7); }
int is_torrent(const char *t) {
  if (!t) return 0;
  if (!strncasecmp(t, "magnet:", 7)) return 1;
  size_t n = strlen(t);
  return n > 8 && !strcasecmp(t + n - 8, ".torrent");
}
int is_okudp(const char *t) { return t && !strncasecmp(t, "okudp://", 8); }

/* ---------------- 文件名推断 ---------------- */
static void infer_name(const char *url, const char *ctype_hdr, char *out, size_t outlen) {
  (void)ctype_hdr;
  ok_url u;
  if (url_parse(url, &u) == 0) {
    const char *p = strrchr(u.path, '/');
    const char *name = p ? p + 1 : u.path;
    if (*name && strcmp(name, "/")) {
      char tmp[2048];
      snprintf(tmp, sizeof(tmp), "%s", name);
      char *q = strchr(tmp, '?');
      if (q) *q = 0;
      if (*tmp) { snprintf(out, outlen, "%.*s", (int)outlen - 1, tmp); return; }
    }
    snprintf(out, outlen, "%.*s", (int)outlen - 1, u.host);
    return;
  }
  snprintf(out, outlen, "download.bin");
}

/* ---------------- 分段下载 ---------------- */
typedef struct {
  const dl_opts *o;
  const char *url;
  int fd;
  long long from, to;      /* [from, to) */
  long long done;
  int failed;
} part_t;

static void *part_thread(void *arg) {
  part_t *p = arg;
  const dl_opts *o = p->o;
  http_opts ho;
  memset(&ho, 0, sizeof(ho));
  ho.auth = o->auth;
  ho.insecure = o->insecure;
  ho.timeout_ms = 30000;

  long long pos = p->from;
  int attempt = 0, opened = 0;
  while ((p->to < 0 || pos < p->to) && attempt <= (o->retries > 0 ? o->retries : 3)) {
    http_conn c;
    if (http_conn_open(p->url, pos, p->to - 1, &ho, &c) != 0) {
      attempt++;
      sleep_ms(300);
      continue;
    }
    if (c.status != 206 && c.status != 200) {
      vlog("HTTP 状态 %d，放弃该分片", c.status);
      http_conn_close(&c);
      attempt++;
      continue;
    }
    opened = 1;
    char buf[256 * 1024];
    int bad = 0;
    while (p->to < 0 || pos < p->to) {
      long long want = (long long)sizeof(buf);
      if (p->to >= 0 && want > p->to - pos) want = p->to - pos;
      long long r = http_conn_read(&c, buf, (size_t)want);
      if (r <= 0) { bad = 1; break; }
      ssize_t w = pwrite(p->fd, buf, (size_t)r, pos);
      if (w != (ssize_t)r) { bad = 1; break; }
      pos += r;
      __sync_fetch_and_add(&p->done, r);
    }
    http_conn_close(&c);
    if (!bad) break;
    attempt++;
  }
  if (p->to >= 0 && pos < p->to) p->failed = 1;
  if (!opened && p->done == 0) p->failed = 1;   /* 一次都没打开成功：不能报完成 */
  return NULL;
}

static void progress_loop(part_t *parts, int n, long long total, double t0) {
  for (;;) {
    long long done = 0;
    int failed = 0;
    for (int i = 0; i < n; i++) {
      done += parts[i].done;
      failed |= parts[i].failed;
    }
    double el = now_mono() - t0;
    double rate = el > 0 ? (double)done / el : 0;
    double pct = total > 0 ? (double)done * 100.0 / (double)total : 0;
    fprintf(stderr, "\r  %.1f%%  %s  %s/s", pct, human_size(done), human_size((long long)rate));
    fflush(stderr);
    if (failed) { fprintf(stderr, "\n"); return; }
    if (total > 0 && done >= total) { fprintf(stderr, "\n"); return; }
    sleep_ms(500);
  }
}

int dl_http_run(const dl_opts *o) {
  if (!o->url) return -1;
  http_opts ho;
  memset(&ho, 0, sizeof(ho));
  ho.auth = o->auth;
  ho.insecure = o->insecure;
  ho.timeout_ms = 30000;

  /* 探测大小与是否支持分段：Range: bytes=0-0 */
  long long total = -1;
  int ranges = 0;
  {
    http_conn c;
    if (http_conn_open(o->url, 0, 0, &ho, &c) != 0) {
      logmsg("下载失败: 无法连接 %s", o->url);
      return -1;
    }
    total = c.length;
    ranges = (c.status == 206);
    http_conn_close(&c);
  }
  vlog("目标大小 %s，分段支持: %s", human_size(total), ranges ? "是" : "否");

  char name[512];
  if (o->output && *o->output) snprintf(name, sizeof(name), "%s", o->output);
  else infer_name(o->url, NULL, name, sizeof(name));

  int fd = open(name, O_RDWR | O_CREAT, 0644);
  if (fd < 0) {
    logmsg("无法创建文件 %s: %s", name, strerror(errno));
    return -1;
  }

  int nthreads = o->threads > 0 ? o->threads : 4;
  if (!ranges || total <= 0) nthreads = 1;
  if (nthreads > 64) nthreads = 64;

  if (o->resume) {
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0 && total > 0 && st.st_size == total) {
      logmsg("已存在完整文件: %s（%s）", name, human_size(total));
      close(fd);
      return 0;
    }
  } else if (total > 0) {
    if (ftruncate(fd, 0) != 0) { /* 忽略 */ }
  }
  if (total > 0 && ftruncate(fd, total) != 0) {
    logmsg("预分配失败: %s", strerror(errno));
  }

  part_t *parts = xcalloc((size_t)nthreads, sizeof(part_t));
  pthread_t *th = xcalloc((size_t)nthreads, sizeof(pthread_t));
  long long chunk = total > 0 ? total / nthreads : 0;
  for (int i = 0; i < nthreads; i++) {
    parts[i].o = o;
    parts[i].url = o->url;
    parts[i].fd = fd;
    parts[i].from = total > 0 ? chunk * i : 0;
    if (total > 0) parts[i].to = (i == nthreads - 1) ? total : chunk * (i + 1);
    else parts[i].to = -1;   /* 长度未知（chunked / 无 Content-Length）：读到 EOF */
  }
  double t0 = now_mono();
  for (int i = 0; i < nthreads; i++) pthread_create(&th[i], NULL, part_thread, &parts[i]);
  if (total > 0) progress_loop(parts, nthreads, total, t0);
  int failed = 0;
  long long got = 0;
  for (int i = 0; i < nthreads; i++) { pthread_join(th[i], NULL); failed |= parts[i].failed; got += parts[i].done; }
  free(parts);
  free(th);
  close(fd);
  if (failed) {
    logmsg("下载失败: 分片未能全部完成");
    return -1;
  }
  if (total <= 0) total = got;
  logmsg("下载完成: %s（%s）", name, human_size(total));
  return 0;
}

int dl_run(const dl_opts *o) {
  if (!o) return -1;
  if (o->ed2k_share_dir) return okget_ed2k_share(o->ed2k_share_dir, o->ed2k_share_port, g_verbose);
  if (!o->url || !o->url[0]) return -1;
  if (is_okudp(o->url)) return okget_okudp(o);
  if (is_ed2k(o->url)) return okget_ed2k(o);
  if (is_torrent(o->url)) return okget_bt(o);
  return dl_http_run(o);
}

/* ---------------- 命令行 ---------------- */
static void usage(void) {
  fprintf(stderr,
    "用法: okget [选项] <URL|ed2k://|magnet|*.torrent|okudp://>\n"
    "  -o 文件          保存文件名（默认按 URL 推断）\n"
    "  -t N             下载线程数，默认 4\n"
    "  -u 用户:密码      HTTP Basic 认证\n"
    "  -r / --no-resume 断点续传（默认开）/ 关闭\n"
    "  --retries N      失败重试次数，默认 3\n"
    "  -k / --insecure  跳过 HTTPS 证书校验\n"
    "  -v               详细输出\n"
    "  remove [--purge]  卸载：删除本目录里的 okget（--purge 连缓存一起删）\n"
    "  -V               显示版本\n"
    "  --bt-pieces N    只下前 N 个分片（测试用）\n"
    "  --bt-peer 列表   手动指定 peer ip:port[,ip:port]\n"
    "  --no-dht         禁用 DHT\n"
    "  --no-utp         禁用 μTP\n"
    "  --allow-tcp      μTP 失败时回退 TCP\n"
    "  --bt-seed N      下载后继续做种 N 秒\n"
    "  --bind-iface 网卡 绑定出口网卡\n"
    "  --stun-server 地址 自定义 STUN\n"
    "  --no-punch       禁用 UDP 打洞探针\n"
    "  --ed2k-servers 列表  逗号分隔 ip:port\n"
    "  --ed2k-peer 列表     手动指定 ed2k peer\n"
    "  --okudp-bind 地址    okudp 本地绑定\n"
    "  --okudp-rv 地址      打洞信令地址\n"
    "  --okudp-trackers 列表 okudp 用 UDP tracker，off 禁用\n"
    "  --no-okudp-punch     禁用 okudp 打洞回退\n"
    "  --via-okudp          BT/电驴数据走 OKUDP/1\n"
    "  --okudp-source 列表  OKUDP 目标主机，默认 punch\n"
    "  --no-kad         禁用 eMule KAD 发现\n");
}


/* 卸载：删本目录里的 okget（只在目录名是 bin 时动手，免得在源码目录误删）。
 * --purge 顺带清 ~/.okget。卸载逻辑放在二进制里，自替换成 ELF 后照样能卸。 */
static void self_dir(char *out, size_t cap) {
  char p[4096];
  ssize_t n = readlink("/proc/self/exe", p, sizeof p - 1);
  if (n <= 0) { snprintf(out, cap, "."); return; }
  p[n] = 0;
  char *slash = strrchr(p, '/');
  if (!slash) { snprintf(out, cap, "."); return; }
  *slash = 0;
  snprintf(out, cap, "%s", p);
}

static int cmd_remove(int argc, char **argv) {
  int purge = 0;
  for (int i = 0; i < argc; i++)
    if (!strcmp(argv[i], "--purge")) purge = 1;

  char dir[4096], bin[4200];
  self_dir(dir, sizeof dir);
  const char *base = strrchr(dir, '/');
  base = base ? base + 1 : dir;
  int n = 0;
  if (!strcmp(base, "bin")) {
    snprintf(bin, sizeof bin, "%s/okget", dir);
    if (unlink(bin) == 0) n++;
  } else {
    fprintf(stderr, "本程序不在 bin 目录（%s），跳过删除二进制\n", dir);
  }

  if (purge) {
    const char *home = getenv("HOME");
    if (home && home[0]) {
      char p[4200];
      snprintf(p, sizeof p, "rm -rf '%s/.okget'", home);
      if (system(p) != 0) {}
    }
  }

  printf("已卸载：二进制 %d 个（%s）%s\n", n, dir,
         purge ? "，缓存一并删除" : "，缓存保留（--purge 可删）");
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "remove")) return cmd_remove(argc - 1, argv + 1);
  dl_opts o;
  memset(&o, 0, sizeof(o));
  o.threads = 4;
  o.retries = 3;
  o.resume = 1;

  const char *pos = NULL;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
      printf("okget %s\n", OKGET_VERSION);
      return 0;
    } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
    else if (!strcmp(a, "-v")) g_verbose = 1;
    else if (!strcmp(a, "-k") || !strcmp(a, "--insecure")) o.insecure = 1;
    else if (!strcmp(a, "-r")) o.resume = 1;
    else if (!strcmp(a, "--no-resume")) o.resume = 0;
    else if (!strcmp(a, "--no-dht")) o.no_dht = 1;
    else if (!strcmp(a, "--no-utp")) o.no_utp = 1;
    else if (!strcmp(a, "--allow-tcp")) o.allow_tcp = 1;
    else if (!strcmp(a, "--use-utp")) o.use_utp = 1;
    else if (!strcmp(a, "--no-punch")) o.no_punch = 1;
    else if (!strcmp(a, "--no-okudp-punch")) o.no_okudp_punch = 1;
    else if (!strcmp(a, "--via-okudp")) o.via_okudp = 1;
    else if (!strcmp(a, "--no-kad")) o.no_kad = 1;
    else if (!strcmp(a, "-o") && i + 1 < argc) o.output = argv[++i];
    else if (!strcmp(a, "-t") && i + 1 < argc) o.threads = atoi(argv[++i]);
    else if (!strcmp(a, "-u") && i + 1 < argc) o.auth = argv[++i];
    else if (!strcmp(a, "--retries") && i + 1 < argc) o.retries = atoi(argv[++i]);
    else if (!strcmp(a, "--bt-pieces") && i + 1 < argc) o.bt_pieces = atoi(argv[++i]);
    else if (!strcmp(a, "--bt-peer") && i + 1 < argc) o.bt_peer = argv[++i];
    else if (!strcmp(a, "--bt-seed") && i + 1 < argc) o.bt_seed = atoi(argv[++i]);
    else if (!strcmp(a, "--ed2k-share") && i + 1 < argc) o.ed2k_share_dir = argv[++i];
    else if (!strcmp(a, "--ed2k-share-port") && i + 1 < argc) o.ed2k_share_port = atoi(argv[++i]);
    else if (!strcmp(a, "--bind-iface") && i + 1 < argc) o.bind_iface = argv[++i];
    else if (!strcmp(a, "--stun-server") && i + 1 < argc) o.stun_server = argv[++i];
    else if (!strcmp(a, "--ed2k-servers") && i + 1 < argc) o.ed2k_servers = argv[++i];
    else if (!strcmp(a, "--ed2k-peer") && i + 1 < argc) o.ed2k_peer = argv[++i];
    else if (!strcmp(a, "--okudp-bind") && i + 1 < argc) o.okudp_bind = argv[++i];
    else if (!strcmp(a, "--okudp-rv") && i + 1 < argc) o.okudp_rv = argv[++i];
    else if (!strcmp(a, "--okudp-trackers") && i + 1 < argc) o.okudp_trackers = argv[++i];
    else if (!strcmp(a, "--okudp-source") && i + 1 < argc) o.okudp_source = argv[++i];
    else if (a[0] == '-') { fprintf(stderr, "未知选项: %s\n", a); usage(); return 2; }
    else pos = a;
  }
  if (!pos) {
    if (o.ed2k_share_dir) { o.url = ""; int rc0 = dl_run(&o); return rc0 == 0 ? 0 : 1; }
    usage();
    return 2;
  }
  o.url = pos;
  int rc = dl_run(&o);
  return rc == 0 ? 0 : 1;
}
