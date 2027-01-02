/* serve 编排：扫描共享目录 → BT 做种 / eD2K+KAD 共享 / OKUDP 传输，参数与 Python 版一一对应 */
#include "okss.h"
#include <signal.h>
#include <sys/stat.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#define DEFAULT_SHARE_DIR "/Home/upload"

typedef struct {
  const char *share_dir;
  int bt_port, ed2k_port, kad_port, okudp_port;
  const char *okudp_rendezvous, *okudp_trackers;
  int okudp_punch;
  const char *announce, *bind_iface, *stun_server;
  int use_dht, use_kad, punch, use_utp, verbose;
  int no_bt;
  int rescan_interval, reannounce_interval;
} serve_opts;


/* 本机是否直接持有公网 IPv4：是就不需要“谁要”（来访方直接可连，不必打洞区 count 其地址） */
static int local_has_public_ipv4(void) {
  const char *force = getenv("OKSS_FORCE_PUBLIC");   /* 运维强制：1=按公网处理（关“谁要”），0=按私网处理 */
  if (force && *force) return atoi(force) != 0;
  struct ifaddrs *ifs = NULL;
  if (getifaddrs(&ifs) != 0) return 0;
  int pub = 0;
  for (struct ifaddrs *i = ifs; i && !pub; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
    if (!(i->ifa_flags & IFF_UP)) continue;
    uint32_t a = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
    if ((a >> 24) == 0 || (a >> 24) == 127) continue;                 /* 0/8, 127/8 */
    if ((a >> 24) == 10) continue;                                    /* 10/8 */
    if ((a >> 20) == 0xAC1) continue;                                  /* 172.16/12 */
    if ((a >> 16) == 0xC0A8) continue;                                 /* 192.168/16 */
    if ((a >> 16) == 0xA9FE) continue;                                 /* 169.254/16 */
    if ((a >> 22) == 0x191) continue;                                  /* 100.64/10 CGNAT */
    if ((a >> 24) >= 224) continue;                                    /* 组播/保留 */
    pub = 1;
  }
  freeifaddrs(ifs);
  return pub;
}

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int env_int(const char *name, int def) {
  const char *v = getenv(name);
  if (!v || !*v) return def;
  char *end = NULL;
  long n = strtol(v, &end, 10);
  if (end == v) return def;
  return (int)n;
}

static int env_flag(const char *name, int def) {
  const char *v = getenv(name);
  if (!v || !*v) return def;
  if (!strcmp(v, "1") || !strcmp(v, "yes") || !strcmp(v, "true")) return 1;
  if (!strcmp(v, "0") || !strcmp(v, "no") || !strcmp(v, "false")) return 0;
  return def;
}

static const char *env_str(const char *name, const char *def) {
  const char *v = getenv(name);
  return (v && *v) ? v : def;
}

/* 共享目录内 .torrent 列表（相对路径排序） */
typedef struct { char **v; size_t n, cap; } strvec;
static void strvec_add(strvec *sv, char *s) {
  if (sv->n == sv->cap) { sv->cap = sv->cap ? sv->cap * 2 : 8; sv->v = xrealloc(sv->v, sv->cap * sizeof(char *)); }
  sv->v[sv->n++] = s;
}
static void strvec_free(strvec *sv) {
  for (size_t i = 0; i < sv->n; i++) free(sv->v[i]);
  free(sv->v); sv->v = NULL; sv->n = sv->cap = 0;
}
static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void scan_torrents(const char *root, strvec *out) {
  file_list fl;
  if (collect_files(root, &fl) != 0) return;
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent"))
      strvec_add(out, xstrdup(fl.v[i].path));
  }
  file_list_free(&fl);
  if (out->n > 1) qsort(out->v, out->n, sizeof(char *), cmp_str);
}

typedef struct {
  serve_opts o;
  bt_seeder **seeders;
  char **seeder_paths;
  size_t nseeder, cap;
  ed2k_pub *ed;
  okudp_share *okudp;
} server_t;

static int seeder_index(server_t *sv, const char *path) {
  for (size_t i = 0; i < sv->nseeder; i++)
    if (!strcmp(sv->seeder_paths[i], path)) return (int)i;
  return -1;
}

static void seeder_drop(server_t *sv, size_t idx) {
  bt_seeder_close(sv->seeders[idx]);
  free(sv->seeder_paths[idx]);
  for (size_t j = idx; j + 1 < sv->nseeder; j++) {
    sv->seeders[j] = sv->seeders[j + 1];
    sv->seeder_paths[j] = sv->seeder_paths[j + 1];
  }
  sv->nseeder--;
}

static void refresh_torrents(server_t *sv) {
  if (!is_dir(sv->o.share_dir)) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", sv->o.share_dir);
    for (char *p = tmp + 1; *p; p++) {
      if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
  }
  strvec cur;
  memset(&cur, 0, sizeof(cur));
  scan_torrents(sv->o.share_dir, &cur);

  /* 现有做种：文件缺失则停止 */
  for (size_t i = 0; i < sv->nseeder;) {
    int keep = 0;
    for (size_t j = 0; j < cur.n; j++) if (!strcmp(cur.v[j], sv->seeder_paths[i])) { keep = 1; break; }
    if (!keep) {
      logmsg("BT 种子文件已移除，停止做种: %s", path_base(sv->seeder_paths[i]));
      seeder_drop(sv, i);
      continue;
    }
    i++;
  }
  /* 新种子 */
  for (size_t j = 0; j < cur.n; j++) {
    if (seeder_index(sv, cur.v[j]) >= 0) continue;
    bt_seeder *s = bt_seeder_open(cur.v[j], sv->o.share_dir, sv->o.bt_port,
                                  sv->o.use_dht, sv->o.use_utp, sv->o.announce,
                                  sv->o.bind_iface, sv->o.stun_server,
                                  sv->o.punch, sv->o.verbose);
    if (!s) { logmsg("跳过 BT 种子（无法加载）: %s", path_base(cur.v[j])); continue; }
    /* 同一 infohash 只保留一个做种会话（多份副本种子会重复监听/重复宣告） */
    int dup_ih = 0;
    const uint8_t *nih = bt_seeder_infohash(s);
    for (size_t k = 0; nih && k < sv->nseeder; k++) {
      const uint8_t *oih = bt_seeder_infohash(sv->seeders[k]);
      if (oih && !memcmp(oih, nih, 20)) { dup_ih = 1; break; }
    }
    if (dup_ih) {
      bt_seeder_close(s);
      logmsg("跳过重复种子（infohash 已做种）: %s", path_base(cur.v[j]));
      continue;
    }
    if (bt_seeder_start(s) != 0) {
      logmsg("跳过 BT 种子（文件不完整）: %s", path_base(cur.v[j]));
      bt_seeder_close(s);
      continue;
    }
    if (sv->nseeder == sv->cap) {
      sv->cap = sv->cap ? sv->cap * 2 : 8;
      sv->seeders = xrealloc(sv->seeders, sv->cap * sizeof(*sv->seeders));
      sv->seeder_paths = xrealloc(sv->seeder_paths, sv->cap * sizeof(*sv->seeder_paths));
    }
    sv->seeders[sv->nseeder] = s;
    sv->seeder_paths[sv->nseeder] = xstrdup(cur.v[j]);
    sv->nseeder++;
    logmsg("BT 做种: %s", bt_seeder_name(s) ? bt_seeder_name(s) : path_base(cur.v[j]));
  }
  strvec_free(&cur);
}

/* 把做种文件映射成 OKUDP 别名键，让 BT 客户端也能从 OKUDP 侧取块 */
static void sync_bt_aliases(server_t *sv) {
  if (!sv->okudp) return;
  for (size_t i = 0; i < sv->nseeder; i++) {
    bt_seeder *s = sv->seeders[i];
    const uint8_t *ih = bt_seeder_infohash(s);
    if (!ih) continue;
    size_t nf = bt_seeder_file_count(s);
    for (size_t j = 0; j < nf; j++) {
      bt_disk_file f;
      if (bt_seeder_file_at(s, j, &f) != 0) continue;
      okudp_share_add_bt_alias(sv->okudp, ih, f.rel, f.path, f.size);
    }
  }
}

static void usage_serve(void) {
  fprintf(stderr,
    "用法: okshareserver serve [选项]\n"
    "  --dir 目录                共享目录，默认 /Home/upload\n"
    "  --bt-port 端口            BT TCP 端口，默认 6881\n"
    "  --ed2k-port 端口          eD2K TCP 端口，默认 4662\n"
    "  --kad-port 端口           KAD UDP 端口，默认 4672\n"
    "  --okudp-port 端口         OKUDP UDP 端口，默认 4665（-1 禁用）\n"
    "  --okudp-rendezvous h:p    OKUDP 打洞信令地址\n"
    "  --okudp-trackers 列表     OKUDP 用 UDP tracker，逗号分隔，off 禁用\n"
    "  --no-okudp-punch          禁用 OKUDP 打洞\n"
    "  --announce 列表           BT tracker，逗号分隔\n"
    "  --bind-iface 网卡         绑定出口网卡\n"
    "  --stun-server h:p         自定义 STUN\n"
    "  --no-dht / --no-kad / --no-punch / --no-utp\n"
    "  --rescan-interval 秒      重新扫描间隔，默认 300\n"
    "  --reannounce-interval 秒  重宣告间隔，默认 1800\n"
    "  -v, --verbose\n");
}

int cmd_serve(int argc, char **argv) {
  serve_opts o;
  memset(&o, 0, sizeof(o));
  o.share_dir = env_str("SHARE_DIR", DEFAULT_SHARE_DIR);
  o.bt_port = env_int("BT_PORT", 6881);
  o.ed2k_port = env_int("ED2K_PORT", 4662);
  o.kad_port = env_int("KAD_PORT", 4672);
  o.okudp_port = env_flag("NO_OKUDP", 0) ? -1 : env_int("OKUDP_PORT", 4665);
  o.okudp_rendezvous = env_str("OKUDP_RENDEZVOUS", "");
  o.okudp_trackers = env_str("OKUDP_TRACKERS", "");
  o.okudp_punch = !env_flag("OKUDP_NO_PUNCH", 0);
  o.announce = env_str("ANNOUNCE", "");
  o.bind_iface = env_str("BIND_IFACE", "");
  o.stun_server = env_str("STUN_SERVER", "");
  o.use_dht = !env_flag("NO_DHT", 0);
  o.use_kad = !env_flag("NO_KAD", 0);
  o.no_bt = env_flag("NO_BT", 0);
  o.punch = !env_flag("NO_PUNCH", 0);
  o.use_utp = !env_flag("NO_UTP", 0);
  o.rescan_interval = env_int("RESCAN_INTERVAL", 300);
  o.reannounce_interval = env_int("REANNOUNCE_INTERVAL", 1800);
  o.verbose = 0;

  for (int i = 0; i < argc; i++) {
    const char *a = argv[i];
    const char *val = (i + 1 < argc) ? argv[i + 1] : NULL;
    if (!strcmp(a, "--dir") && val) { o.share_dir = val; i++; }
    else if (!strcmp(a, "--bt-port") && val) { o.bt_port = atoi(val); i++; }
    else if (!strcmp(a, "--ed2k-port") && val) { o.ed2k_port = atoi(val); i++; }
    else if (!strcmp(a, "--kad-port") && val) { o.kad_port = atoi(val); i++; }
    else if (!strcmp(a, "--okudp-port") && val) { o.okudp_port = atoi(val); i++; }
    else if (!strcmp(a, "--okudp-rendezvous") && val) { o.okudp_rendezvous = val; i++; }
    else if (!strcmp(a, "--okudp-trackers") && val) { o.okudp_trackers = val; i++; }
    else if (!strcmp(a, "--no-okudp-punch")) o.okudp_punch = 0;
    else if (!strcmp(a, "--announce") && val) { o.announce = val; i++; }
    else if (!strcmp(a, "--bind-iface") && val) { o.bind_iface = val; i++; }
    else if (!strcmp(a, "--stun-server") && val) { o.stun_server = val; i++; }
    else if (!strcmp(a, "--no-dht")) o.use_dht = 0;
    else if (!strcmp(a, "--no-bt")) o.no_bt = 1;
    else if (!strcmp(a, "--no-kad")) o.use_kad = 0;
    else if (!strcmp(a, "--no-punch")) o.punch = 0;
    else if (!strcmp(a, "--no-utp")) o.use_utp = 0;
    else if (!strcmp(a, "--rescan-interval") && val) { o.rescan_interval = atoi(val); i++; }
    else if (!strcmp(a, "--reannounce-interval") && val) { o.reannounce_interval = atoi(val); i++; }
    else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) o.verbose = 1;
    else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage_serve(); return 0; }
  }
  g_verbose = o.verbose;
  if (o.rescan_interval < 30) o.rescan_interval = 30;
  if (o.reannounce_interval < 60) o.reannounce_interval = 60;

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);

  server_t sv;
  memset(&sv, 0, sizeof(sv));
  sv.o = o;

  if (!o.no_bt) refresh_torrents(&sv);
  sv.ed = ed2k_pub_start(o.share_dir, o.ed2k_port, o.kad_port, o.use_kad, o.verbose);
  if (o.okudp_port >= 0)
    sv.okudp = okudp_share_start(o.share_dir, o.okudp_port, o.okudp_rendezvous,
                                 o.okudp_trackers, o.okudp_punch, o.verbose);
  if (!o.no_bt) sync_bt_aliases(&sv);

  double last_scan = now_mono(), last_ann = now_mono(), last_kad = 0.0, last_trim = now_mono();
  while (!g_stop) {
    for (int k = 0; k < 10 && !g_stop; k++) sleep_ms(100);
    double now = now_mono();
#ifdef __GLIBC__
    if (now - last_trim >= 60.0) { last_trim = now; malloc_trim(0); }   /* 归还已释放的大块，压住堆高水位 */
#endif
    /* 三通道监视：tracker（okudp 内部读应答）+ DHT（本节点 peers 表）+ KAD（查源）
       任何通道学到的客户端地址都变成打洞目标，服务端先打过去，才能进端口受限型 NAT */
    if (sv.okudp && now - last_kad >= 20.0) {
      last_kad = now;
      void *kadh = sv.ed ? ed2k_pub_kad(sv.ed) : NULL;
      void *dhth = sv.nseeder ? bt_seeder_dht(sv.seeders[0]) : NULL;
      int tport = env_int("OKUDP_TARGET_PORT", 4665);
      size_t nf = sv.ed ? ed2k_pub_file_count(sv.ed) : 0;
      int nadd = 0, nkad = 0, ndht = 0;
      for (size_t i = 0; i < nf; i++) {
        uint8_t h16[16]; uint64_t sz = 0;
        if (ed2k_pub_file_at(sv.ed, i, h16, &sz) != 0) continue;
        char src[1024];
        /* KAD：返回的是客户端的 eD2K 端口，另按 okudp 端口各试一次 */
        if (kadh && kad_search_sources(kadh, h16, sz, 1500, src, sizeof(src)) > 0) {
          char *save = NULL;
          for (char *t = strtok_r(src, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            char *colon = strrchr(t, ':');
            if (!colon) continue;
            *colon = 0;
            unsigned ip = inet_addr(t);
            if (ip == INADDR_NONE || ip == 0xffffffffu) continue;
            okudp_share_add_target(sv.okudp, ip, (unsigned short)tport, 1);
            nadd++; nkad++;
          }
        }
        /* DHT：键与 tracker 通告一致 sha1("okudp/1:"+文件哈希)，端口取客户端通告值 */
        buf_t kb; buf_init(&kb);
        buf_addstr(&kb, "okudp/1:");
        buf_add(&kb, h16, 16);
        uint8_t ih20[20];
        sha1_buf(kb.p, kb.len, ih20);
        buf_free(&kb);
        if (dhth && dht_get_peers(dhth, ih20, src, sizeof(src)) > 0) {
          char *save = NULL;
          for (char *t = strtok_r(src, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            char *colon = strrchr(t, ':');
            if (!colon) continue;
            int pt = atoi(colon + 1);
            *colon = 0;
            unsigned ip = inet_addr(t);
            if (ip == INADDR_NONE || ip == 0xffffffffu) continue;
            okudp_share_add_target(sv.okudp, ip, (unsigned short)(pt > 0 ? pt : tport), 2);
            nadd++; ndht++;
          }
        }
      }
      /* 谁要：KAD/DHT 上向我查询该文件的对端，源地址就是它自己，先打过去把门打开 */
      int nwant = 0;
      /* 公网/1:1 直连 → 关闭“谁要”；OKSS_FORCE_PUBLIC=0 可整体按私网处理（运维用） */
      const char *fp = getenv("OKSS_FORCE_PUBLIC");
      int want_on;
      if (fp && *fp) want_on = atoi(fp) == 0;
      else want_on = !(local_has_public_ipv4() || okudp_share_is_direct(sv.okudp));
      for (size_t i = 0; i < nf; i++) {
        uint8_t h16[16]; uint64_t sz = 0;
        if (ed2k_pub_file_at(sv.ed, i, h16, &sz) != 0) continue;
        char src[1024];
        if (want_on && kadh && kad_get_wanters(kadh, h16, src, sizeof(src)) > 0) {
          char *save = NULL;
          for (char *t = strtok_r(src, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            char *colon = strrchr(t, ':'); if (!colon) continue;
            int pt = atoi(colon + 1); *colon = 0;
            unsigned ip = inet_addr(t);
            if (ip == INADDR_NONE || ip == 0xffffffffu) continue;
            okudp_share_add_target(sv.okudp, ip, (unsigned short)(pt > 0 ? pt : tport), 2);
            okudp_share_add_target(sv.okudp, ip, (unsigned short)tport, 1);
            nwant++;
          }
        }
        buf_t kb; buf_init(&kb);
        buf_addstr(&kb, "okudp/1:"); buf_add(&kb, h16, 16);
        uint8_t ih20[20]; sha1_buf(kb.p, kb.len, ih20); buf_free(&kb);
        if (want_on && dhth && dht_get_wanters(dhth, ih20, src, sizeof(src)) > 0) {
          char *save = NULL;
          for (char *t = strtok_r(src, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            char *colon = strrchr(t, ':'); if (!colon) continue;
            int pt = atoi(colon + 1); *colon = 0;
            unsigned ip = inet_addr(t);
            if (ip == INADDR_NONE || ip == 0xffffffffu) continue;
            okudp_share_add_target(sv.okudp, ip, (unsigned short)(pt > 0 ? pt : tport), 2);
            okudp_share_add_target(sv.okudp, ip, (unsigned short)tport, 1);
            nwant++;
          }
        }
      }
      char wantbuf[48];
      if (want_on) snprintf(wantbuf, sizeof(wantbuf), "%d 来访", nwant);
      else snprintf(wantbuf, sizeof(wantbuf), "已关闭(本机公网)");
      logmsg("三通道监视: 扫描 %zu 个文件 | tracker(优先) %d 对端 | 我有→KAD %d 源/DHT %d 对端 | 谁要→%s",
             nf, okudp_share_tracker_peers(sv.okudp), nkad, ndht, wantbuf);
    }
    if (now - last_scan >= o.rescan_interval) {
      refresh_torrents(&sv);
      if (sv.ed) ed2k_pub_refresh(sv.ed);
      if (sv.okudp) { okudp_share_refresh(sv.okudp); sync_bt_aliases(&sv); }
      last_scan = now;
    }
    if (now - last_ann >= o.reannounce_interval) {
      for (size_t i = 0; i < sv.nseeder; i++) bt_seeder_reannounce(sv.seeders[i]);
      if (sv.ed) ed2k_pub_republish(sv.ed);
      last_ann = now;
    }
  }

  /* 清理阶段兜底：线程 join 卡住时不许把停机拖成 deactivating，
     8 秒还没收干净就让 SIGALRM 的默认动作把进程收掉 */
  alarm(8);
  for (size_t i = 0; i < sv.nseeder; i++) bt_seeder_close(sv.seeders[i]);
  free(sv.seeders);
  for (size_t i = 0; i < sv.nseeder; i++) free(sv.seeder_paths[i]);
  free(sv.seeder_paths);
  if (sv.ed) ed2k_pub_close(sv.ed);
  if (sv.okudp) okudp_share_close(sv.okudp);
  alarm(0);
  return 0;
}
