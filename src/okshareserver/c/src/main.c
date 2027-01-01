/* CLI 入口：version / gen-torrent / gen-ed2k / list / status
 * serve 与 rendezvous 见 httpshare.c / okudp.c
 */
#include "okss.h"
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#define DEFAULT_SHARE_DIR "/Home/upload"

int cmd_serve(int argc, char **argv);
int cmd_kad_search(int argc, char **argv);
int cmd_rendezvous(int argc, char **argv);

static int cmd_version(void) {
  printf("%s\n", OKSS_VERSION);
  return 0;
}

static int cmd_gen_torrent(int argc, char **argv) {
  const char *source = NULL, *announce = NULL, *output = NULL;
  int piece_len = BT_PIECE_LEN;
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "--announce") && i + 1 < argc) announce = argv[++i];
    else if (!strcmp(argv[i], "--piece-length") && i + 1 < argc) piece_len = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--output") && i + 1 < argc) output = argv[++i];
    else if (argv[i][0] != '-' && !source) source = argv[i];
  }
  if (!source) { fprintf(stderr, "用法: gen-torrent <文件或目录> [--announce u] [--piece-length n] [--output 目录]\n"); return 2; }
  char *out = NULL;
  bval *meta = NULL;
  if (gen_torrent(source, announce, piece_len, output, &out, &meta) != 0) return 1;
  printf("种子: %s\n", out);
  char *mg = magnet_link(meta);
  if (mg) { printf("磁力: %s\n", mg); free(mg); }
  free(out);
  bval_free(meta);
  return 0;
}

static int cmd_gen_ed2k(int argc, char **argv) {
  const char *src = argc ? argv[0] : NULL;
  if (!src || !is_file(src)) { printf("文件不存在: %s\n", src ? src : ""); return 1; }
  char *l = ed2k_link(src);
  if (!l) { printf("计算失败: %s\n", src); return 1; }
  printf("%s\n", l);
  free(l);
  return 0;
}

static const char *get_dir_arg(int argc, char **argv) {
  const char *dir = getenv("SHARE_DIR");
  if (!dir || !*dir) dir = DEFAULT_SHARE_DIR;
  for (int i = 0; i < argc; i++)
    if (!strcmp(argv[i], "--dir") && i + 1 < argc) dir = argv[++i];
  return dir;
}

static bval *read_torrent_meta(const char *path) {
  buf_t b; buf_init(&b);
  if (read_file(path, &b) != 0) { buf_free(&b); return NULL; }
  char err[128];
  bval *m = bdecode((const uint8_t *)b.p, b.len, NULL, err, sizeof(err));
  buf_free(&b);
  if (!m || m->t != B_DICT || !bval_dict_get(m, "info")) { bval_free(m); return NULL; }
  return m;
}

static int cmd_list(int argc, char **argv) {
  const char *root = get_dir_arg(argc, argv);
  if (!is_dir(root)) { printf("目录不存在: %s\n", root); return 1; }
  file_list fl;
  if (collect_files(root, &fl) != 0) { printf("目录读取失败: %s\n", root); return 1; }
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent")) {
      bval *m = read_torrent_meta(fl.v[i].path);
      if (m) {
        char *mg = magnet_link(m);
        printf("%s\t%s\n", mg ? mg : "", fl.v[i].rel);
        free(mg);
        bval_free(m);
      } else {
        printf("(种子无法解析)\t%s\n", fl.v[i].rel);
      }
      continue;
    }
    char *l = ed2k_link(fl.v[i].path);
    if (l) { printf("%s\t%s\n", l, fl.v[i].rel); free(l); }
    else printf("%s\n", fl.v[i].rel);
  }
  file_list_free(&fl);
  return 0;
}

/* 统计种子里缺失/大小不符的文件；print_missing 为真时逐条打印 */
static int torrent_missing(const bval *meta, const char *share_dir, int print_missing, uint64_t *want) {
  const bval *info = bval_dict_get(meta, "info");
  const bval *files = bval_dict_get(info, "files");
  int miss = 0;
  if (want) *want = 0;
  if (!files || files->t != B_LIST) return 0;
  const char *tname = bval_str(bval_dict_get(info, "name"), NULL);
  for (size_t i = 0; i < files->n; i++) {
    const bval *pl = bval_dict_get(files->items[i], "path");
    const bval *len = bval_dict_get(files->items[i], "length");
    if (!pl || pl->t != B_LIST) continue;
    buf_t rel; buf_init(&rel);
    buf_addstr(&rel, tname);
    for (size_t j = 0; j < pl->n; j++) {
      buf_addc(&rel, '/');
      buf_addstr(&rel, bval_str(pl->items[j], NULL));
    }
    char *full = path_join(share_dir, buf_cstr(&rel));
    uint64_t sz = 0;
    int intok = 0;
    long long want_sz = bval_int(len, &intok);
    if (file_size(full, &sz) != 0 || (intok && (long long)sz != want_sz)) {
      miss++;
      if (want) *want += (uint64_t)(intok ? want_sz : 0);
      if (print_missing) printf("    - %s (%lld 字节)\n", buf_cstr(&rel), want_sz);
    }
    free(full);
    buf_free(&rel);
  }
  return miss;
}

static int cmd_status(int argc, char **argv) {
  const char *root = get_dir_arg(argc, argv);
  if (!is_dir(root)) { printf("目录不存在: %s\n", root); return 1; }
  file_list fl;
  if (collect_files(root, &fl) != 0) { printf("目录读取失败: %s\n", root); return 1; }

  int ntot = 0, nvalid = 0, ncomplete = 0, nbad = 0;
  uint64_t ed2k_files = 0, ed2k_size = 0;
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent")) {
      ntot++;
      bval *m = read_torrent_meta(fl.v[i].path);
      if (!m) { nbad++; continue; }
      nvalid++;
      if (torrent_missing(m, root, 0, NULL) == 0) ncomplete++;
      bval_free(m);
    } else {
      ed2k_files++;
      ed2k_size += fl.v[i].size;
    }
  }

  printf("共享目录: %s\n", root);
  printf("BT 种子: %d 个（完整 %d，不完整 %d，解析失败 %d）\n",
         ntot, ncomplete, nvalid - ncomplete, nbad);
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (!(rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent"))) continue;
    bval *m = read_torrent_meta(fl.v[i].path);
    if (!m) { printf("  [解析失败] %s\n", fl.v[i].rel); continue; }
    int miss = torrent_missing(m, root, 0, NULL);
    if (miss == 0) printf("  [完整] %s\n", fl.v[i].rel);
    else {
      printf("  [缺失 %d 项] %s\n", miss, fl.v[i].rel);
      torrent_missing(m, root, 1, NULL);
    }
    bval_free(m);
  }
  printf("eD2K 文件: %llu 个，合计 %llu 字节\n",
         (unsigned long long)ed2k_files, (unsigned long long)ed2k_size);
  file_list_free(&fl);
  return 0;
}

int main(int argc, char **argv) {
  /* 内存占用控制：限制每线程 arena 数，避免多线程小分配把堆撑到几十 MB */
#ifdef __GLIBC__
  mallopt(M_ARENA_MAX, 2);
  mallopt(M_TRIM_THRESHOLD, 256 * 1024);
  mallopt(M_MMAP_THRESHOLD, 256 * 1024);
#endif
  if (argc < 2) {
    fprintf(stderr, "用法: okshareserver {version|serve|rendezvous|gen-torrent|gen-ed2k|list|status|kad-search} ...\n");
    return 2;
  }
  const char *cmd = argv[1];
  int rest_c = argc - 2;
  char **rest_v = argv + 2;
  if (!strcmp(cmd, "version")) return cmd_version();
  if (!strcmp(cmd, "gen-torrent")) return cmd_gen_torrent(rest_c, rest_v);
  if (!strcmp(cmd, "gen-ed2k")) return cmd_gen_ed2k(rest_c, rest_v);
  if (!strcmp(cmd, "list")) return cmd_list(rest_c, rest_v);
  if (!strcmp(cmd, "status")) return cmd_status(rest_c, rest_v);
  if (!strcmp(cmd, "serve")) return cmd_serve(rest_c, rest_v);
  if (!strcmp(cmd, "rendezvous")) return cmd_rendezvous(rest_c, rest_v);
  if (!strcmp(cmd, "kad-search")) return cmd_kad_search(rest_c, rest_v);
  fprintf(stderr, "未知命令: %s\n", cmd);
  return 2;
}

/* kad-search <ed2k-hash-hex> <size> [--port N] [--timeout 秒] */
int cmd_kad_search(int argc, char **argv) {
  const char *hex = NULL;
  uint64_t size = 0;
  int port = 4672, timeout = 15;
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) timeout = atoi(argv[++i]);
    else if (!hex && strlen(argv[i]) == 32) hex = argv[i];
    else if (!size) size = strtoull(argv[i], NULL, 10);
  }
  if (!hex) { fprintf(stderr, "用法: kad-search <ed2k-hash-32位hex> <文件字节数> [--port N] [--timeout 秒]\n"); return 2; }
  uint8_t hash[16];
  for (int i = 0; i < 16; i++) {
    unsigned v = 0;
    if (sscanf(hex + i * 2, "%2x", &v) != 1) { fprintf(stderr, "哈希格式错误\n"); return 2; }
    hash[i] = (uint8_t)v;
  }
  void *kad = kad_node_start(port, 1);
  if (!kad) { fprintf(stderr, "KAD 启动失败（端口 %d）\n", port); return 1; }
  kad_announce_self(kad);
  sleep_ms(1500);
  char out[2048];
  size_t n = kad_search_sources(kad, hash, size, timeout * 1000, out, sizeof(out));
  kad_node_stop(kad);
  if (n && out[0]) { printf("%s\n", out); return 0; }
  printf("\n");
  return 1;
}
