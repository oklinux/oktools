/* 共享文件收集、.torrent 生成、magnet 链接、eD2K 哈希与链接 */
#include "okss.h"

void file_list_free(file_list *fl) {
  if (!fl) return;
  for (size_t i = 0; i < fl->n; i++) { free(fl->v[i].path); free(fl->v[i].rel); }
  free(fl->v);
  fl->v = NULL; fl->n = fl->cap = 0;
}

static void file_list_add(file_list *fl, char *path, char *rel, uint64_t size) {
  if (fl->n == fl->cap) {
    fl->cap = fl->cap ? fl->cap * 2 : 16;
    fl->v = xrealloc(fl->v, fl->cap * sizeof(*fl->v));
  }
  fl->v[fl->n].path = path;
  fl->v[fl->n].rel = rel;
  fl->v[fl->n].size = size;
  fl->n++;
}

static int cmp_share(const void *a, const void *b) {
  const share_file *x = a, *y = b;
  return strcmp(x->rel, y->rel);
}

static void walk(const char *root, const char *cur, const char *relpref, file_list *out) {
  DIR *d = opendir(cur);
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d)) != NULL) {
    if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
    char *full = path_join(cur, e->d_name);
    char *rel = relpref && *relpref ? path_join(relpref, e->d_name) : xstrdup(e->d_name);
    if (is_dir(full)) {
      walk(root, full, rel, out);
      free(full); free(rel);
    } else if (is_file(full)) {
      uint64_t sz = 0;
      if (file_size(full, &sz) == 0) file_list_add(out, full, rel, sz);
      else { free(full); free(rel); }
    } else { free(full); free(rel); }
  }
  closedir(d);
}

int collect_files(const char *root, file_list *out) {
  memset(out, 0, sizeof(*out));
  if (is_file(root)) {
    uint64_t sz = 0;
    if (file_size(root, &sz) != 0) return -1;
    char *abs = realpath(root, NULL);
    file_list_add(out, abs ? abs : xstrdup(root), xstrdup(path_base(root)), sz);
    return 0;
  }
  if (!is_dir(root)) return -1;
  char *abs = realpath(root, NULL);
  walk(abs ? abs : root, abs ? abs : root, "", out);
  free(abs);
  if (out->n > 1) qsort(out->v, out->n, sizeof(*out->v), cmp_share);
  return 0;
}

/* 逐文件顺序读取，跨文件累计成 piece 后取 SHA1 */
int gen_torrent(const char *source, const char *announce, int piece_len,
                const char *out_dir, char **out_path, bval **out_meta) {
  file_list fl;
  if (!is_file(source) && !is_dir(source)) {
    logerr("不存在: %s", source);
    return -1;
  }
  if (collect_files(source, &fl) != 0 || fl.n == 0) {
    logerr("没有可共享文件: %s", source);
    file_list_free(&fl);
    return -1;
  }
  if (piece_len <= 0) piece_len = BT_PIECE_LEN;

  char *srcdup = xstrdup(source);
  size_t sl = strlen(srcdup);
  while (sl > 1 && srcdup[sl - 1] == '/') srcdup[--sl] = 0;
  const char *top = path_base(srcdup);

  bval *info = bval_new(B_DICT);
  bval_dict_set(info, "name", bval_str_new(top, strlen(top)));
  bval_dict_set(info, "piece length", bval_int_new(piece_len));

  int single = (fl.n == 1 && is_file(source));
  if (single) {
    bval_dict_set(info, "length", bval_int_new((long long)fl.v[0].size));
  } else {
    bval *files = bval_new(B_LIST);
    for (size_t i = 0; i < fl.n; i++) {
      bval *f = bval_new(B_DICT);
      bval *pathl = bval_new(B_LIST);
      char *rel = xstrdup(fl.v[i].rel);
      char *save = NULL;
      for (char *part = strtok_r(rel, "/", &save); part; part = strtok_r(NULL, "/", &save))
        bval_list_add(pathl, bval_str_new(part, strlen(part)));
      free(rel);
      bval_dict_set(f, "path", pathl);
      bval_dict_set(f, "length", bval_int_new((long long)fl.v[i].size));
      bval_list_add(files, f);
    }
    bval_dict_set(info, "files", files);
  }

  /* 顺序分片哈希 */
  buf_t pieces; buf_init(&pieces);
  sha1_ctx h; sha1_init(&h);
  size_t remain = (size_t)piece_len;
  char *block = xmalloc(1u << 20);
  for (size_t i = 0; i < fl.n; i++) {
    int fd = open(fl.v[i].path, O_RDONLY);
    if (fd < 0) { logerr("打开失败: %s", fl.v[i].path); free(block); buf_free(&pieces); bval_free(info); file_list_free(&fl); free(srcdup); return -1; }
    while (1) {
      size_t want = remain < (1u << 20) ? remain : (1u << 20);
      ssize_t r = read(fd, block, want);
      if (r < 0) { close(fd); free(block); buf_free(&pieces); bval_free(info); file_list_free(&fl); free(srcdup); return -1; }
      if (r == 0) break;
      sha1_update(&h, block, (size_t)r);
      remain -= (size_t)r;
      if (remain == 0) {
        uint8_t dg[20];
        sha1_final(&h, dg);
        buf_add(&pieces, dg, 20);
        sha1_init(&h);
        remain = (size_t)piece_len;
      }
    }
    close(fd);
  }
  free(block);
  if (remain != (size_t)piece_len) {
    uint8_t dg[20];
    sha1_final(&h, dg);
    buf_add(&pieces, dg, 20);
  }
  bval_dict_set(info, "pieces", bval_str_new(pieces.p, pieces.len));
  buf_free(&pieces);

  bval *meta = bval_new(B_DICT);
  bval_dict_set(meta, "info", info);
  if (announce && *announce) {
    /* 逗号分隔，第一个作 announce，全部进 announce-list */
    bval *tier = bval_new(B_LIST);
    char *copy = xstrdup(announce);
    char *rest = copy, *tok;
    int first = 1;
    while ((tok = strsep(&rest, ",")) != NULL) {
      while (*tok == ' ') tok++;
      size_t tl = strlen(tok);
      while (tl && (tok[tl - 1] == ' ')) tok[--tl] = 0;
      if (!tl) continue;
      bval_list_add(tier, bval_str_new(tok, tl));
      if (first) { bval_dict_set(meta, "announce", bval_str_new(tok, tl)); first = 0; }
    }
    free(copy);
    if (tier->n) {
      bval *tiers = bval_new(B_LIST);
      bval_list_add(tiers, tier);
      bval_dict_set(meta, "announce-list", tiers);
    } else {
      bval_free(tier);
    }
  }

  buf_t enc; buf_init(&enc);
  bencode(meta, &enc);

  char *dir = NULL;
  if (out_dir && *out_dir) dir = xstrdup(out_dir);
  else {
    char *abs = realpath(source, NULL);
    char *base = abs ? xstrdup(abs) : xstrdup(source);
    free(abs);
    char *slash = strrchr(base, '/');
    if (slash) *slash = 0;
    dir = base;
  }
  /* 建目录 */
  char tmp[4096];
  snprintf(tmp, sizeof(tmp), "%s", dir);
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
  }
  mkdir(tmp, 0755);

  char *out = xmalloc(strlen(dir) + strlen(top) + 16);
  sprintf(out, "%s/%s.torrent", dir, top);
  int rc = write_file(out, enc.p, enc.len);
  buf_free(&enc);
  free(dir);
  free(srcdup);
  file_list_free(&fl);
  if (rc != 0) { free(out); bval_free(meta); return -1; }
  if (out_path) *out_path = out; else free(out);
  if (out_meta) *out_meta = meta; else bval_free(meta);
  return 0;
}

char *magnet_link(const bval *meta) {
  const bval *info = bval_dict_get(meta, "info");
  if (!info) return NULL;
  buf_t enc; buf_init(&enc);
  bencode(info, &enc);
  uint8_t ih[20];
  sha1_buf(enc.p, enc.len, ih);
  buf_free(&enc);
  char ihhex[41];
  hex_encode(ih, 20, ihhex);

  size_t nlen = 0;
  const char *name = bval_str(bval_dict_get(info, "name"), &nlen);
  char *qname = url_quote(name);

  buf_t out; buf_init(&out);
  buf_addf(&out, "magnet:?xt=urn:btih:%s&dn=%s", ihhex, qname);
  free(qname);

  /* tracker 去重收集 */
  const bval *tr1 = bval_dict_get(meta, "announce");
  buf_t seen; buf_init(&seen);
  if (tr1 && tr1->t == B_STR) {
    char *q = url_quote(buf_cstr((buf_t *)&tr1->s));
    buf_addf(&out, "&tr=%s", q);
    buf_addstr(&seen, buf_cstr((buf_t *)&tr1->s));
    buf_addc(&seen, '\n');
    free(q);
  }
  const bval *al = bval_dict_get(meta, "announce-list");
  if (al && al->t == B_LIST) {
    for (size_t i = 0; i < al->n; i++) {
      const bval *tier = al->items[i];
      if (!tier || tier->t != B_LIST) continue;
      for (size_t j = 0; j < tier->n; j++) {
        const bval *u = tier->items[j];
        if (!u || u->t != B_STR) continue;
        const char *us = buf_cstr((buf_t *)&u->s);
        if (!*us) continue;
        char needle[512];
        snprintf(needle, sizeof(needle), "\n%s\n", us);
        char hay[8192];
        snprintf(hay, sizeof(hay), "\n%s", buf_cstr(&seen));
        if (strstr(hay, needle)) continue;
        char *q = url_quote(us);
        buf_addf(&out, "&tr=%s", q);
        free(q);
        buf_addstr(&seen, us);
        buf_addc(&seen, '\n');
      }
    }
  }
  buf_free(&seen);
  char *res = xstrdup(buf_cstr(&out));
  buf_free(&out);
  return res;
}

/* ---------------- eD2K ---------------- */

#define ED2K_TSIZE 9728000

int ed2k_hash_file_parts(const char *path, uint8_t hash[16], uint64_t *size,
                         uint8_t **parts_out, size_t *nparts_out) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  uint64_t total = 0;
  size_t pcap = 64, nparts = 0;
  uint8_t *part_hashes = xmalloc(pcap * 16);
  uint8_t *block = xmalloc(ED2K_TSIZE);
  struct stat st;
  if (fstat(fd, &st) != 0) { close(fd); free(block); free(part_hashes); return -1; }
  uint64_t fsize = (uint64_t)st.st_size;

  while (1) {
    size_t got = 0;
    while (got < ED2K_TSIZE) {
      ssize_t r = read(fd, block + got, ED2K_TSIZE - got);
      if (r < 0) { close(fd); free(block); free(part_hashes); return -1; }
      if (r == 0) break;
      got += (size_t)r;
    }
    if (got == 0) break;
    total += got;
    if (nparts == pcap) { pcap *= 2; part_hashes = xrealloc(part_hashes, pcap * 16); }
    md4_buf(block, got, part_hashes + nparts * 16);
    nparts++;
    /* 文件大小正好是整块整数倍时补一个空块（与 Python 版一致） */
    if (fsize && fsize == total && fsize % ED2K_TSIZE == 0) {
      if (nparts == pcap) { pcap *= 2; part_hashes = xrealloc(part_hashes, pcap * 16); }
      md4_buf("", 0, part_hashes + nparts * 16);
      nparts++;
      break;
    }
  }
  free(block);
  close(fd);

  if (nparts == 0) {
    md4_buf("", 0, hash);
    if (size) *size = 0;
    if (parts_out) { *parts_out = NULL; }
    if (nparts_out) *nparts_out = 0;
    free(part_hashes);
    return 0;
  }
  if (nparts == 1) {
    memcpy(hash, part_hashes, 16);
  } else {
    md4_ctx c; md4_init(&c);
    md4_update(&c, part_hashes, nparts * 16);
    md4_final(&c, hash);
  }
  if (size) *size = total;
  if (parts_out) *parts_out = part_hashes;
  else free(part_hashes);
  if (nparts_out) *nparts_out = nparts;
  return 0;
}

int ed2k_hash_file(const char *path, char hash_hex[33], uint64_t *size) {
  uint8_t h[16];
  if (ed2k_hash_file_parts(path, h, size, NULL, NULL) != 0) return -1;
  hex_encode(h, 16, hash_hex);
  for (int i = 0; hash_hex[i]; i++)
    if (hash_hex[i] >= 'a' && hash_hex[i] <= 'f') hash_hex[i] = (char)(hash_hex[i] - 32);
  return 0;
}

char *ed2k_link(const char *path) {
  char h[33];
  uint64_t sz = 0;
  if (ed2k_hash_file(path, h, &sz) != 0) return NULL;
  char *out = xmalloc(strlen(path) + 80);
  sprintf(out, "ed2k://|file|%s|%llu|%s|/", path_base(path), (unsigned long long)sz, h);
  return out;
}
