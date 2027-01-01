/* BT 做种引擎：种子解析、peer wire 协议、整片上传、tracker 通告、DHT 接入 */
#include "okss.h"

typedef struct {
  char *path;
  char *rel;      /* 相对共享根的路径，OKUDP 别名键需要 */
  uint64_t size, offset;
} bt_file;

typedef struct bt_peer {
  int fd;
  char ip[64];
  int port;
  int choked;      /* 我方是否 choke 对端 */
  int interested;
  uint64_t up_bytes;
  struct bt_peer *next;
} bt_peer;

struct bt_seeder {
  char *torrent_path;
  char *share_dir;
  char *name;
  uint8_t infohash[20];
  uint8_t peer_id[20];
  int piece_len;
  uint64_t total;
  bt_file *files;
  size_t nfiles;
  uint8_t *piece_hash;   /* npieces * 20 */
  size_t npieces;
  char **trackers;
  size_t ntrackers;
  int port;
  int listen_fd;
  int running;
  int stop;
  int verbose;
  int use_dht;
  int use_utp;
  uint8_t peer_ut_pex;   /* 对端给的 ut_pex 扩展号，0 表示未协商 */
  int lsd_fd;
  int lsd_running;
  uint8_t lsd_cookie[8];
  pthread_t lsd_thread;
  int uploaded;
  pthread_mutex_t lock;
  bt_peer *peers;
  size_t npeers;
  pthread_t announce_thread;
  void *dht;
  int dht_started;
  int announce_interval;
  int last_announce_ok;
};

/* ---------------- 种子解析 ---------------- */

static int meta_parse(bt_seeder *s, const char *torrent_path) {
  buf_t raw; buf_init(&raw);
  if (read_file(torrent_path, &raw) != 0) { buf_free(&raw); return -1; }
  char err[128];
  bval *meta = bdecode((const uint8_t *)raw.p, raw.len, NULL, err, sizeof(err));
  buf_free(&raw);
  if (!meta || meta->t != B_DICT) { bval_free(meta); logerr("种子解析失败: %s", torrent_path); return -1; }
  bval *info = bval_dict_get(meta, "info");
  if (!info || info->t != B_DICT) { bval_free(meta); return -1; }

  buf_t enc; buf_init(&enc);
  bencode(info, &enc);
  sha1_buf(enc.p, enc.len, s->infohash);
  buf_free(&enc);

  size_t nlen = 0;
  const char *nm = bval_str(bval_dict_get(info, "name"), &nlen);
  s->name = xstrdup(nm);

  int ok = 0;
  s->piece_len = (int)bval_int(bval_dict_get(info, "piece length"), &ok);
  if (!ok || s->piece_len <= 0) s->piece_len = BT_PIECE_LEN;

  size_t plen = 0;
  const char *pieces = bval_str(bval_dict_get(info, "pieces"), &plen);
  if (plen % 20) { logerr("pieces 长度非法: %s", torrent_path); bval_free(meta); return -1; }
  s->npieces = plen / 20;
  s->piece_hash = xmalloc(plen ? plen : 20);
  memcpy(s->piece_hash, pieces, plen);

  bval *files = bval_dict_get(info, "files");
  if (files && files->t == B_LIST) {
    s->files = xcalloc(files->n ? files->n : 1, sizeof(bt_file));
    for (size_t i = 0; i < files->n; i++) {
      bval *f = files->items[i];
      bval *pl = bval_dict_get(f, "path");
      bval *len = bval_dict_get(f, "length");
      if (!pl || pl->t != B_LIST) continue;
      buf_t rel; buf_init(&rel);
      buf_addstr(&rel, s->name);
      for (size_t j = 0; j < pl->n; j++) {
        buf_addc(&rel, '/');
        buf_addstr(&rel, bval_str(pl->items[j], NULL));
      }
      s->files[s->nfiles].path = path_join(s->share_dir, buf_cstr(&rel));
      s->files[s->nfiles].rel = xstrdup(buf_cstr(&rel));
      s->files[s->nfiles].size = (uint64_t)bval_int(len, &ok);
      s->files[s->nfiles].offset = s->total;
      s->total += s->files[s->nfiles].size;
      s->nfiles++;
      buf_free(&rel);
    }
  } else {
    bval *len = bval_dict_get(info, "length");
    s->files = xcalloc(1, sizeof(bt_file));
    s->files[0].path = path_join(s->share_dir, s->name);
    s->files[0].rel = xstrdup(s->name);
    s->files[0].size = (uint64_t)bval_int(len, &ok);
    s->files[0].offset = 0;
    s->total = s->files[0].size;
    s->nfiles = 1;
  }

  /* tracker */
  bval *ann = bval_dict_get(meta, "announce");
  size_t alen = 0;
  const char *as = bval_str(ann, &alen);
  if (alen) {
    s->trackers = xcalloc(8, sizeof(char *));
    char *copy = xstrdup(as), *rest = copy, *tok;
    while ((tok = strsep(&rest, ",")) != NULL && s->ntrackers < 8) {
      char *t = tok;
      while (*t == ' ') t++;
      size_t tl = strlen(t);
      while (tl && (t[tl - 1] == ' ')) t[--tl] = 0;
      if (tl) s->trackers[s->ntrackers++] = xstrdup(t);
    }
    free(copy);
  }
  bval_free(meta);

  /* 生成本机 peer_id：-OK0001- + 12 位十六进制 */
  memcpy(s->peer_id, "-OK0001-", 8);
  const char *hexs = "0123456789abcdef";
  for (int i = 8; i < 20; i++) s->peer_id[i] = (uint8_t)hexs[rand32() % 16];
  return 0;
}

/* 校验共享目录里文件齐全且大小一致 */
static int files_complete(bt_seeder *s) {
  for (size_t i = 0; i < s->nfiles; i++) {
    uint64_t sz = 0;
    if (file_size(s->files[i].path, &sz) != 0) return 0;
    if (sz != s->files[i].size) return 0;
  }
  return 1;
}

const char *bt_seeder_name(bt_seeder *s) { return s ? s->name : NULL; }

const uint8_t *bt_seeder_infohash(bt_seeder *s) { return s ? s->infohash : NULL; }

size_t bt_seeder_file_count(bt_seeder *s) { return s ? s->nfiles : 0; }

int bt_seeder_file_at(bt_seeder *s, size_t i, bt_disk_file *out) {
  if (!s || i >= s->nfiles || !out) return -1;
  out->rel = s->files[i].rel;
  out->path = s->files[i].path;
  out->size = s->files[i].size;
  return 0;
}

/* ---------------- 分片读取 ---------------- */

/* 读取 [off, off+n) 跨文件区间 */
static int read_span(bt_seeder *s, uint64_t off, uint8_t *out, size_t n) {
  size_t done = 0;
  for (size_t i = 0; i < s->nfiles && done < n; i++) {
    bt_file *f = &s->files[i];
    if (off + done < f->offset) continue;
    if (off + done >= f->offset + f->size) continue;
    uint64_t in = off + done - f->offset;
    size_t want = (size_t)((f->size - in) < (uint64_t)(n - done) ? (f->size - in) : (uint64_t)(n - done));
    int fd = open(f->path, O_RDONLY);
    if (fd < 0) return -1;
    if (lseek(fd, (off_t)in, SEEK_SET) < 0) { close(fd); return -1; }
    size_t got = 0;
    while (got < want) {
      ssize_t r = read(fd, out + done + got, want - got);
      if (r <= 0) { close(fd); return -1; }
      got += (size_t)r;
    }
    close(fd);
    done += got;
  }
  return done == n ? 0 : -1;
}

/* ---------------- peer 协议 ---------------- */

/* peer 会话的传输抽象：TCP fd 或 μTP 可靠字节流，二者行为一致 */
typedef struct {
  int fd;
  utp_conn *utp;
} pio;

static int send_all(int fd, const void *data, size_t n) {
  const uint8_t *p = data;
  size_t off = 0;
  while (off < n) {
    ssize_t w = send(fd, p + off, n - off, MSG_NOSIGNAL);
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static int pio_write(pio *io, const void *data, size_t n) {
  if (io->utp) return utp_conn_write(io->utp, data, n) == (ssize_t)n ? 0 : -1;
  return send_all(io->fd, data, n);
}

static int pio_read(pio *io, void *data, size_t n) {
  if (io->utp) {
    size_t got = 0;
    while (got < n) {
      ssize_t r = utp_conn_read(io->utp, (uint8_t *)data + got, n - got, 20000);
      if (r <= 0) return -1;
      got += (size_t)r;
    }
    return 0;
  }
  size_t got = 0;
  while (got < n) {
    ssize_t r = recv(io->fd, (uint8_t *)data + got, n - got, 0);
    if (r <= 0) return -1;
    got += (size_t)r;
  }
  return 0;
}

static int bt_msg(pio *io, uint8_t op, const void *payload, size_t n) {
  uint8_t hdr[5];
  uint32_t len = (uint32_t)(n + 1);
  hdr[0] = (uint8_t)(len >> 24); hdr[1] = (uint8_t)(len >> 16);
  hdr[2] = (uint8_t)(len >> 8); hdr[3] = (uint8_t)len;
  hdr[4] = op;
  if (pio_write(io, hdr, 5) != 0) return -1;
  if (n && pio_write(io, payload, n) != 0) return -1;
  return 0;
}

static int bt_keepalive(pio *io) {
  uint8_t z[4] = {0, 0, 0, 0};
  return pio_write(io, z, 4);
}

#define BT_MAX_MSG (1u << 21)

/* 返回消息体（首字节为 op）；*len_out=0 表示 keepalive */
static uint8_t *recv_msg(pio *io, uint32_t *len_out) {
  uint8_t hdr[4];
  if (pio_read(io, hdr, 4) != 0) return NULL;
  uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
  if (len == 0) { *len_out = 0; return NULL; }
  if (len > BT_MAX_MSG) return NULL;
  uint8_t *buf = xmalloc(len);
  if (pio_read(io, buf, len) != 0) { free(buf); return NULL; }
  *len_out = len;
  return buf;
}

/* 扩展握手（BEP10） */
static void send_ext_handshake(bt_seeder *s, pio *io) {
  bval *d = bval_new(B_DICT);
  bval *m = bval_new(B_DICT);
  bval_dict_set(m, "ut_metadata", bval_int_new(1));
  bval_dict_set(m, "ut_pex", bval_int_new(2));
  bval_dict_set(d, "m", m);
  buf_t v; buf_init(&v);
  buf_addf(&v, "okshareserver/%s", OKSS_VERSION);
  bval_dict_set(d, "v", bval_str_new(v.p, v.len));
  buf_free(&v);
  buf_t enc; buf_init(&enc);
  buf_addc(&enc, '\0');
  bencode(d, &enc);
  bt_msg(io, 20, enc.p, enc.len);
  buf_free(&enc);
  bval_free(d);
}

static void send_bitfield(bt_seeder *s, pio *io) {
  size_t nbytes = (s->npieces + 7) / 8;
  uint8_t *bf = xcalloc(nbytes ? nbytes : 1, 1);
  for (size_t i = 0; i < s->npieces; i++) bf[i / 8] |= (uint8_t)(0x80 >> (i % 8));
  bt_msg(io, 5, bf, nbytes);
  free(bf);
}

/* ut_metadata 应答（迅雷等客户端靠它拿元数据） */
static void serve_metadata(bt_seeder *s, pio *io, const uint8_t *payload, uint32_t n) {
  if (n < 2) return;
  buf_t raw; buf_init(&raw);
  buf_t tb; buf_init(&tb);
  if (read_file(s->torrent_path, &tb) != 0) { buf_free(&tb); buf_free(&raw); return; }
  bval *meta = bdecode((const uint8_t *)tb.p, tb.len, NULL, NULL, 0);
  buf_free(&tb);
  if (!meta) { buf_free(&raw); return; }
  bval *info = bval_dict_get(meta, "info");
  if (!info) { bval_free(meta); buf_free(&raw); return; }
  bencode(info, &raw);

  char err[64];
  bval *req = bdecode(payload + 1, n - 1, NULL, err, sizeof(err));
  if (!req) { bval_free(meta); buf_free(&raw); return; }
  int ok = 0;
  long long mt = bval_int(bval_dict_get(req, "msg_type"), &ok);
  long long piece = bval_int(bval_dict_get(req, "piece"), &ok);
  if (mt != 0 || piece < 0) { bval_free(req); bval_free(meta); buf_free(&raw); return; }
  size_t total = raw.len;
  size_t count = (total + 16383) / 16384;
  if ((size_t)piece >= count) { bval_free(req); bval_free(meta); buf_free(&raw); return; }
  size_t off = (size_t)piece * 16384;
  size_t len = total - off < 16384 ? total - off : 16384;

  bval *rep = bval_new(B_DICT);
  bval_dict_set(rep, "msg_type", bval_int_new(1));
  bval_dict_set(rep, "piece", bval_int_new(piece));
  bval_dict_set(rep, "total_size", bval_int_new((long long)total));
  buf_t out; buf_init(&out);
  buf_addc(&out, '\0');
  bencode(rep, &out);
  buf_add(&out, raw.p + off, len);
  bt_msg(io, 20, out.p, out.len);
  buf_free(&out);
  bval_free(rep);
  bval_free(req);
  bval_free(meta);
  buf_free(&raw);
}

typedef struct {
  bt_seeder *s;
  int fd;
  char ip[64];
  int port;
  int hs_valid;      /* hub 已读完握手并校验 */
  uint8_t hs[68];
} peer_arg;

static void peer_unregister(bt_seeder *s, int fd) {
  pthread_mutex_lock(&s->lock);
  bt_peer **pp = &s->peers;
  while (*pp) {
    if ((*pp)->fd == fd) {
      bt_peer *dead = *pp;
      *pp = dead->next;
      free(dead);
      if (s->npeers) s->npeers--;
      break;
    }
    pp = &(*pp)->next;
  }
  pthread_mutex_unlock(&s->lock);
}

/* ut_pex（BEP11）：把已知对端告诉对方 */
static void send_pex(bt_seeder *s, pio *io) {
  if (!s->peer_ut_pex) return;
  uint8_t compact[6 * 20];
  size_t n = 0;
  pthread_mutex_lock(&s->lock);
  for (bt_peer *p = s->peers; p && n < 20; p = p->next) {
    struct in_addr a;
    if (!p->ip[0] || inet_pton(AF_INET, p->ip, &a) != 1) continue;
    if (p->port <= 0 || p->port > 65535) continue;
    memcpy(compact + n * 6, &a.s_addr, 4);
    compact[n * 6 + 4] = (uint8_t)(p->port >> 8);
    compact[n * 6 + 5] = (uint8_t)(p->port & 0xff);
    n++;
  }
  pthread_mutex_unlock(&s->lock);
  if (!n) return;
  bval *d = bval_new(B_DICT);
  bval_dict_set(d, "added", bval_str_new(compact, n * 6));
  uint8_t flags[20];
  memset(flags, 0, n);
  bval_dict_set(d, "added.f", bval_str_new(flags, n));
  buf_t out; buf_init(&out);
  buf_addc(&out, (char)s->peer_ut_pex);
  bencode(d, &out);
  bt_msg(io, 20, out.p, out.len);
  buf_free(&out);
  bval_free(d);
}

/* 解析对端扩展握手，记下 ut_pex 号 */
static void handle_ext_handshake(bt_seeder *s, const uint8_t *payload, size_t n) {
  if (n < 2) return;
  bval *d = bdecode(payload + 1, n - 1, NULL, NULL, 0);
  if (!d) return;
  bval *m = bval_dict_get(d, "m");
  if (m && m->t == B_DICT) {
    bval *pex = bval_dict_get(m, "ut_pex");
    int ok = 0;
    long long id = bval_int(pex, &ok);
    if (ok && id > 0 && id < 256) s->peer_ut_pex = (uint8_t)id;
  }
  bval_free(d);
}

/* 会话主体：握手应答 → bitfield → unchoke → 请求/扩展消息循环 */
static void bt_serve_session(bt_seeder *s, pio *io, const char *peer_ip, const uint8_t *hs) {
  if (memcmp(hs + 1, "BitTorrent protocol", 19) != 0) return;
  if (memcmp(hs + 28, s->infohash, 20) != 0) return;
  vlog("peer 握手成功: %s", peer_ip);

  uint8_t shs[68];
  shs[0] = 19;
  memcpy(shs + 1, "BitTorrent protocol", 19);
  memset(shs + 20, 0, 8);
  shs[25] |= 0x10; /* 支持扩展协议 */
  memcpy(shs + 28, s->infohash, 20);
  memcpy(shs + 48, s->peer_id, 20);
  if (pio_write(io, shs, 68) != 0) return;
  send_bitfield(s, io);
  bt_msg(io, 1, NULL, 0); /* unchoke */
  send_ext_handshake(s, io);
  if (hs[25] & 0x10) {
    /* 对端支持扩展协议：元数据由它自己发 request 拉取，这里无需额外动作 */
  }

  while (!s->stop) {
    uint32_t len = 0;
    uint8_t *m = recv_msg(io, &len);
    if (!m) {
      if (len == 0) { bt_keepalive(io); continue; }
      break;
    }
    uint8_t op = m[0];
    switch (op) {
      case 0: case 1: case 2: case 3: case 4: case 8: break;
      case 6: {                    /* request */
        if (len >= 13) {
          uint32_t idx = ((uint32_t)m[1] << 24) | ((uint32_t)m[2] << 16) | ((uint32_t)m[3] << 8) | m[4];
          uint32_t begin = ((uint32_t)m[5] << 24) | ((uint32_t)m[6] << 16) | ((uint32_t)m[7] << 8) | m[8];
          uint32_t blen = ((uint32_t)m[9] << 24) | ((uint32_t)m[10] << 16) | ((uint32_t)m[11] << 8) | m[12];
          if (idx < s->npieces && blen <= 65536 && begin + blen <= (uint32_t)s->piece_len) {
            uint64_t off = (uint64_t)idx * (uint64_t)s->piece_len + begin;
            uint8_t *blk = xmalloc(blen ? blen : 1);
            if (read_span(s, off, blk, blen) == 0) {
              buf_t out; buf_init(&out);
              uint8_t hdr[8] = {(uint8_t)(idx >> 24), (uint8_t)(idx >> 16), (uint8_t)(idx >> 8), (uint8_t)idx,
                                (uint8_t)(begin >> 24), (uint8_t)(begin >> 16), (uint8_t)(begin >> 8), (uint8_t)begin};
              buf_add(&out, hdr, 8);
              buf_add(&out, blk, blen);
              bt_msg(io, 7, out.p, out.len);
              buf_free(&out);
              pthread_mutex_lock(&s->lock);
              s->uploaded += (int)blen;
              pthread_mutex_unlock(&s->lock);
            }
            free(blk);
          }
        }
        break;
      }
      case 20:                     /* 扩展 */
        if (len >= 2) {
          uint8_t ext_id = m[1];
          if (ext_id == 0) {
            handle_ext_handshake(s, m + 1, len - 1);
            send_pex(s, io);
          } else if (ext_id == 1) serve_metadata(s, io, m + 1, len - 1);
        }
        break;
      default: break;
    }
    free(m);
  }
}

static void *peer_thread(void *arg) {
  peer_arg *pa = arg;
  bt_seeder *s = pa->s;
  int fd = pa->fd;
  int hs_valid = pa->hs_valid;
  uint8_t hs[68];
  memcpy(hs, pa->hs, 68);
  char peer_ip[64];
  snprintf(peer_ip, sizeof(peer_ip), "%s", pa->ip);
  free(pa);

  struct timeval tv = {15, 0};
  if (!hs_valid) {
    size_t got = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    while (got < 68) {
      ssize_t r = recv(fd, hs + got, 68 - got, 0);
      if (r <= 0) goto done;
      got += (size_t)r;
    }
  }
  tv.tv_sec = 120;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  {
    pio io;
    memset(&io, 0, sizeof(io));
    io.fd = fd;
    bt_serve_session(s, &io, peer_ip, hs);
  }
done:
  peer_unregister(s, fd);
  close(fd);
  return NULL;
}

/* μTP 接入：握手与消息循环复用同一套 peer 逻辑 */
static bt_seeder *hub_find(const uint8_t ih[20]);

static void *utp_peer_thread(void *arg) {
  utp_conn *c = arg;
  char ip[64] = "";
  int port = 0;
  utp_conn_peer(c, ip, sizeof(ip), &port);
  uint8_t hs[68];
  if (utp_conn_read(c, hs, 68, 15000) == 68 &&
      !memcmp(hs + 1, "BitTorrent protocol", 19)) {
    bt_seeder *s = hub_find(hs + 28);
    if (s) {
      pthread_mutex_lock(&s->lock);
      bt_peer *p = xcalloc(1, sizeof(*p));
      p->fd = -1;
      snprintf(p->ip, sizeof(p->ip), "%s", ip);
      p->port = port;
      p->next = s->peers;
      s->peers = p;
      s->npeers++;
      pthread_mutex_unlock(&s->lock);
      vlog("μTP 对端 %s:%d 已连接", ip, port);
      pio io;
      memset(&io, 0, sizeof(io));
      io.utp = c;
      bt_serve_session(s, &io, ip, hs);
      pthread_mutex_lock(&s->lock);
      bt_peer **pp = &s->peers;
      while (*pp) {
        if ((*pp)->fd == -1 && !strcmp((*pp)->ip, ip) && (*pp)->port == port) {
          bt_peer *d = *pp;
          *pp = d->next;
          free(d);
          if (s->npeers) s->npeers--;
          break;
        }
        pp = &(*pp)->next;
      }
      pthread_mutex_unlock(&s->lock);
    }
  }
  utp_conn_close(c);
  utp_conn_unref(c);
  return NULL;
}

static void on_utp_conn(utp_conn *c, void *ctx) {
  (void)ctx;
  pthread_t th;
  if (pthread_create(&th, NULL, utp_peer_thread, c) == 0) pthread_detach(th);
  else utp_conn_unref(c);
}

/* 一个进程只在一个 BT 端口上监听：按 infohash 把连接分派给对应种子的会话 */
typedef struct {
  int fd;
  int port;
  int verbose;
  pthread_mutex_t lock;
  bt_seeder *seeders[64];
  size_t n;
  pthread_t th;
  int running;
} bt_hub;

static bt_hub g_hub;
static int g_hub_inited = 0;
static utp_server *g_utp = NULL;

static bt_seeder *hub_find(const uint8_t ih[20]) {
  bt_seeder *found = NULL;
  pthread_mutex_lock(&g_hub.lock);
  for (size_t i = 0; i < g_hub.n; i++)
    if (!memcmp(g_hub.seeders[i]->infohash, ih, 20)) { found = g_hub.seeders[i]; break; }
  pthread_mutex_unlock(&g_hub.lock);
  return found;
}

static void *hub_thread(void *arg) {
  (void)arg;
  while (g_hub.running) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(g_hub.fd, &rf);
    if (select(g_hub.fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = accept(g_hub.fd, (struct sockaddr *)&sa, &sl);
    if (fd < 0) continue;
    /* 读握手，按 infohash 找种子 */
    uint8_t hs[68];
    size_t got = 0;
    struct timeval rtv = {15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    while (got < 68) {
      ssize_t r = recv(fd, hs + got, 68 - got, 0);
      if (r <= 0) break;
      got += (size_t)r;
    }
    if (got < 68 || memcmp(hs + 1, "BitTorrent protocol", 19) != 0) { close(fd); continue; }
    bt_seeder *s = hub_find(hs + 28);
    if (!s) { close(fd); continue; }
    peer_arg *pa = xcalloc(1, sizeof(*pa));
    pa->s = s;
    pa->fd = fd;
    pa->hs_valid = 1;
    memcpy(pa->hs, hs, 68);
    snprintf(pa->ip, sizeof(pa->ip), "%s", inet_ntoa(sa.sin_addr));
    pa->port = ntohs(sa.sin_port);
    pthread_mutex_lock(&s->lock);
    bt_peer *p = xcalloc(1, sizeof(*p));
    p->fd = fd;
    snprintf(p->ip, sizeof(p->ip), "%s", pa->ip);
    p->port = pa->port;
    p->next = s->peers;
    s->peers = p;
    s->npeers++;
    pthread_mutex_unlock(&s->lock);
    pthread_t th;
    pthread_create(&th, NULL, peer_thread, pa);
    pthread_detach(th);
  }
  return NULL;
}


/* ---------------- tracker ---------------- */

/* 解析 compact peer 列表（6 字节/条） */
static void parse_compact_peers(const uint8_t *p, size_t n, void (*cb)(void *, const char *, int), void *ctx) {
  for (size_t i = 0; i + 6 <= n; i += 6) {
    char ip[32];
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u", p[i], p[i + 1], p[i + 2], p[i + 3]);
    int port = (p[i + 4] << 8) | p[i + 5];
    cb(ctx, ip, port);
  }
}

typedef struct { int count; } peer_count_ctx;
static void count_peer(void *ctx, const char *ip, int port) {
  (void)ip; (void)port;
  ((peer_count_ctx *)ctx)->count++;
}

/* 极简 HTTP GET：取 body（用于 tracker 与 webseed 场景） */
static int http_get(const char *host, int port, const char *path, buf_t *body, int timeout) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) { close(fd); return -1; }
    sa.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
  }
  struct timeval tv = {timeout, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
  buf_t req; buf_init(&req);
  buf_addf(&req, "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: okshareshserver/%s\r\nConnection: close\r\n\r\n",
           path, host, port, OKSS_VERSION);
  int rc = send_all(fd, req.p, req.len);
  buf_free(&req);
  if (rc != 0) { close(fd); return -1; }
  buf_reset(body);
  char tmp[8192];
  ssize_t r;
  while ((r = recv(fd, tmp, sizeof(tmp), 0)) > 0) buf_add(body, tmp, (size_t)r);
  close(fd);
  /* 去掉 HTTP 头 */
  char *sep = strstr(buf_cstr(body), "\r\n\r\n");
  if (!sep) return -1;
  size_t hlen = (size_t)(sep - buf_cstr(body)) + 4;
  memmove(body->p, body->p + hlen, body->len - hlen);
  body->len -= hlen;
  if (body->p) body->p[body->len] = 0;
  return 0;
}

/* 单个 tracker 通告 */
static int tracker_announce(bt_seeder *s, const char *url, const char *event) {
  char host[256];
  int port = 80;
  if (parse_hostport(url, host, sizeof(host), &port) != 0) return -1;
  /* url 去掉 http:// 前缀后的路径 */
  const char *p = url;
  if (!strncmp(p, "http://", 7)) p += 7;
  else if (!strncmp(p, "https://", 8)) return -1; /* 不做 TLS */
  else return -1;
  const char *slash = strchr(p, '/');
  char hostbuf[256];
  if (slash) {
    size_t hl = (size_t)(slash - p);
    if (hl >= sizeof(hostbuf)) return -1;
    memcpy(hostbuf, p, hl);
    hostbuf[hl] = 0;
  } else snprintf(hostbuf, sizeof(hostbuf), "%s", p);
  char h2[256];
  int port2 = 80;
  if (parse_hostport(hostbuf, h2, sizeof(h2), &port2) != 0) return -1;
  if (port2 <= 0) port2 = 80;
  const char *path0 = slash ? slash : "/";

  /* info_hash / peer_id 需按 %XX 编码每个字节 */
  buf_t final; buf_init(&final);
  buf_addstr(&final, path0);
  buf_addstr(&final, strchr(path0, '?') ? "&" : "?");
  buf_addstr(&final, "info_hash=");
  for (int i = 0; i < 20; i++) buf_addf(&final, "%%%02X", s->infohash[i]);
  buf_addstr(&final, "&peer_id=");
  for (int i = 0; i < 20; i++) buf_addf(&final, "%%%02X", s->peer_id[i]);
  buf_addf(&final, "&port=%d&uploaded=%d&downloaded=0&left=0&compact=1&numwant=50&event=%s",
           s->port, s->uploaded, event ? event : "started");

  buf_t body; buf_init(&body);
  int rc = http_get(h2, port2, buf_cstr(&final), &body, 10);
  buf_free(&final);
  if (rc != 0) { buf_free(&body); return -1; }
  char err[64];
  bval *doc = bdecode((const uint8_t *)body.p, body.len, NULL, err, sizeof(err));
  buf_free(&body);
  if (!doc) return -1;
  int npeers = 0;
  if (bval_dict_get(doc, "failure reason")) {
    size_t fl = 0;
    const char *fr = bval_str(bval_dict_get(doc, "failure reason"), &fl);
    vlog("tracker 拒绝: %s", fr);
    bval_free(doc);
    return -1;
  }
  bval *peers = bval_dict_get(doc, "peers");
  if (peers && peers->t == B_STR) {
    peer_count_ctx ctx = {0};
    parse_compact_peers((const uint8_t *)buf_cstr(&peers->s), peers->s.len, count_peer, &ctx);
    npeers = ctx.count;
  } else if (peers && peers->t == B_LIST) npeers = (int)peers->n;
  bval_free(doc);
  vlog("tracker %s → %d 个 peer", h2, npeers);
  return npeers;
}

static void *announce_thread(void *arg) {
  bt_seeder *s = arg;
  int iter = 0;
  while (!s->stop) {
    const char *ev = iter == 0 ? "started" : "periodic";
    for (size_t i = 0; i < s->ntrackers && !s->stop; i++)
      tracker_announce(s, s->trackers[i], ev);
    if (s->use_dht && s->dht) dht_seeder_announce(s->dht);
    iter++;
    for (int k = 0; k < 1800 && !s->stop; k++) sleep_ms(500);
  }
  return NULL;
}

/* ---------------- LSD（BEP14 本地节点发现） ---------------- */

#define LSD_GROUP "239.192.152.143"
#define LSD_PORT 6771

static void lsd_announce(bt_seeder *s) {
  if (s->lsd_fd < 0) return;
  char hex[44];
  hex_encode(s->infohash, 20, hex);
  char cookie[20];
  hex_encode(s->lsd_cookie, 8, cookie);
  char msg[320];
  snprintf(msg, sizeof(msg),
           "BT-SEARCH * HTTP/1.1\r\nHost: " LSD_GROUP ":%d\r\nPort: %d\r\n"
           "Infohash: %s\r\ncookie: %s\r\n\r\n",
           LSD_PORT, s->port, hex, cookie);
  struct sockaddr_in to;
  memset(&to, 0, sizeof(to));
  to.sin_family = AF_INET;
  to.sin_port = htons(LSD_PORT);
  inet_pton(AF_INET, LSD_GROUP, &to.sin_addr);
  sendto(s->lsd_fd, msg, strlen(msg), 0, (struct sockaddr *)&to, sizeof(to));
  inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
  sendto(s->lsd_fd, msg, strlen(msg), 0, (struct sockaddr *)&to, sizeof(to));
}

static void lsd_add_peer(bt_seeder *s, const char *ip, int port) {
  pthread_mutex_lock(&s->lock);
  for (bt_peer *p = s->peers; p; p = p->next)
    if (!strcmp(p->ip, ip) && p->port == port) { pthread_mutex_unlock(&s->lock); return; }
  bt_peer *p = xcalloc(1, sizeof(*p));
  p->fd = -1;
  snprintf(p->ip, sizeof(p->ip), "%s", ip);
  p->port = port;
  p->next = s->peers;
  s->peers = p;
  s->npeers++;
  pthread_mutex_unlock(&s->lock);
  vlog("LSD 发现本地对端 %s:%d", ip, port);
}

static void *lsd_thread(void *arg) {
  bt_seeder *s = arg;
  char own_hex[44];
  hex_encode(s->infohash, 20, own_hex);
  char own_cookie[20];
  hex_encode(s->lsd_cookie, 8, own_cookie);
  char buf[4096];
  while (s->lsd_running) {
    struct timeval tv = {0, 500000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(s->lsd_fd, &rf);
    int rc = select(s->lsd_fd + 1, &rf, NULL, NULL, &tv);
    if (rc > 0 && FD_ISSET(s->lsd_fd, &rf)) {
      struct sockaddr_in from;
      socklen_t sl = sizeof(from);
      ssize_t n = recvfrom(s->lsd_fd, buf, sizeof(buf) - 1, MSG_DONTWAIT,
                           (struct sockaddr *)&from, &sl);
      if (n > 0) {
        buf[n] = 0;
        if (!strncmp(buf, "BT-SEARCH", 9)) {
          int port = 0;
          char ih[64] = "", cookie[32] = "";
          char *line = strstr(buf, "\r\n");
          while (line) {
            line += 2;
            char *end = strstr(line, "\r\n");
            size_t len = end ? (size_t)(end - line) : strlen(line);
            if (!len) break;
            char key[32] = "";
            size_t k = 0;
            while (k < len && line[k] != ':' && k < sizeof(key) - 1) { key[k] = line[k]; k++; }
            key[k] = 0;
            if (line[k] == ':') {
              const char *v = line + k + 1;
              size_t vl = len - k - 1;
              while (vl && (*v == ' ')) { v++; vl--; }
              if (!strcasecmp(key, "port")) port = atoi(v);
              else if (!strcasecmp(key, "infohash")) { size_t c = vl < sizeof(ih) - 1 ? vl : sizeof(ih) - 1; memcpy(ih, v, c); ih[c] = 0; }
              else if (!strcasecmp(key, "cookie")) { size_t c = vl < sizeof(cookie) - 1 ? vl : sizeof(cookie) - 1; memcpy(cookie, v, c); cookie[c] = 0; }
            }
            line = end;
          }
          if (cookie[0] && !strcasecmp(cookie, own_cookie)) continue;  /* 自己发的回环 */
          if (port > 0 && !strcasecmp(ih, own_hex)) {
            lsd_add_peer(s, inet_ntoa(from.sin_addr), port);
            lsd_announce(s);   /* 回应通告 */
          }
        }
      }
    }
    /* 每 5 分钟重播一次 */
    static time_t last = 0;
    time_t now = time(NULL);
    if (now - last >= 300) { last = now; lsd_announce(s); }
  }
  return NULL;
}

static int lsd_start(bt_seeder *s) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(LSD_PORT);
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
  struct ip_mreq mreq;
  inet_pton(AF_INET, LSD_GROUP, &mreq.imr_multiaddr);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0) {
    close(fd);
    return -1;
  }
  s->lsd_fd = fd;
  rand_bytes(s->lsd_cookie, 8);
  s->lsd_running = 1;
  lsd_announce(s);
  pthread_create(&s->lsd_thread, NULL, lsd_thread, s);
  vlog("LSD 已启动（%s:%d）", LSD_GROUP, LSD_PORT);
  return 0;
}

/* ---------------- 生命周期 ---------------- */

bt_seeder *bt_seeder_open(const char *torrent_path, const char *share_dir,
                          int port, int use_dht, int use_utp,
                          const char *announce, const char *iface,
                          const char *stun, int punch, int verbose) {
  (void)stun; (void)punch; (void)iface;
  bt_seeder *s = xcalloc(1, sizeof(*s));
  s->torrent_path = xstrdup(torrent_path);
  s->share_dir = xstrdup(share_dir);
  s->port = port;
  s->use_dht = use_dht;
  s->use_utp = use_utp;
  s->verbose = verbose;
  s->listen_fd = -1;
  s->lsd_fd = -1;
  pthread_mutex_init(&s->lock, NULL);
  if (meta_parse(s, torrent_path) != 0) { bt_seeder_close(s); return NULL; }
  if (announce && *announce) {
    char *copy = xstrdup(announce), *rest = copy, *tok;
    while ((tok = strsep(&rest, ",")) != NULL) {
      char *t = tok;
      while (*t == ' ') t++;
      size_t tl = strlen(t);
      while (tl && t[tl - 1] == ' ') t[--tl] = 0;
      if (!tl) continue;
      int dup = 0;
      for (size_t i = 0; i < s->ntrackers; i++) if (!strcmp(s->trackers[i], t)) { dup = 1; break; }
      if (dup) continue;
      s->trackers = xrealloc(s->trackers, (s->ntrackers + 1) * sizeof(char *));
      s->trackers[s->ntrackers++] = xstrdup(t);
    }
    free(copy);
  }
  return s;
}

int bt_seeder_start(bt_seeder *s) {
  if (!files_complete(s)) return -1;
  pthread_mutex_lock(&g_hub.lock);
  if (!g_hub_inited) {
    pthread_mutex_init(&g_hub.lock, NULL);
    g_hub_inited = 1;
  }
  if (!g_hub.running) {
    g_hub.port = s->port;
    g_hub.fd = tcp_listen(NULL, s->port, 64);
    if (g_hub.fd < 0) {
      int port = s->port;
      pthread_mutex_unlock(&g_hub.lock);
      logerr("BT 端口 %d 监听失败: %s", port, strerror(errno));
      return -1;
    }
    g_hub.running = 1;
    pthread_create(&g_hub.th, NULL, hub_thread, NULL);
  }
  if (g_hub.n < 64) g_hub.seeders[g_hub.n++] = s;
  if (s->use_utp && !g_utp)
    g_utp = utp_server_start(s->port, s->verbose, on_utp_conn, NULL, NULL);
  pthread_mutex_unlock(&g_hub.lock);
  s->running = 1;
  if (s->use_dht) {
    s->dht = dht_node_start(s->infohash, s->port, s->verbose);
    if (s->dht) s->dht_started = 1;
  }
  if (lsd_start(s) != 0) s->lsd_fd = -1;
  pthread_create(&s->announce_thread, NULL, announce_thread, s);
  return 0;
}

void bt_seeder_reannounce(bt_seeder *s) {
  if (!s) return;
  for (size_t i = 0; i < s->ntrackers; i++) tracker_announce(s, s->trackers[i], "periodic");
  if (s->dht) dht_seeder_announce(s->dht);
}

void bt_seeder_close(bt_seeder *s) {
  if (!s) return;
  s->stop = 1;
  if (g_hub_inited) {
    pthread_mutex_lock(&g_hub.lock);
    for (size_t i = 0; i < g_hub.n; i++)
      if (g_hub.seeders[i] == s) {
        for (size_t j = i; j + 1 < g_hub.n; j++) g_hub.seeders[j] = g_hub.seeders[j + 1];
        g_hub.n--;
        break;
      }
    if (g_hub.n == 0 && g_hub.running) {
      g_hub.running = 0;
      shutdown(g_hub.fd, SHUT_RDWR);
      close(g_hub.fd);
      g_hub.fd = -1;
      pthread_join(g_hub.th, NULL);
      if (g_utp) { utp_server_stop(g_utp); g_utp = NULL; }
    }
    pthread_mutex_unlock(&g_hub.lock);
  }
  if (s->listen_fd >= 0) { close(s->listen_fd); s->listen_fd = -1; }
  pthread_mutex_lock(&s->lock);
  bt_peer *p = s->peers;
  while (p) { bt_peer *n = p->next; close(p->fd); free(p); p = n; }
  s->peers = NULL;
  pthread_mutex_unlock(&s->lock);
  if (s->dht) { dht_node_stop(s->dht); s->dht = NULL; }
  if (s->lsd_fd >= 0) { s->lsd_running = 0; pthread_join(s->lsd_thread, NULL); close(s->lsd_fd); s->lsd_fd = -1; }
  if (s->running) {
    pthread_join(s->announce_thread, NULL);
    s->running = 0;
  }
  for (size_t i = 0; i < s->nfiles; i++) { free(s->files[i].path); free(s->files[i].rel); }
  free(s->files);
  for (size_t i = 0; i < s->ntrackers; i++) free(s->trackers[i]);
  free(s->trackers);
  free(s->piece_hash);
  free(s->name);
  free(s->torrent_path);
  free(s->share_dir);
  pthread_mutex_destroy(&s->lock);
  free(s);
}

void *bt_seeder_dht(bt_seeder *s) { return s ? s->dht : NULL; }
