/* eD2K 共享：TCP 共享服务（0xe3 系包）+ 目录扫描与哈希索引 + KAD 发布 */
#include "okss.h"

#define ED2K_TSIZE 9728000
#define ED2K_SEND_CHUNK 184320

typedef struct {
  uint8_t hash[16];
  char *path;
  char *name;
  uint64_t size;
  uint8_t *parts;      /* 每片 16 字节 md4 */
  size_t nparts;
  time_t mtime;
} ed_file;

struct ed2k_pub {
  char *share_dir;
  int tcp_port, kad_port;
  int use_kad, verbose;
  int listen_fd;
  int stop;
  ed_file *files;
  size_t nfiles, cap;
  pthread_mutex_t lock;
  pthread_t accept_th, pub_th;
  void *kad;
  int running;
};

/* 计算分片 md4 并登记 */
static int ed2k_index_file(ed2k_pub *p, const char *path, uint64_t size, time_t mtime) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  size_t cap = (size_t)(size / ED2K_TSIZE) + 2;
  uint8_t *parts = xcalloc(cap, 16);
  size_t nparts = 0;
  uint8_t *block = xmalloc(ED2K_TSIZE);
  uint64_t total = 0;
  while (1) {
    size_t got = 0;
    while (got < ED2K_TSIZE) {
      ssize_t r = read(fd, block + got, ED2K_TSIZE - got);
      if (r < 0) { close(fd); free(block); free(parts); return -1; }
      if (r == 0) break;
      got += (size_t)r;
    }
    if (got == 0) break;
    total += got;
    if (nparts < cap) md4_buf(block, got, parts + nparts * 16);
    nparts++;
    if (total == size && size % ED2K_TSIZE == 0) {
      if (nparts < cap) md4_buf("", 0, parts + nparts * 16);
      nparts++;
      break;
    }
  }
  free(block);
  close(fd);
  if (nparts == 0) {
    if (cap < 1) { free(parts); return -1; }
    md4_buf("", 0, parts);
    nparts = 1;
  }
  uint8_t fh[16];
  if (nparts == 1) memcpy(fh, parts, 16);
  else {
    md4_ctx c; md4_init(&c);
    md4_update(&c, parts, nparts * 16);
    md4_final(&c, fh);
  }

  pthread_mutex_lock(&p->lock);
  /* 已有则按大小+mtime 判断是否更新 */
  for (size_t i = 0; i < p->nfiles; i++) {
    if (!strcmp(p->files[i].path, path)) {
      if (p->files[i].size == size && p->files[i].mtime == mtime) {
        pthread_mutex_unlock(&p->lock);
        free(parts);
        return 0;
      }
      free(p->files[i].parts);
      p->files[i].parts = parts;
      p->files[i].nparts = nparts;
      p->files[i].size = size;
      p->files[i].mtime = mtime;
      memcpy(p->files[i].hash, fh, 16);
      pthread_mutex_unlock(&p->lock);
      return 0;
    }
  }
  if (p->nfiles == p->cap) {
    p->cap = p->cap ? p->cap * 2 : 16;
    p->files = xrealloc(p->files, p->cap * sizeof(ed_file));
  }
  ed_file *f = &p->files[p->nfiles++];
  memset(f, 0, sizeof(*f));
  memcpy(f->hash, fh, 16);
  f->path = xstrdup(path);
  f->name = xstrdup(path_base(path));
  f->size = size;
  f->parts = parts;
  f->nparts = nparts;
  f->mtime = mtime;
  pthread_mutex_unlock(&p->lock);
  return 0;
}

/* 按 hash 查目录（表小，线性查） */
static ed_file *ed2k_lookup(ed2k_pub *p, const uint8_t *hash) {
  ed_file *found = NULL;
  pthread_mutex_lock(&p->lock);
  for (size_t i = 0; i < p->nfiles; i++)
    if (!memcmp(p->files[i].hash, hash, 16)) { found = &p->files[i]; break; }
  pthread_mutex_unlock(&p->lock);
  return found;
}

static void ed_pkt(buf_t *out, uint8_t op, const void *pl, size_t n) {
  uint32_t len = (uint32_t)(n + 1);
  buf_addc(out, (char)0xe3);
  buf_addc(out, (char)(len & 0xff));
  buf_addc(out, (char)((len >> 8) & 0xff));
  buf_addc(out, (char)((len >> 16) & 0xff));
  buf_addc(out, (char)((len >> 24) & 0xff));
  buf_addc(out, (char)op);
  if (n) buf_add(out, pl, n);
}

static void put_u16(buf_t *b, uint16_t v) {
  char t[2] = {(char)(v & 0xff), (char)(v >> 8)};
  buf_add(b, t, 2);
}
static void put_u32(buf_t *b, uint32_t v) {
  char t[4] = {(char)(v & 0xff), (char)((v >> 8) & 0xff), (char)((v >> 16) & 0xff), (char)((v >> 24) & 0xff)};
  buf_add(b, t, 4);
}

static uint32_t get_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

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

static void ed_hello_answer(ed2k_pub *p, buf_t *out) {
  uint8_t rnd[16];
  rand_bytes(rnd, 16);
  buf_t pl; buf_init(&pl);
  buf_add(&pl, rnd, 16);
  put_u32(&pl, 0x11223344);
  put_u16(&pl, (uint16_t)p->tcp_port);
  put_u32(&pl, 3);
  /* tag: name(str), version(int), port(int) */
  buf_addc(&pl, 0x01); buf_addc(&pl, 0x01); put_u16(&pl, 13); buf_addstr(&pl, "okshareserver");
  buf_addc(&pl, 0x03); put_u16(&pl, 0x11); put_u32(&pl, 0x3c);
  buf_addc(&pl, 0x03); put_u16(&pl, 0x0f); put_u32(&pl, (uint32_t)p->tcp_port);
  put_u32(&pl, 0);
  put_u16(&pl, 0);
  ed_pkt(out, 0x4c, pl.p, pl.len);
  buf_free(&pl);
}

/* 读一个 eD2K 包：proto/op/payload */
static int ed_recv(int fd, uint8_t *proto, uint8_t *op, uint8_t **pl, uint32_t *plen) {
  uint8_t hdr[5];
  size_t got = 0;
  while (got < 5) {
    ssize_t r = recv(fd, hdr + got, 5 - got, 0);
    if (r <= 0) return -1;
    got += (size_t)r;
  }
  uint32_t len = (uint32_t)hdr[1] | ((uint32_t)hdr[2] << 8) | ((uint32_t)hdr[3] << 16) | ((uint32_t)hdr[4] << 24);
  if (len < 1 || len > 0x1000000) return -1;
  uint8_t *buf = xmalloc(len);
  got = 0;
  while (got < len) {
    ssize_t r = recv(fd, buf + got, len - got, 0);
    if (r <= 0) { free(buf); return -1; }
    got += (size_t)r;
  }
  *proto = hdr[0];
  *op = buf[0];
  *plen = len - 1;
  *pl = xmalloc(*plen ? *plen : 1);
  if (*plen) memcpy(*pl, buf + 1, *plen);
  free(buf);
  return 0;
}

static void *ed_client(void *arg) {
  struct { ed2k_pub *p; int fd; } *ctx = arg;
  ed2k_pub *p = ctx->p;
  int fd = ctx->fd;
  free(ctx);
  struct timeval tv = {120, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  while (!p->stop) {
    uint8_t proto, op, *pl = NULL;
    uint32_t plen = 0;
    if (ed_recv(fd, &proto, &op, &pl, &plen) != 0) break;
    if (proto != 0xe3) { free(pl); continue; }

    buf_t out; buf_init(&out);
    if (op == 0x01) {                        /* OP_HELLO */
      ed_hello_answer(p, &out);
      send_all(fd, out.p, out.len);
    } else if ((op == 0x58 || op == 0x4f || op == 0x51 || op == 0x54) && plen >= 16) {
      ed_file *f = ed2k_lookup(p, pl);
      if (!f) {
        ed_pkt(&out, 0x48, pl, 16);          /* OP_FILEREQANSNOFIL */
      } else if (op == 0x58) {               /* OP_REQUESTFILENAME */
        buf_t body; buf_init(&body);
        buf_add(&body, f->hash, 16);
        size_t nl = strlen(f->name);
        put_u16(&body, (uint16_t)nl);
        buf_add(&body, f->name, nl);
        ed_pkt(&out, 0x59, body.p, body.len);
        buf_free(&body);
      } else if (op == 0x4f) {               /* OP_SETREQFILEID */
        buf_t body; buf_init(&body);
        buf_add(&body, f->hash, 16);
        put_u16(&body, 0);                   /* 完整文件 */
        ed_pkt(&out, 0x50, body.p, body.len);
        buf_free(&body);
      } else if (op == 0x51) {               /* OP_QUERY_CHUNKS / hashset 请求 */
        buf_t body; buf_init(&body);
        buf_add(&body, f->hash, 16);
        put_u16(&body, (uint16_t)f->nparts);
        buf_add(&body, f->parts, f->nparts * 16);
        ed_pkt(&out, 0x52, body.p, body.len);
        buf_free(&body);
      } else {                               /* OP_STARTUPLOADREQ */
        ed_pkt(&out, 0x55, NULL, 0);
      }
      send_all(fd, out.p, out.len);
    } else if (op == 0x47 && plen >= 40) {   /* OP_QUERY_CHUNKS 上传 */
      ed_file *f = ed2k_lookup(p, pl);
      if (f) {
        for (int i = 0; i < 3; i++) {
          uint32_t a = get_u32(pl + 16 + i * 4), b2 = get_u32(pl + 28 + i * 4);
          if (a >= b2 || b2 > f->size) continue;
          int rfd = open(f->path, O_RDONLY);
          if (rfd < 0) break;
          lseek(rfd, (off_t)a, SEEK_SET);
          uint8_t *chunk = xmalloc(ED2K_SEND_CHUNK);
          uint64_t pos = a;
          while (pos < b2) {
            size_t want = (size_t)((b2 - pos) < ED2K_SEND_CHUNK ? (b2 - pos) : ED2K_SEND_CHUNK);
            size_t got = 0;
            while (got < want) {
              ssize_t r = read(rfd, chunk + got, want - got);
              if (r <= 0) break;
              got += (size_t)r;
            }
            if (got != want) break;
            buf_t body; buf_init(&body);
            buf_add(&body, f->hash, 16);
            put_u32(&body, (uint32_t)pos);
            put_u32(&body, (uint32_t)(pos + got));
            buf_add(&body, chunk, got);
            buf_t pkt; buf_init(&pkt);
            ed_pkt(&pkt, 0x46, body.p, body.len);
            int rc = send_all(fd, pkt.p, pkt.len);
            buf_free(&pkt);
            buf_free(&body);
            if (rc != 0) break;
            pos += got;
          }
          free(chunk);
          close(rfd);
        }
      }
    } else if (p->verbose) {
      logmsg("  eD2K 未知包 proto=%02x op=%02x len=%u", proto, op, plen);
    }
    buf_free(&out);
    free(pl);
  }
  close(fd);
  return NULL;
}

static void *ed_accept(void *arg) {
  ed2k_pub *p = arg;
  while (!p->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(p->listen_fd, &rf);
    if (select(p->listen_fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = accept(p->listen_fd, (struct sockaddr *)&sa, &sl);
    if (fd < 0) continue;
    logmsg("eD2K 客户端接入: %s:%d", inet_ntoa(sa.sin_addr), ntohs(sa.sin_port));
    struct { ed2k_pub *p; int fd; } *ctx = xcalloc(1, sizeof(*ctx));
    ctx->p = p;
    ctx->fd = fd;
    pthread_t th;
    pthread_create(&th, NULL, ed_client, ctx);
    pthread_detach(th);
  }
  return NULL;
}

/* 扫描共享目录里需要发布的文件（跳过 .torrent、临时文件） */
static void ed2k_scan(ed2k_pub *p) {
  file_list fl;
  if (collect_files(p->share_dir, &fl) != 0) return;
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent")) continue;
    if (fl.v[i].size == 0) continue;
    struct stat st;
    time_t mt = 0;
    if (stat(fl.v[i].path, &st) == 0) mt = st.st_mtime;
    ed2k_index_file(p, fl.v[i].path, fl.v[i].size, mt);
  }
  file_list_free(&fl);
}

int ed2k_pub_file_count(ed2k_pub *p) { return p ? (int)p->nfiles : 0; }

void ed2k_pub_refresh(ed2k_pub *p) { if (p) ed2k_scan(p); }
void ed2k_pub_republish(ed2k_pub *p) {
  if (p && p->kad) {
    pthread_mutex_lock(&p->lock);
    for (size_t i = 0; i < p->nfiles; i++)
      kad_add_file(p->kad, p->files[i].hash, p->files[i].size, p->files[i].name);
    pthread_mutex_unlock(&p->lock);
    kad_publish_all(p->kad);
  }
}

static void *ed_publish_thread(void *arg) {
  ed2k_pub *p = arg;
  int iter = 0;
  while (!p->stop) {
    if (p->kad) {
      kad_announce_self(p->kad);
      /* 首次宣告后等一轮 HELLO 往返，让路由表有可用节点，紧接着发布一次，
         不必等第二个 90 秒周期（Python 版也是引导后立刻发布） */
      if (iter == 0) for (int k = 0; k < 20 && !p->stop; k++) sleep_ms(500);
      kad_publish_all(p->kad);
    }
    iter++;
    for (int k = 0; k < 180 && !p->stop; k++) sleep_ms(500);
  }
  return NULL;
}

ed2k_pub *ed2k_pub_start(const char *share_dir, int tcp_port, int kad_port,
                         int use_kad, int verbose) {
  ed2k_pub *p = xcalloc(1, sizeof(*p));
  p->share_dir = xstrdup(share_dir);
  p->tcp_port = tcp_port;
  p->kad_port = kad_port;
  p->use_kad = use_kad;
  p->verbose = verbose;
  pthread_mutex_init(&p->lock, NULL);
  ed2k_scan(p);

  p->listen_fd = tcp_listen(NULL, tcp_port, 32);
  if (p->listen_fd < 0) {
    logerr("eD2K 端口 %d 监听失败: %s", tcp_port, strerror(errno));
    pthread_mutex_destroy(&p->lock);
    free(p->share_dir);
    free(p);
    return NULL;
  }
  if (use_kad) {
    p->kad = kad_node_start(kad_port, verbose);
    /* 把共享目录里的文件登记进 KAD，供 publish_source 发布 */
    if (p->kad) {
      pthread_mutex_lock(&p->lock);
      for (size_t i = 0; i < p->nfiles; i++)
        kad_add_file(p->kad, p->files[i].hash, p->files[i].size, p->files[i].name);
      pthread_mutex_unlock(&p->lock);
      vlog("KAD 已登记 %zu 个共享文件", p->nfiles);
    }
  }
  p->running = 1;
  pthread_create(&p->accept_th, NULL, ed_accept, p);
  pthread_create(&p->pub_th, NULL, ed_publish_thread, p);
  logmsg("eD2K 共享已启动，TCP %d，文件 %zu 个%s", tcp_port, p->nfiles,
         p->kad ? "，KAD 已启用" : "");
  return p;
}

void ed2k_pub_close(ed2k_pub *p) {
  if (!p) return;
  p->stop = 1;
  if (p->listen_fd >= 0) { shutdown(p->listen_fd, SHUT_RDWR); close(p->listen_fd); }
  if (p->running) {
    pthread_join(p->accept_th, NULL);
    pthread_join(p->pub_th, NULL);
  }
  if (p->kad) kad_node_stop(p->kad);
  for (size_t i = 0; i < p->nfiles; i++) {
    free(p->files[i].path);
    free(p->files[i].name);
    free(p->files[i].parts);
  }
  free(p->files);
  pthread_mutex_destroy(&p->lock);
  free(p->share_dir);
  free(p);
}

void *ed2k_pub_kad(ed2k_pub *p) { return p ? p->kad : NULL; }

int ed2k_pub_file_at(ed2k_pub *p, size_t i, uint8_t hash[16], uint64_t *size) {
  if (!p) return -1;
  int rc = -1;
  pthread_mutex_lock(&p->lock);
  if (i < p->nfiles) { memcpy(hash, p->files[i].hash, 16); if (size) *size = p->files[i].size; rc = 0; }
  pthread_mutex_unlock(&p->lock);
  return rc;
}
