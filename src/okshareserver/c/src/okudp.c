/* OKUDP/1：打洞信令服务（OKR1）+ 共享回传服务（文件键注册、哈希目录、分块回传）
 *
 * 包格式：'OKU1' + type u8 + session u32 + seq u32 + payload（小端）。
 */
#include "okss.h"

#define OKUDP_MAGIC "OKU1"
#define OKUDP_HELLO 1
#define OKUDP_HELLO_ACK 2
#define OKUDP_HASH_REQ 3
#define OKUDP_HASH_DATA 4
#define OKUDP_REQ 5
#define OKUDP_DATA 6
#define OKUDP_ACK 7
#define OKUDP_DONE 8
#define OKUDP_ERROR 9
#define OKUDP_PUNCH 10
#define OKUDP_BLOCK 1024

#define OKR_MAGIC "OKR1"
#define OKR_REGISTER 1
#define OKR_LOOKUP 3
#define OKR_PEER 4
#define OKR_PUNCH 5

/* ---------------- 打洞信令服务 ---------------- */

typedef struct {
  uint8_t hash[16];
  struct sockaddr_in sa;
  time_t expire;
} rv_reg;

struct okudp_rv {
  int fd;
  int port, ttl, verbose, stop;
  rv_reg *regs;
  size_t n, cap;
};

static void rv_pack_addr(buf_t *b, const struct sockaddr_in *sa) {
  buf_addc(b, 4);
  buf_addc(b, (char)(ntohs(sa->sin_port) >> 8));
  buf_addc(b, (char)(ntohs(sa->sin_port) & 0xff));
  const uint8_t *ip = (const uint8_t *)&sa->sin_addr.s_addr;
  buf_add(b, ip, 4);
}

okudp_rv *okudp_rv_start(int port, int ttl, int verbose) {
  okudp_rv *rv = xcalloc(1, sizeof(*rv));
  rv->fd = udp_bind(NULL, port);
  if (rv->fd < 0) { free(rv); return NULL; }
  struct sockaddr_in sa;
  socklen_t sl = sizeof(sa);
  getsockname(rv->fd, (struct sockaddr *)&sa, &sl);
  rv->port = ntohs(sa.sin_port);
  rv->ttl = ttl < 10 ? 10 : ttl;
  rv->verbose = verbose;
  return rv;
}

static void rv_handle(okudp_rv *rv, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  if (n < 5 || memcmp(data, OKR_MAGIC, 4)) return;
  uint8_t typ = data[4];
  time_t now = time(NULL);
  if (typ == OKR_REGISTER && n >= 21) {
    const uint8_t *h = data + 5;
    for (size_t i = 0; i < rv->n; i++) {
      if (!memcmp(rv->regs[i].hash, h, 16) &&
          rv->regs[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
          rv->regs[i].sa.sin_port == from->sin_port) {
        rv->regs[i].expire = now + rv->ttl;
        return;
      }
    }
    if (rv->n == rv->cap) {
      rv->cap = rv->cap ? rv->cap * 2 : 32;
      rv->regs = xrealloc(rv->regs, rv->cap * sizeof(rv_reg));
    }
    memcpy(rv->regs[rv->n].hash, h, 16);
    rv->regs[rv->n].sa = *from;
    rv->regs[rv->n].expire = now + rv->ttl;
    rv->n++;
    vlog("信令注册: %s:%d", inet_ntoa(from->sin_addr), ntohs(from->sin_port));
  } else if (typ == OKR_LOOKUP && n >= 21) {
    const uint8_t *h = data + 5;
    struct sockaddr_in peers[4];
    size_t np = 0;
    for (size_t i = 0; i < rv->n && np < 4; i++) {
      if (memcmp(rv->regs[i].hash, h, 16)) continue;
      if (rv->regs[i].expire < now) continue;
      if (rv->regs[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
          rv->regs[i].sa.sin_port == from->sin_port) continue;
      peers[np++] = rv->regs[i].sa;
    }
    buf_t pl; buf_init(&pl);
    buf_add(&pl, h, 16);
    buf_addc(&pl, (char)(np > 4 ? 4 : np));
    for (size_t i = 0; i < np; i++) rv_pack_addr(&pl, &peers[i]);
    buf_t out; buf_init(&out);
    buf_addstr(&out, OKR_MAGIC);
    buf_addc(&out, (char)OKR_PEER);
    buf_add(&out, pl.p, pl.len);
    sendto(rv->fd, out.p, out.len, 0, (struct sockaddr *)from, sizeof(*from));
    buf_free(&out);

    buf_t trig; buf_init(&trig);
    buf_addstr(&trig, OKR_MAGIC);
    buf_addc(&trig, (char)OKR_PUNCH);
    rv_pack_addr(&trig, from);
    for (size_t i = 0; i < np; i++)
      for (int k = 0; k < 2; k++)
        sendto(rv->fd, trig.p, trig.len, 0, (struct sockaddr *)&peers[i], sizeof(peers[i]));
    buf_free(&trig);
    buf_free(&pl);
    vlog("信令查寻: %s:%d → %zu 个候选", inet_ntoa(from->sin_addr), ntohs(from->sin_port), np);
  } else if (typ == 0) {
    const char pong[5] = { 'O', 'K', 'R', '1', 1 };
    sendto(rv->fd, pong, 5, 0, (struct sockaddr *)from, sizeof(*from));
  }
}

int okudp_rv_serve(okudp_rv *rv) {
  if (!rv) return -1;
  uint8_t buf[4096];
  while (!rv->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(rv->fd, &rf);
    if (select(rv->fd + 1, &rf, NULL, NULL, &tv) > 0) {
      while (1) {
        struct sockaddr_in from;
        socklen_t sl = sizeof(from);
        ssize_t n = recvfrom(rv->fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &sl);
        if (n <= 0) break;
        rv_handle(rv, buf, (size_t)n, &from);
      }
    }
    time_t now = time(NULL);
    size_t w = 0;
    for (size_t i = 0; i < rv->n; i++)
      if (rv->regs[i].expire >= now) rv->regs[w++] = rv->regs[i];
    rv->n = w;
  }
  return 0;
}

void okudp_rv_close(okudp_rv *rv) {
  if (!rv) return;
  rv->stop = 1;
  shutdown(rv->fd, SHUT_RDWR);
  close(rv->fd);
  free(rv->regs);
  free(rv);
}

/* ---------------- 共享回传服务 ---------------- */

typedef struct {
  uint8_t key[16];
  char *path;
  uint64_t size;
  char *name;
} okudp_file;

struct okudp_share {
  int fd;
  int port, verbose, stop;
  struct sockaddr_in rv;
  int has_rv;
  okudp_file *files;
  size_t nfiles, cap;
  pthread_t th, rv_th;
  char *share_dir;
};

static void okudp_scan(okudp_share *s) {
  file_list fl;
  if (collect_files(s->share_dir, &fl) != 0) return;
  pthread_mutex_t *lk = NULL;
  (void)lk;
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent")) continue;
    /* 键：sha1('okudp-bt/1:' + infohash + 0 + rel)[:16]；
     * 单文件共享没有种子里程，用全零 infohash 占位，保持与 bt 键同样的构造 */
    uint8_t zero[20] = {0};
    buf_t k; buf_init(&k);
    buf_addstr(&k, "okudp-bt/1:");
    buf_add(&k, zero, 20);
    buf_addc(&k, 0);
    buf_addstr(&k, fl.v[i].rel);
    uint8_t dg[20];
    sha1_buf(k.p, k.len, dg);
    buf_free(&k);
    int found = 0;
    for (size_t j = 0; j < s->nfiles; j++)
      if (!memcmp(s->files[j].key, dg, 16)) { found = 1; break; }
    if (found) continue;
    if (s->nfiles == s->cap) {
      s->cap = s->cap ? s->cap * 2 : 16;
      s->files = xrealloc(s->files, s->cap * sizeof(okudp_file));
    }
    memcpy(s->files[s->nfiles].key, dg, 16);
    s->files[s->nfiles].path = xstrdup(fl.v[i].path);
    s->files[s->nfiles].size = fl.v[i].size;
    s->files[s->nfiles].name = xstrdup(fl.v[i].rel);
    s->nfiles++;
  }
  file_list_free(&fl);
}

static void okudp_send_pkt(okudp_share *s, uint8_t typ, uint32_t sess, uint32_t seq,
                           const void *pl, size_t n, struct sockaddr_in *to) {
  buf_t b; buf_init(&b);
  buf_addstr(&b, OKUDP_MAGIC);
  buf_addc(&b, (char)typ);
  uint8_t hdr[8] = {(uint8_t)(sess & 0xff), (uint8_t)((sess >> 8) & 0xff), (uint8_t)((sess >> 16) & 0xff), (uint8_t)((sess >> 24) & 0xff),
                    (uint8_t)(seq & 0xff), (uint8_t)((seq >> 8) & 0xff), (uint8_t)((seq >> 16) & 0xff), (uint8_t)((seq >> 24) & 0xff)};
  buf_add(&b, hdr, 8);
  if (n) buf_add(&b, pl, n);
  sendto(s->fd, b.p, b.len, 0, (struct sockaddr *)to, sizeof(*to));
  buf_free(&b);
}

static void okudp_handle(okudp_share *s, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  if (n < 13 || memcmp(data, OKUDP_MAGIC, 4)) return;
  uint8_t typ = data[4];
  uint32_t sess = (uint32_t)data[5] | ((uint32_t)data[6] << 8) | ((uint32_t)data[7] << 16) | ((uint32_t)data[8] << 24);
  uint32_t seq = (uint32_t)data[9] | ((uint32_t)data[10] << 8) | ((uint32_t)data[11] << 16) | ((uint32_t)data[12] << 24);
  const uint8_t *pl = data + 13;
  size_t plen = n - 13;

  if (typ == OKUDP_HELLO) {
    okudp_send_pkt(s, OKUDP_HELLO_ACK, sess, 0, NULL, 0, from);
  } else if (typ == OKUDP_HASH_REQ) {
    buf_t out; buf_init(&out);
    for (size_t i = 0; i < s->nfiles; i++) {
      buf_add(&out, s->files[i].key, 16);
      uint8_t sz[8];
      for (int k = 0; k < 8; k++) sz[k] = (uint8_t)(s->files[i].size >> (8 * k));
      buf_add(&out, sz, 8);
    }
    size_t off = 0;
    uint32_t st = 0;
    while (off < out.len) {
      size_t take = out.len - off < 1000 ? out.len - off : 1000;
      okudp_send_pkt(s, OKUDP_HASH_DATA, sess, st++, out.p + off, take, from);
      off += take;
    }
    okudp_send_pkt(s, OKUDP_DONE, sess, st, NULL, 0, from);
    buf_free(&out);
  } else if (typ == OKUDP_REQ && plen >= 24) {
    /* <key16><off8><len4> */
    uint64_t off = 0, want = 0;
    for (int k = 0; k < 8; k++) off |= ((uint64_t)pl[16 + k]) << (8 * k);
    for (int k = 0; k < 4; k++) want |= ((uint64_t)pl[24 + k]) << (8 * k);
    int idx = -1;
    for (size_t i = 0; i < s->nfiles; i++)
      if (!memcmp(s->files[i].key, pl, 16)) { idx = (int)i; break; }
    if (idx < 0) { okudp_send_pkt(s, OKUDP_ERROR, sess, 0, NULL, 0, from); return; }
    okudp_file *f = &s->files[idx];
    if (off + want > f->size) want = f->size > off ? f->size - off : 0;
    int rfd = open(f->path, O_RDONLY);
    if (rfd < 0) { okudp_send_pkt(s, OKUDP_ERROR, sess, 0, NULL, 0, from); return; }
    lseek(rfd, (off_t)off, SEEK_SET);
    uint8_t *blk = xmalloc(OKUDP_BLOCK);
    uint32_t seqn = 0;
    uint64_t done = 0;
    while (done < want && !s->stop) {
      size_t take = (size_t)((want - done) < OKUDP_BLOCK ? (want - done) : OKUDP_BLOCK);
      size_t got = 0;
      while (got < take) {
        ssize_t r = read(rfd, blk + got, take - got);
        if (r <= 0) break;
        got += (size_t)r;
      }
      if (got == 0) break;
      buf_t body; buf_init(&body);
      uint8_t pos[8];
      uint64_t p = off + done;
      for (int k = 0; k < 8; k++) pos[k] = (uint8_t)(p >> (8 * k));
      buf_add(&body, pos, 8);
      buf_add(&body, blk, got);
      okudp_send_pkt(s, OKUDP_DATA, sess, seqn++, body.p, body.len, from);
      buf_free(&body);
      done += got;
      sleep_ms(2);
    }
    free(blk);
    close(rfd);
    okudp_send_pkt(s, OKUDP_DONE, sess, seqn, NULL, 0, from);
  }
}

static void *okudp_thread(void *arg) {
  okudp_share *s = arg;
  uint8_t buf[65536];
  while (!s->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(s->fd, &rf);
    if (select(s->fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    struct sockaddr_in from;
    socklen_t sl = sizeof(from);
    ssize_t n = recvfrom(s->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &sl);
    if (n <= 0) continue;
    okudp_handle(s, buf, (size_t)n, &from);
  }
  return NULL;
}

static void *okudp_reg_thread(void *arg) {
  okudp_share *s = arg;
  while (!s->stop) {
    for (size_t i = 0; i < s->nfiles; i++) {
      buf_t b; buf_init(&b);
      buf_addstr(&b, OKR_MAGIC);
      buf_addc(&b, (char)OKR_REGISTER);
      buf_add(&b, s->files[i].key, 16);
      sendto(s->fd, b.p, b.len, 0, (struct sockaddr *)&s->rv, sizeof(s->rv));
      buf_free(&b);
    }
    for (int k = 0; k < 60 && !s->stop; k++) sleep_ms(500);
  }
  return NULL;
}

okudp_share *okudp_share_start(const char *share_dir, int port,
                               const char *rendezvous, const char *trackers,
                               int punch, int verbose) {
  (void)trackers; (void)punch;
  okudp_share *s = xcalloc(1, sizeof(*s));
  s->share_dir = xstrdup(share_dir);
  s->verbose = verbose;
  s->fd = udp_bind(NULL, port);
  if (s->fd < 0) { free(s->share_dir); free(s); return NULL; }
  struct sockaddr_in sa;
  socklen_t sl = sizeof(sa);
  getsockname(s->fd, (struct sockaddr *)&sa, &sl);
  s->port = ntohs(sa.sin_port);
  okudp_scan(s);
  if (rendezvous && *rendezvous) {
    char host[256];
    int rp = 0;
    if (parse_hostport(rendezvous, host, sizeof(host), &rp) == 0 && rp > 0) {
      struct addrinfo hints, *res = NULL;
      memset(&hints, 0, sizeof(hints));
      hints.ai_family = AF_INET;
      hints.ai_socktype = SOCK_DGRAM;
      if (getaddrinfo(host, NULL, &hints, &res) == 0 && res) {
        s->rv = *(struct sockaddr_in *)res->ai_addr;
        s->rv.sin_port = htons((uint16_t)rp);
        s->has_rv = 1;
        freeaddrinfo(res);
      }
    }
  }
  pthread_create(&s->th, NULL, okudp_thread, s);
  if (s->has_rv) pthread_create(&s->rv_th, NULL, okudp_reg_thread, s);
  logmsg("OKUDP 共享已启动，UDP %d，文件 %zu 个%s", s->port, s->nfiles,
         s->has_rv ? "，已连打洞信令" : "");
  return s;
}

void okudp_share_close(okudp_share *s) {
  if (!s) return;
  s->stop = 1;
  shutdown(s->fd, SHUT_RDWR);
  close(s->fd);
  pthread_join(s->th, NULL);
  if (s->has_rv) pthread_join(s->rv_th, NULL);
  for (size_t i = 0; i < s->nfiles; i++) {
    free(s->files[i].path);
    free(s->files[i].name);
  }
  free(s->files);
  free(s->share_dir);
  free(s);
}

int cmd_rendezvous(int argc, char **argv) {
  int port = 4666, ttl = 120, verbose = 0;
  const char *pe = getenv("OKUDP_RV_PORT");
  if (pe && *pe) port = atoi(pe);
  const char *te = getenv("OKUDP_RV_TTL");
  if (te && *te) ttl = atoi(te);
  for (int i = 0; i < argc; i++) {
    if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
    else if (!strcmp(argv[i], "--ttl") && i + 1 < argc) ttl = atoi(argv[++i]);
    else if (!strcmp(argv[i], "-v") || !strcmp(argv[i], "--verbose")) verbose = 1;
  }
  g_verbose = verbose;
  okudp_rv *rv = okudp_rv_start(port, ttl, verbose);
  if (!rv) { fprintf(stderr, "信令服务启动失败（端口 %d）\n", port); return 1; }
  printf("OKUDP 打洞信令服务已启动，UDP %d\n", rv->port);
  fflush(stdout);
  okudp_rv_serve(rv);
  okudp_rv_close(rv);
  return 0;
}
