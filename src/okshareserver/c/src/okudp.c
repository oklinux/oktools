/* OKUDP/1：共享端回传（滑动窗口 + 累积/位图 ACK + 超时重传）、
 * 打洞寻址（STUN 映射 + BEP15 UDP tracker 查 peer）、打洞信令服务。
 * 报文格式与 Python 版完全一致：
 *   'OKU1' + type u8 + session u32 + seq u32（小端）
 *   'OKR1' + type u8 + payload（信令）
 */
#include "okss.h"
#include <sys/stat.h>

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

#define OKUDP_BLOCK 1024   /* 实测：8192 因 IP 分片丢包反而更慢，1400 在低上行节点上也看不出收益，瓶颈在节点带宽 */
#define OKUDP_WINDOW 2048
#define OKUDP_BURST 32
#define OKUDP_RETX_BURST 64
#define OKUDP_RTO 0.5
#define OKUDP_HASH_CHUNK 64
#define OKUDP_ACK_BITS 2048
#define OKUDP_ACK_BYTES (OKUDP_ACK_BITS / 8)
#define OKUDP_REQ_CHUNK 64
#define OKUDP_MAX_SESS 64
#define OKUDP_SESS_TIMEOUT 25.0

#define OKR_MAGIC "OKR1"
#define OKR_REGISTER 1
#define OKR_LOOKUP 3
#define OKR_PEER 4
#define OKR_PUNCH 5

#define OKUDP_RV_INTERVAL 30.0
#define OKUDP_PUNCH_INTERVAL 15.0

#define OKUDP_STUN_MAGIC 0x2112A442u

typedef struct {
  uint32_t st, en;
} urun;

typedef struct {
  uint8_t key[16];
  char *path;
  char *name;
  uint64_t size;
  uint8_t *parts;   /* nparts * 16 */
  size_t nparts;
} okudp_file;

typedef struct {
  int used;
  struct sockaddr_in addr;
  uint32_t sid;
  int fd;
  uint64_t size;
  uint8_t *parts;
  size_t nparts;
  char name[512];
  urun *runs;
  size_t nruns, run_i;
  uint64_t cur;
  struct { uint32_t blk; double ts; } inflight[OKUDP_WINDOW + 512];
  size_t ninflight;
  double rto, seen, t0;
  double last_kp;      /* 上次保活探针 */
  double stall_ts;     /* 上次窗口复位时间（冷却用） */
  double last_ack;     /* 上次收到 ACK */
  int repunch_done;    /* 本轮卡顿是否已重打洞 */
  uint64_t pkts, retrans;
  long req_total;
  urun **chunk_runs;
  size_t *chunk_n;
  size_t nchunks;
} okudp_sess;

typedef struct {
  uint32_t tid;
  int kind;         /* 0=connect 1=announce */
  int used;
  struct sockaddr_in addr;
  double sent;
  int attempts;
  uint64_t cid;
  uint8_t ih[20];
  int event;
  int port;
} okudp_pend;

struct okudp_share {
  int fd;
  int port;
  int verbose;
  int stop;
  char *share_dir;
  okudp_file *files;
  size_t nfiles, cap;
  okudp_sess sess[OKUDP_MAX_SESS];
  pthread_t th, reg_th, punch_th;
  pthread_mutex_t lock;

  struct sockaddr_in rv;
  int has_rv;
  double rv_next;
  int rv_logged;

  int punch_enabled;
  struct sockaddr_in trs[8];
  int ntr;
  struct sockaddr_in stuns[8];
  int nstun;
  uint8_t peer_id[20];
  uint32_t key;
  int has_mapped;
  struct sockaddr_in mapped;
  struct { struct sockaddr_in a; double exp; int pri; int okudp; double probe_at; } targets[32];   /* pri: 0=tracker 1=KAD 2=DHT 3=其它 */
  int ntargets;
  okudp_pend pend[32];
  int nstun_idx;
  double stun_deadline;
  double stun_next;    /* 周期刷新映射 */
  uint8_t stun_tid[12];
  int have_tid;
  int cycle_mapped_ok;
  int announced_once;
  int tr_peers;
  int direct_public;
  double probe_next;   /* 目标探测限速：每 5 秒最多一轮，防止收包触发反射式放大 */   /* STUN 映射端口 == 本地端口，视为可直连（公网） */        /* 最近一次 tracker 应答给出的对端数（“谁要/谁有”的优先来源） */
};

/* ---------------- 小工具 ---------------- */

static void udp_send(okudp_share *s, const void *data, size_t n, const struct sockaddr_in *to) {
  if (!to) return;
  sendto(s->fd, data, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

static void okudp_pkt(buf_t *b, uint8_t typ, uint32_t sess, uint32_t seq,
                      const void *pl, size_t n) {
  buf_addstr(b, OKUDP_MAGIC);
  buf_addc(b, (char)typ);
  uint8_t hdr[8];
  for (int i = 0; i < 4; i++) { hdr[i] = (uint8_t)(sess >> (8 * i)); hdr[4 + i] = (uint8_t)(seq >> (8 * i)); }
  buf_add(b, hdr, 8);
  if (n) buf_add(b, pl, n);
}

static void okudp_send_pl(okudp_share *s, uint8_t typ, uint32_t sess, uint32_t seq,
                          const void *pl, size_t n, const struct sockaddr_in *to) {
  buf_t b; buf_init(&b);
  okudp_pkt(&b, typ, sess, seq, pl, n);
  udp_send(s, b.p, b.len, to);
  buf_free(&b);
}

static uint32_t rd32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32le(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void wr64le(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t rd32be(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void wr32be(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void wr64be(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * (7 - i))); }

/* 信令地址项：族 u8 + 端口 BE u16 + IPv4 */
static void okr_pack_addr(buf_t *b, const struct sockaddr_in *sa) {
  buf_addc(b, 4);
  char port[2] = {(char)((ntohs(sa->sin_port) >> 8) & 0xff), (char)(ntohs(sa->sin_port) & 0xff)};
  buf_add(b, port, 2);
  buf_add(b, &sa->sin_addr.s_addr, 4);
}

static int okr_parse_addr(const uint8_t *p, size_t n, struct sockaddr_in *out) {
  if (n < 7 || p[0] != 4) return -1;
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_port = htons((uint16_t)((p[1] << 8) | p[2]));
  memcpy(&out->sin_addr.s_addr, p + 3, 4);
  return 0;
}

/* ---------------- 共享文件目录 ---------------- */

static void file_free(okudp_file *f) {
  free(f->path); free(f->name); free(f->parts);
  memset(f, 0, sizeof(*f));
}

/* 扫描缓存：按 (路径, mtime, 大小) 复用哈希与分片哈希，避免每轮重复整份计算 */
typedef struct {
  char *path;
  long mt;
  long long size;
  uint8_t hash[16];
  uint8_t *parts;
  size_t nparts;
} scan_cache_ent;
static scan_cache_ent *g_sc = NULL;
static size_t g_nsc = 0;
static pthread_mutex_t g_sc_lock = PTHREAD_MUTEX_INITIALIZER;

static scan_cache_ent *sc_find(const char *path, long mt, long long size) {
  for (size_t i = 0; i < g_nsc; i++)
    if (g_sc[i].mt == mt && g_sc[i].size == size && !strcmp(g_sc[i].path, path)) return &g_sc[i];
  return NULL;
}

static void sc_put(const char *path, long mt, long long size, const uint8_t hash[16],
                   const uint8_t *parts, size_t nparts) {
  scan_cache_ent *e = xrealloc(g_sc, (g_nsc + 1) * sizeof(*g_sc));
  g_sc = e;
  e = &g_sc[g_nsc++];
  memset(e, 0, sizeof(*e));
  e->path = xstrdup(path);
  e->mt = mt;
  e->size = size;
  memcpy(e->hash, hash, 16);
  e->nparts = nparts;
  if (nparts) { e->parts = xmalloc(nparts * 16); memcpy(e->parts, parts, nparts * 16); }
}

static void okudp_scan(okudp_share *s) {
  file_list fl;
  if (collect_files(s->share_dir, &fl) != 0) return;
  okudp_file *nf = NULL;
  size_t nn = 0, ncap = 0;
  for (size_t i = 0; i < fl.n; i++) {
    size_t rl = strlen(fl.v[i].rel);
    if (rl > 8 && !strcasecmp(fl.v[i].rel + rl - 8, ".torrent")) continue;
    struct stat st;
    if (stat(fl.v[i].path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
    uint8_t hash[16];
    uint64_t size = 0;
    uint8_t *parts = NULL;
    size_t nparts = 0;
    pthread_mutex_lock(&g_sc_lock);
    scan_cache_ent *hit = sc_find(fl.v[i].path, (long)st.st_mtime, (long long)st.st_size);
    if (hit) {
      memcpy(hash, hit->hash, 16);
      size = (uint64_t)hit->size;
      nparts = hit->nparts;
      if (nparts) { parts = xmalloc(nparts * 16); memcpy(parts, hit->parts, nparts * 16); }
      pthread_mutex_unlock(&g_sc_lock);
    } else {
      pthread_mutex_unlock(&g_sc_lock);
      /* 慢操作放锁外做，算完再进缓存 */
      if (ed2k_hash_file_parts(fl.v[i].path, hash, &size, &parts, &nparts) != 0) continue;
      pthread_mutex_lock(&g_sc_lock);
      sc_put(fl.v[i].path, (long)st.st_mtime, (long long)st.st_size, hash, parts, nparts);
      pthread_mutex_unlock(&g_sc_lock);
    }
    if (nn == ncap) {
      ncap = ncap ? ncap * 2 : 16;
      nf = xrealloc(nf, ncap * sizeof(okudp_file));
    }
    okudp_file *f = &nf[nn++];
    memset(f, 0, sizeof(*f));
    memcpy(f->key, hash, 16);
    f->path = xstrdup(fl.v[i].path);
    f->name = xstrdup(fl.v[i].rel);
    f->size = size;
    f->parts = parts;
    f->nparts = nparts;
  }
  file_list_free(&fl);
  /* 只在替换表的瞬间持锁，扫描/哈希全部在锁外完成 */
  pthread_mutex_lock(&s->lock);
  for (size_t i = 0; i < s->nfiles; i++) file_free(&s->files[i]);
  free(s->files);
  s->files = nf;
  s->nfiles = nn;
  s->cap = ncap;
  pthread_mutex_unlock(&s->lock);
}

/* BT 文件别名键：sha1("okudp-bt/1:"+infohash+0+rel)[:16] */
void okudp_share_add_bt_alias(okudp_share *s, const uint8_t infohash[20], const char *rel,
                              const char *path, uint64_t size) {
  if (!s || !infohash || !rel || !path) return;
  buf_t b; buf_init(&b);
  buf_addstr(&b, "okudp-bt/1:");
  buf_add(&b, infohash, 20);
  buf_addc(&b, 0);
  buf_addstr(&b, rel);
  uint8_t full[20];
  sha1_buf(b.p, b.len, full);
  buf_free(&b);
  uint8_t parts_hash[16];
  uint64_t sz = 0;
  uint8_t *parts = NULL;
  size_t nparts = 0;
  if (ed2k_hash_file_parts(path, parts_hash, &sz, &parts, &nparts) != 0) return;

  pthread_mutex_lock(&s->lock);
  for (size_t i = 0; i < s->nfiles; i++) {
    if (!memcmp(s->files[i].key, full, 16)) {
      free(s->files[i].path);
      s->files[i].path = xstrdup(path);
      free(s->files[i].name);
      s->files[i].name = xstrdup(rel);
      free(s->files[i].parts);
      s->files[i].parts = parts;
      s->files[i].nparts = nparts;
      s->files[i].size = sz ? sz : size;
      pthread_mutex_unlock(&s->lock);
      return;
    }
  }
  if (s->nfiles == s->cap) {
    s->cap = s->cap ? s->cap * 2 : 16;
    s->files = xrealloc(s->files, s->cap * sizeof(okudp_file));
  }
  okudp_file *f = &s->files[s->nfiles++];
  memcpy(f->key, full, 16);
  f->path = xstrdup(path);
  f->name = xstrdup(rel);
  f->size = sz ? sz : size;
  f->parts = parts;
  f->nparts = nparts;
  pthread_mutex_unlock(&s->lock);
}

/* ---------------- 会话 ---------------- */

static okudp_sess *sess_find(okudp_share *s, const struct sockaddr_in *addr, uint32_t sid) {
  for (int i = 0; i < OKUDP_MAX_SESS; i++) {
    okudp_sess *x = &s->sess[i];
    if (!x->used) continue;
    if (x->sid == sid && x->addr.sin_addr.s_addr == addr->sin_addr.s_addr &&
        x->addr.sin_port == addr->sin_port)
      return x;
  }
  return NULL;
}

static okudp_sess *sess_new(okudp_share *s, const struct sockaddr_in *addr, uint32_t sid) {
  for (int i = 0; i < OKUDP_MAX_SESS; i++) {
    if (!s->sess[i].used) {
      memset(&s->sess[i], 0, sizeof(s->sess[i]));
      s->sess[i].used = 1;
      s->sess[i].addr = *addr;
      s->sess[i].sid = sid;
      s->sess[i].rto = OKUDP_RTO;
      s->sess[i].req_total = -1;
      return &s->sess[i];
    }
  }
  /* 满了：回收最久未活动的 */
  int victim = 0;
  double oldest = s->sess[0].seen;
  for (int i = 1; i < OKUDP_MAX_SESS; i++)
    if (s->sess[i].seen < oldest) { oldest = s->sess[i].seen; victim = i; }
  okudp_sess *x = &s->sess[victim];
  if (x->fd >= 0) close(x->fd);
  free(x->parts); free(x->runs);
  for (size_t i = 0; i < x->nchunks; i++) free(x->chunk_runs[i]);
  free(x->chunk_runs); free(x->chunk_n);
  memset(x, 0, sizeof(*x));
  x->used = 1;
  x->addr = *addr;
  x->sid = sid;
  x->rto = OKUDP_RTO;
  x->last_kp = 0;
  x->stall_ts = 0;
  x->last_ack = now_mono();
  x->repunch_done = 0;
  x->req_total = -1;
  return x;
}

static void sess_close(okudp_share *s, okudp_sess *x, int logit) {
  if (!x || !x->used) return;
  if (logit) {
    double dt = now_mono() - x->t0;
    if (dt < 0.001) dt = 0.001;
    logmsg("OKUDP 传输结束: %s:%d %s，发包 %llu（重传 %llu），%.1fs，%.0f KB/s",
           inet_ntoa(x->addr.sin_addr), ntohs(x->addr.sin_port), x->name,
           (unsigned long long)x->pkts, (unsigned long long)x->retrans, dt,
           (double)x->pkts * OKUDP_BLOCK / 1024.0 / dt);
  }
  if (x->fd >= 0) close(x->fd);
  free(x->parts);
  free(x->runs);
  for (size_t i = 0; i < x->nchunks; i++) free(x->chunk_runs[i]);
  free(x->chunk_runs);
  free(x->chunk_n);
  memset(x, 0, sizeof(*x));
  x->fd = -1;
}

static void req_reset(okudp_sess *x) {
  for (size_t i = 0; i < x->nchunks; i++) free(x->chunk_runs[i]);
  free(x->chunk_runs);
  free(x->chunk_n);
  x->chunk_runs = NULL;
  x->chunk_n = NULL;
  x->nchunks = 0;
  x->req_total = -1;
}

/* ---------------- 数据发送 ---------------- */

static int sess_send_data(okudp_share *s, okudp_sess *x, uint32_t blk) {
  uint64_t off = (uint64_t)blk * OKUDP_BLOCK;
  if (off >= x->size) return 0;
  uint64_t want64 = x->size - off;
  size_t want = want64 < OKUDP_BLOCK ? (size_t)want64 : OKUDP_BLOCK;
  uint8_t data[OKUDP_BLOCK];
  ssize_t got = pread(x->fd, data, want, (off_t)off);
  if (got <= 0 || (size_t)got != want) return 0;
  okudp_send_pl(s, OKUDP_DATA, x->sid, blk, data, want, &x->addr);
  if (x->ninflight < OKUDP_WINDOW + 512) {
    x->inflight[x->ninflight].blk = blk;
    x->inflight[x->ninflight].ts = now_mono();
    x->ninflight++;
  }
  x->pkts++;
  return 1;
}

static void sess_pump(okudp_share *s, okudp_sess *x, double now) {
  int sent = 0;
  while (x->ninflight < OKUDP_WINDOW && sent < OKUDP_BURST) {
    while (x->run_i < x->nruns && x->cur >= x->runs[x->run_i].en) {
      x->run_i++;
      if (x->run_i < x->nruns) x->cur = x->runs[x->run_i].st;
    }
    if (x->run_i >= x->nruns) break;
    uint32_t blk = (uint32_t)x->cur;
    x->cur++;
    if (!sess_send_data(s, x, blk)) break;
    sent++;
  }
  if (x->ninflight == 0) return;
  int nretx = 0;
  size_t i = 0;
  while (i < x->ninflight && nretx < OKUDP_RETX_BURST) {
    if (now - x->inflight[i].ts >= x->rto) {
      uint32_t blk = x->inflight[i].blk;
      /* 单个块单独重发；时间戳靠 send_data 追加更新，这里手工刷新已有项 */
      uint64_t off = (uint64_t)blk * OKUDP_BLOCK;
      if (off < x->size) {
        uint64_t want64 = x->size - off;
        size_t want = want64 < OKUDP_BLOCK ? (size_t)want64 : OKUDP_BLOCK;
        uint8_t data[OKUDP_BLOCK];
        ssize_t got = pread(x->fd, data, want, (off_t)off);
        if (got > 0 && (size_t)got == want) {
          okudp_send_pl(s, OKUDP_DATA, x->sid, blk, data, want, &x->addr);
          x->inflight[i].ts = now;
          x->retrans++;
          nretx++;
        }
      } else {
        x->inflight[i].ts = now;
        nretx++;
      }
    }
    i++;
  }
}

static void inflight_drop_below(okudp_sess *x, uint32_t base) {
  size_t w = 0;
  for (size_t i = 0; i < x->ninflight; i++) {
    if (x->inflight[i].blk < base) continue;
    x->inflight[w++] = x->inflight[i];
  }
  x->ninflight = w;
}

static void inflight_drop_blk(okudp_sess *x, uint32_t blk) {
  size_t w = 0;
  for (size_t i = 0; i < x->ninflight; i++) {
    if (x->inflight[i].blk == blk) continue;
    x->inflight[w++] = x->inflight[i];
  }
  x->ninflight = w;
}

/* ---------------- 入站 ---------------- */

static okudp_file *file_by_key(okudp_share *s, const uint8_t key[16]) {
  for (size_t i = 0; i < s->nfiles; i++)
    if (!memcmp(s->files[i].key, key, 16)) return &s->files[i];
  return NULL;
}

static void on_hello(okudp_share *s, const uint8_t *pl, size_t plen,
                     const struct sockaddr_in *from, uint32_t sid) {
  if (plen < 16) return;
  okudp_file *f = file_by_key(s, pl);
  if (!f) {
    okudp_send_pl(s, OKUDP_ERROR, sid, 0, "文件未共享", strlen("文件未共享"), from);
    return;
  }
  int fd = open(f->path, O_RDONLY);
  if (fd < 0) {
    char msg[256];
    snprintf(msg, sizeof(msg), "打开失败: %s", strerror(errno));
    okudp_send_pl(s, OKUDP_ERROR, sid, 0, msg, strlen(msg), from);
    return;
  }
  okudp_sess *old = sess_find(s, from, sid);
  if (old) sess_close(s, old, 0);

  okudp_sess *x = sess_new(s, from, sid);
  x->fd = fd;
  x->size = f->size;
  x->nparts = f->nparts;
  x->parts = NULL;
  if (f->nparts) {
    x->parts = xmalloc(f->nparts * 16);
    memcpy(x->parts, f->parts, f->nparts * 16);
  }
  snprintf(x->name, sizeof(x->name), "%s", f->name ? f->name : "");
  x->seen = now_mono();
  x->t0 = x->seen;
  logmsg("OKUDP 客户端接入: %s:%d 文件 %s (%llu 字节)", inet_ntoa(from->sin_addr),
         ntohs(from->sin_port), x->name, (unsigned long long)x->size);

  /* HELLO_ACK: <QIHI> size, block, namelen, nparts + name */
  buf_t pl2; buf_init(&pl2);
  /* 负载布局 <QIH I>：size(8) block(4) namelen(u16) nparts(4) + name，共 18 字节 */
  uint8_t head[18];
  wr64le(head, x->size);
  wr32le(head + 8, OKUDP_BLOCK);
  uint16_t nl = (uint16_t)strlen(x->name);
  head[12] = (uint8_t)(nl & 0xff);
  head[13] = (uint8_t)(nl >> 8);
  wr32le(head + 14, (uint32_t)x->nparts);
  buf_add(&pl2, head, 18);
  buf_add(&pl2, x->name, nl);
  okudp_send_pl(s, OKUDP_HELLO_ACK, sid, 0, pl2.p, pl2.len, from);
  buf_free(&pl2);
}

static void on_hash_req(okudp_share *s, okudp_sess *x, uint32_t seq,
                        const struct sockaddr_in *from) {
  size_t nchunk = (x->nparts + OKUDP_HASH_CHUNK - 1) / OKUDP_HASH_CHUNK;
  if (s->verbose)
    logmsg("OKUDP HASH_REQ seq=%u 会话 %s:%d 分片 %zu 组 %zu", seq,
           inet_ntoa(from->sin_addr), ntohs(from->sin_port), x->nparts, nchunk);
  if (seq >= nchunk) return;
  size_t st = (size_t)seq * OKUDP_HASH_CHUNK;
  size_t cnt = x->nparts - st > OKUDP_HASH_CHUNK ? OKUDP_HASH_CHUNK : x->nparts - st;
  okudp_send_pl(s, OKUDP_HASH_DATA, x->sid, seq, x->parts + st * 16, cnt * 16, from);
}

static void on_req(okudp_share *s, okudp_sess *x, const uint8_t *pl, size_t plen) {
  if (plen < 8) return;
  uint32_t total = rd32le(pl);
  uint16_t cidx = (uint16_t)(pl[4] | (pl[5] << 8));
  uint16_t nrun = (uint16_t)(pl[6] | (pl[7] << 8));
  if (total == 0 || total > 65535) return;
  uint64_t nblocks = (x->size + OKUDP_BLOCK - 1) / OKUDP_BLOCK;
  urun tmp[OKUDP_REQ_CHUNK];
  size_t ntmp = 0;
  size_t off = 8;
  for (uint16_t i = 0; i < nrun && off + 8 <= plen; i++) {
    uint32_t st = rd32le(pl + off);
    uint32_t cnt = rd32le(pl + off + 4);
    off += 8;
    uint64_t en = (uint64_t)st + cnt;
    if (en > nblocks) en = nblocks;
    if ((uint64_t)st < en && ntmp < OKUDP_REQ_CHUNK) {
      tmp[ntmp].st = st;
      tmp[ntmp].en = (uint32_t)en;
      ntmp++;
    }
  }
  size_t need = (total + OKUDP_REQ_CHUNK - 1) / OKUDP_REQ_CHUNK;
  if (need > 4096) need = 4096;
  if ((long)total != x->req_total || x->nchunks != need) {
    /* 新计划：重置 */
    req_reset(x);
    x->nchunks = need;
    x->chunk_runs = xcalloc(need, sizeof(urun *));
    x->chunk_n = xcalloc(need, sizeof(size_t));
    x->req_total = (long)total;
  }
  if (cidx >= x->nchunks) return;
  if (x->chunk_runs[cidx]) return;
  x->chunk_runs[cidx] = xcalloc(OKUDP_REQ_CHUNK, sizeof(urun));
  memcpy(x->chunk_runs[cidx], tmp, ntmp * sizeof(urun));
  x->chunk_n[cidx] = ntmp;

  size_t have = 0;
  for (size_t i = 0; i < x->nchunks; i++) if (x->chunk_runs[i]) have++;
  if (have < x->nchunks) return;

  size_t totalruns = 0;
  for (size_t i = 0; i < x->nchunks; i++) totalruns += x->chunk_n[i];
  free(x->runs);
  x->runs = xcalloc(totalruns ? totalruns : 1, sizeof(urun));
  x->nruns = 0;
  for (size_t i = 0; i < x->nchunks; i++)
    for (size_t j = 0; j < x->chunk_n[i]; j++)
      x->runs[x->nruns++] = x->chunk_runs[i][j];
  /* 区间按起点排序（插入排序，量小） */
  for (size_t i = 1; i < x->nruns; i++) {
    urun k = x->runs[i];
    size_t j = i;
    while (j > 0 && x->runs[j - 1].st > k.st) { x->runs[j] = x->runs[j - 1]; j--; }
    x->runs[j] = k;
  }
  x->run_i = 0;
  x->cur = x->nruns ? x->runs[0].st : 0;
  x->ninflight = 0;
  req_reset(x);
}

static void on_ack(okudp_sess *x, uint32_t seq, const uint8_t *pl, size_t plen) {
  x->last_ack = now_mono();
  x->repunch_done = 0;
  inflight_drop_below(x, seq);
  if (plen >= OKUDP_ACK_BYTES) {
    for (int i = 0; i < OKUDP_ACK_BITS; i++) {
      if (pl[i / 8] & (1u << (i % 8))) inflight_drop_blk(x, seq + (uint32_t)i);
    }
  }
}

/* ---------------- 打洞（STUN + BEP15 tracker） ---------------- */

static void punch_probe(okudp_share *s, const struct sockaddr_in *to) {
  okudp_send_pl(s, OKUDP_PUNCH, 0, 0, NULL, 0, to);
}

static void punch_targets_add_locked(okudp_share *s, const struct sockaddr_in *a, int pri);

static void punch_targets_add(okudp_share *s, const struct sockaddr_in *a, int pri) {
  if (s->has_mapped && a->sin_addr.s_addr == s->mapped.sin_addr.s_addr &&
      a->sin_port == s->mapped.sin_port)
    return;
  double now = now_mono();
  for (int i = 0; i < s->ntargets; i++)
    if (s->targets[i].a.sin_addr.s_addr == a->sin_addr.s_addr &&
        s->targets[i].a.sin_port == a->sin_port) {
      s->targets[i].exp = now + 180.0;
      if (pri < s->targets[i].pri) s->targets[i].pri = pri;
      return;
    }
  if (s->ntargets == 32) {
    for (int i = 0; i < 31; i++) s->targets[i] = s->targets[i + 1];
    s->ntargets = 31;
  }
  s->targets[s->ntargets].a = *a;
  s->targets[s->ntargets].exp = now + 60.0;
  s->targets[s->ntargets].pri = pri;
  s->targets[s->ntargets].okudp = 0;
  s->targets[s->ntargets].probe_at = now + 3.0;
  s->ntargets++;
  for (int k = 0; k < 3; k++) punch_probe(s, a);
}

/* 收到某地址的 OKUDP 报文 → 确认它是 OKUDP 节点，才允许高频打洞 */
static void punch_target_mark_ok(okudp_share *s, const struct sockaddr_in *a) {
  for (int i = 0; i < s->ntargets; i++)
    if (s->targets[i].a.sin_addr.s_addr == a->sin_addr.s_addr &&
        s->targets[i].a.sin_port == a->sin_port) {
      s->targets[i].okudp = 1;
      return;
    }
  punch_targets_add(s, a, 3);
  for (int i = 0; i < s->ntargets; i++)
    if (s->targets[i].a.sin_addr.s_addr == a->sin_addr.s_addr &&
        s->targets[i].a.sin_port == a->sin_port)
      s->targets[i].okudp = 1;
}

static void punch_targets_add_locked(okudp_share *s, const struct sockaddr_in *a, int pri) {
  if (s->has_mapped && a->sin_addr.s_addr == s->mapped.sin_addr.s_addr &&
      a->sin_port == s->mapped.sin_port)
    return;
  double now = now_mono();
  for (int i = 0; i < s->ntargets; i++)
    if (s->targets[i].a.sin_addr.s_addr == a->sin_addr.s_addr &&
        s->targets[i].a.sin_port == a->sin_port) { s->targets[i].exp = now + 180.0; return; }
  if (s->ntargets == 32) {
    for (int i = 0; i < 31; i++) s->targets[i] = s->targets[i + 1];
    s->ntargets = 31;
  }
  s->targets[s->ntargets].a = *a;
  s->targets[s->ntargets].exp = now + 60.0;
  s->targets[s->ntargets].okudp = 0;
  s->targets[s->ntargets].probe_at = now + 3.0;
  s->ntargets++;
  for (int k = 0; k < 3; k++) punch_probe(s, a);
}

static void stun_send(okudp_share *s) {
  if (s->nstun == 0) return;
  if (s->nstun_idx >= s->nstun) { s->nstun_idx = 0; return; }
  rand_bytes(s->stun_tid, 12);
  s->have_tid = 1;
  s->stun_deadline = now_mono() + 1.5;
  uint8_t pkt[20];
  pkt[0] = 0x00; pkt[1] = 0x01; pkt[2] = 0x00; pkt[3] = 0x00;
  pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42;
  memcpy(pkt + 8, s->stun_tid, 12);
  if (s->verbose) logmsg("OKUDP STUN 请求 → %s:%d", inet_ntoa(s->stuns[s->nstun_idx].sin_addr),
                         ntohs(s->stuns[s->nstun_idx].sin_port));
  udp_send(s, pkt, sizeof(pkt), &s->stuns[s->nstun_idx]);
}

static int stun_parse(const uint8_t *d, size_t n, struct sockaddr_in *out) {
  if (n < 20 || d[0] != 0x01 || d[1] != 0x01) return -1;
  size_t alen = (size_t)((d[2] << 8) | d[3]);
  size_t off = 20, end = 20 + alen;
  if (end > n) end = n;
  while (off + 4 <= end) {
    uint16_t t = (uint16_t)((d[off] << 8) | d[off + 1]);
    uint16_t l = (uint16_t)((d[off + 2] << 8) | d[off + 3]);
    if (l >= 8 && (t == 0x0001 || t == 0x0020)) {
      const uint8_t *v = d + off + 4;
      uint16_t port = (uint16_t)((v[2] << 8) | v[3]);
      uint8_t ip[4];
      memcpy(ip, v + 4, 4);
      if (t == 0x0020) {
        port ^= 0x2112;
        uint32_t x = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | ip[3];
        x ^= OKUDP_STUN_MAGIC;
        wr32le(ip, 0);
        ip[0] = (uint8_t)(x >> 24); ip[1] = (uint8_t)(x >> 16); ip[2] = (uint8_t)(x >> 8); ip[3] = (uint8_t)x;
      }
      memset(out, 0, sizeof(*out));
      out->sin_family = AF_INET;
      out->sin_port = htons(port);
      memcpy(&out->sin_addr.s_addr, ip, 4);
      return 0;
    }
    off += 4 + ((l + 3u) & ~3u);
  }
  return -1;
}

static void pend_send(okudp_share *s, okudp_pend *p) {
  buf_t b; buf_init(&b);
  if (p->kind == 0) {
    uint8_t q[16];
    wr64be(q, 0x41727101980ull);
    q[8] = 0; q[9] = 0; q[10] = 0; q[11] = 0;
    q[12] = (uint8_t)(p->tid >> 24); q[13] = (uint8_t)(p->tid >> 16);
    q[14] = (uint8_t)(p->tid >> 8); q[15] = (uint8_t)p->tid;
    udp_send(s, q, sizeof(q), &p->addr);
  } else {
    uint8_t a[98];
    wr64be(a, p->cid);
    wr32be(a + 8, 1);
    a[12] = (uint8_t)(p->tid >> 24); a[13] = (uint8_t)(p->tid >> 16);
    a[14] = (uint8_t)(p->tid >> 8); a[15] = (uint8_t)p->tid;
    memcpy(a + 16, p->ih, 20);
    memcpy(a + 36, s->peer_id, 20);
    wr64be(a + 56, 0);                    /* downloaded */
    wr64be(a + 64, 1);                    /* left */
    wr64be(a + 72, 0);                    /* uploaded */
    wr32be(a + 80, (uint32_t)p->event);
    wr32be(a + 84, 0);                    /* ip */
    wr32be(a + 88, s->key);
    wr32be(a + 92, 0xFFFFFFFFu);          /* num_want = -1 */
    a[96] = (uint8_t)(p->port >> 8);
    a[97] = (uint8_t)(p->port & 0xff);
    udp_send(s, a, sizeof(a), &p->addr);
  }
  buf_free(&b);
}

static okudp_pend *pend_new(okudp_share *s, int kind, const struct sockaddr_in *addr) {
  for (int i = 0; i < 32; i++) {
    if (s->pend[i].used) continue;
    okudp_pend *p = &s->pend[i];
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->kind = kind;
    p->addr = *addr;
    p->sent = now_mono();
    do { p->tid = rand32(); } while (p->tid == 0);
    return p;
  }
  return NULL;
}

static void after_mapped(okudp_share *s) {
  if (!s->cycle_mapped_ok || s->ntr == 0) return;
  for (int i = 0; i < s->ntr; i++) {
    okudp_pend *p = pend_new(s, 0, &s->trs[i]);
    if (p) pend_send(s, p);
  }
}

static void punch_tick(okudp_share *s) {
  double now = now_mono();
  if (s->have_tid && now > s->stun_deadline) {
    s->have_tid = 0;
    s->nstun_idx++;
    if (s->nstun_idx < s->nstun) stun_send(s);
    else { s->nstun_idx = 0; }
  }
  for (int i = 0; i < 32; i++) {
    okudp_pend *p = &s->pend[i];
    if (!p->used) continue;
    if (now - p->sent <= 3.0) continue;
    if (p->attempts < 2) { p->attempts++; p->sent = now; pend_send(s, p); }
    else p->used = 0;
  }
  int busy = s->have_tid;
  for (int i = 0; i < 32; i++) if (s->pend[i].used) busy = 1;
  /* 没有活动会话时，即使有残留 pend 也要按周期刷新映射并重新宣告（防 pend 卡住导致不再通告） */
  int live = 0;
  for (int i = 0; i < OKUDP_MAX_SESS; i++) if (s->sess[i].used) live = 1;
  if (!live) busy = 0;   /* 无活动会话时不让残留 pend 挡住周期 STUN 刷新与通告 */
  if (!busy && now >= s->stun_next && (!s->nstun || !s->ntr || !s->nfiles)) {
    static double diag_next = 0;
    if (now >= diag_next) {
      diag_next = now + 10.0;
      logmsg("OKUDP 打洞未启动原因: punch=%d stun服务器=%d tracker=%d 文件=%zu busy=%d",
             s->punch_enabled, s->nstun, s->ntr, s->nfiles, busy);
    }
  }
  if (!busy && now >= s->stun_next && s->nstun && s->ntr && s->nfiles) {
    s->stun_next = now + OKUDP_PUNCH_INTERVAL;
    if (s->has_rv && now >= s->rv_next) s->rv_next = now + OKUDP_RV_INTERVAL;
    if (s->verbose) logmsg("OKUDP 周期刷新: STUN 探测 → tracker 通告");
    s->nstun_idx = 0;
    s->cycle_mapped_ok = 0;
    stun_send(s);
  }
  /* 先清过期，再按优先级探测：tracker 源（pri=0）优先，其次 KAD、DHT */
  for (int i = 0; i < s->ntargets;) {
    if (s->targets[i].exp < now) {
      for (int j = i; j < s->ntargets - 1; j++) s->targets[j] = s->targets[j + 1];
      s->ntargets--;
      continue;
    }
    i++;
  }
  if (now >= s->probe_next) {
    s->probe_next = now + 0.5;
    /* 只有确认过是 OKUDP 节点的才高频打洞；其余只做低频能力探测，不盲目打 */
    for (int pass = 0; pass <= 3; pass++)
      for (int i = 0; i < s->ntargets; i++) {
        int pri = s->targets[i].pri > 3 ? 3 : s->targets[i].pri;
        if (pri != pass) continue;
        if (s->targets[i].okudp) {
          punch_probe(s, &s->targets[i].a);
        } else if (now >= s->targets[i].probe_at) {
          punch_probe(s, &s->targets[i].a);
          s->targets[i].probe_at = now + 3.0;
        }
      }
  }
}

static void punch_on_datagram(okudp_share *s, const uint8_t *d, size_t n) {
  if (n >= 20 && d[0] == 0x01 && d[1] == 0x01) {
    if (s->have_tid && !memcmp(d + 8, s->stun_tid, 12)) {
      struct sockaddr_in m;
      if (stun_parse(d, n, &m) == 0) {
        s->mapped = m;
        s->has_mapped = 1;
        s->cycle_mapped_ok = 1;
        /* 映射端口==本地端口 → 1:1 NAT，客户端可直接连进来，不需要“谁要” */
        s->direct_public = (ntohs(m.sin_port) == (unsigned short)s->port);
        s->have_tid = 0;
        vlog("OKUDP STUN 映射: %s:%d", inet_ntoa(m.sin_addr), ntohs(m.sin_port));
        after_mapped(s);
      }
    }
    return;
  }
  if (n < 8) return;
  uint32_t act = rd32be(d), tid = rd32be(d + 4);
  okudp_pend *p = NULL;
  for (int i = 0; i < 32; i++)
    if (s->pend[i].used && s->pend[i].tid == tid) { p = &s->pend[i]; break; }
  if (!p) return;
  if (act == 3) { p->used = 0; return; }
  if (act == 0 && p->kind == 0 && n >= 16) {
    if (s->verbose) logmsg("OKUDP tracker 通告已登记");
    uint64_t cid = 0;
    for (int i = 0; i < 8; i++) cid = (cid << 8) | d[8 + i];
    struct sockaddr_in taddr = p->addr;
    p->used = 0;
    /* 对每个共享文件发 announce（调用方 okudp_handle 已持 s->lock，这里不能再加锁，否则自锁死） */
    size_t nf = s->nfiles;
    uint8_t keys[32][16];
    size_t take = nf < 32 ? nf : 32;
    for (size_t i = 0; i < take; i++) memcpy(keys[i], s->files[i].key, 16);
    /* 端口字段必须是 STUN 实测到的公网映射端口；没有映射就不通告，避免通报不可达端口 */
    if (!s->has_mapped) return;
    for (size_t i = 0; i < take; i++) {
      okudp_pend *a = pend_new(s, 1, &taddr);
      if (!a) break;
      a->cid = cid;
      buf_t b; buf_init(&b);
      buf_addstr(&b, "okudp/1:");
      buf_add(&b, keys[i], 16);
      sha1_buf(b.p, b.len, a->ih);
      buf_free(&b);
      a->event = s->announced_once ? 0 : 2;   /* 只有首个周期用 started，之后用 none，避免 tracker 反复当新会话 */
      s->announced_once = 1;
      a->port = ntohs(s->mapped.sin_port);
      pend_send(s, a);
    }
    return;
  }
  if (act == 1 && p->kind == 1 && n >= 20) {
    p->used = 0;
    const uint8_t *body = d + 20;
    size_t blen = n - 20;
    size_t np = 0;
    for (size_t i = 0; i + 6 <= blen; i += 6) {
      struct sockaddr_in peer;
      memset(&peer, 0, sizeof(peer));
      peer.sin_family = AF_INET;
      memcpy(&peer.sin_addr.s_addr, body + i, 4);
      peer.sin_port = htons((uint16_t)((body[i + 4] << 8) | body[i + 5]));
      if (!peer.sin_port || !peer.sin_addr.s_addr) continue;
      punch_targets_add(s, &peer, 0);
      if (++np >= 8) break;
    }
    s->tr_peers = (int)np;
    if (np) logmsg("tracker 监视: 应答给出 %zu 个对端（优先打洞）", np);
  }
}

/* ---------------- 信令 ---------------- */

static void rv_register(okudp_share *s) {
  /* 调用方 okudp_thread 维护段已持 s->lock，此处再加锁会自锁死 */
  size_t nf = s->nfiles;
  uint8_t keys[64][16];
  size_t take = nf < 64 ? nf : 64;
  for (size_t i = 0; i < take; i++) memcpy(keys[i], s->files[i].key, 16);
  int n = 0;
  for (size_t i = 0; i < take; i++) {
    buf_t b; buf_init(&b);
    buf_addstr(&b, OKR_MAGIC);
    buf_addc(&b, OKR_REGISTER);
    buf_add(&b, keys[i], 16);
    udp_send(s, b.p, b.len, &s->rv);
    buf_free(&b);
    n++;
  }
  s->rv_next = now_mono() + (n ? OKUDP_RV_INTERVAL : 3.0);
  if (n && !s->rv_logged) {
    s->rv_logged = 1;
    logmsg("OKUDP 打洞信令已注册: %s:%d（%d 个文件）", inet_ntoa(s->rv.sin_addr),
           ntohs(s->rv.sin_port), n);
  }
}

/* ---------------- 主循环 ---------------- */

static void okudp_handle(okudp_share *s, const uint8_t *data, size_t n,
                         const struct sockaddr_in *from) {
  if (n >= 4 && !memcmp(data, OKR_MAGIC, 4)) {
    if (n >= 5 && data[4] == OKR_PUNCH) {
      struct sockaddr_in target;
      if (okr_parse_addr(data + 5, n - 5, &target) == 0) {
        punch_target_mark_ok(s, &target);
        for (int i = 0; i < 3; i++) punch_probe(s, &target);
      }
    }
    return;
  }
  if (n >= 4 && (data[0] == 0x01 || (n >= 20 && data[4] == 0x21))) {
    punch_on_datagram(s, data, n);
    return;
  }
  if (n >= 4 && data[0] == 0x00 && n >= 20) { punch_on_datagram(s, data, n); return; }
  if (n < 13 || memcmp(data, OKUDP_MAGIC, 4)) {
    /* 非 OKUDP：可能是 tracker/STUN 应答 */
    punch_on_datagram(s, data, n);
    return;
  }
  uint8_t typ = data[4];
  /* 确认对端是 OKUDP 节点：此后对该地址才转为高频打洞 */
  punch_target_mark_ok(s, from);
  uint32_t sid = rd32le(data + 5);
  uint32_t seq = rd32le(data + 9);
  const uint8_t *pl = data + 13;
  size_t plen = n - 13;

  if (typ == OKUDP_HELLO) { on_hello(s, pl, plen, from, sid); return; }

  okudp_sess *x = sess_find(s, from, sid);
  if (!x) {
    /* 打洞探针等无会话报文 */
    punch_on_datagram(s, data, n);
    return;
  }
  x->seen = now_mono();
  if (typ == OKUDP_HASH_REQ) on_hash_req(s, x, seq, from);
  else if (typ == OKUDP_REQ) on_req(s, x, pl, plen);
  else if (typ == OKUDP_ACK) on_ack(x, seq, pl, plen);
  else if (typ == OKUDP_DONE) sess_close(s, x, 1);
}

static void *okudp_thread(void *arg) {
  okudp_share *s = arg;
  uint8_t buf[65536];
  while (!s->stop) {
    struct timeval tv = {0, 5000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(s->fd, &rf);
    int rc = select(s->fd + 1, &rf, NULL, NULL, &tv);
    if (rc > 0 && FD_ISSET(s->fd, &rf)) {
      for (int k = 0; k < 64; k++) {
        struct sockaddr_in from;
        socklen_t sl = sizeof(from);
        ssize_t r = recvfrom(s->fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &sl);
        if (r <= 0) break;
        pthread_mutex_lock(&s->lock);
        okudp_handle(s, buf, (size_t)r, &from);
        pthread_mutex_unlock(&s->lock);
      }
    }
    double now = now_mono();
    pthread_mutex_lock(&s->lock);
    for (int i = 0; i < OKUDP_MAX_SESS; i++) {
      okudp_sess *x = &s->sess[i];
      if (!x->used) continue;
      double idle = now - x->seen;
      if (idle > OKUDP_SESS_TIMEOUT) { sess_close(s, x, 0); continue; }
      /* 保活：4 秒无上行发一个打洞探针，维持 NAT 映射（参考 okrp 的空闲 ping） */
      if (idle > 4.0 && now - x->last_kp >= 4.0) {
        punch_probe(s, &x->addr);
        x->last_kp = now;
      }
      /* 15 秒无上行：判链路卡顿，连发 3 次重打洞（参考 okrp 的判死重连） */
      if (idle > 15.0 && !x->repunch_done) {
        for (int k = 0; k < 3; k++) punch_probe(s, &x->addr);
        x->repunch_done = 1;
        if (s->verbose)
          logmsg("OKUDP 会话 %s:%d 静默 %d 秒，重打洞 3 次", inet_ntoa(x->addr.sin_addr),
                 ntohs(x->addr.sin_port), (int)idle);
      }
      if (idle < 4.0) x->repunch_done = 0;
      /* 窗口卡死恢复：窗口满且 3 秒无 ACK，回退到最早未确认块；10 秒冷却避免反复重来 */
      if (x->ninflight >= OKUDP_WINDOW && now - x->last_ack > 3.0 &&
          now - x->stall_ts > 10.0) {
        uint32_t oldest = x->inflight[0].blk;
        for (size_t k = 1; k < x->ninflight; k++)
          if (x->inflight[k].blk < oldest) oldest = x->inflight[k].blk;
        x->ninflight = 0;
        x->cur = oldest;
        x->stall_ts = now;
        if (x->rto < 2.0) x->rto *= 2.0;
        if (s->verbose)
          logmsg("OKUDP 会话 %s:%d 窗口卡死，回退到块 %u（rto %.1fs）",
                 inet_ntoa(x->addr.sin_addr), ntohs(x->addr.sin_port), oldest, x->rto);
      }
      if (x->nruns) sess_pump(s, x, now);
    }
    if (s->punch_enabled) punch_tick(s);
    if (s->has_rv && now >= s->rv_next) rv_register(s);
    pthread_mutex_unlock(&s->lock);
  }
  return NULL;
}

/* ---------------- 生命周期 ---------------- */

static int parse_endpoints(const char *spec, const char *def, struct sockaddr_in *out, int max) {
  char *copy = xstrdup(spec && *spec ? spec : def);
  int n = 0;
  char *rest = copy, *tok;
  while ((tok = strsep(&rest, ",")) != NULL && n < max) {
    char *t = tok;
    while (*t == ' ') t++;
    size_t tl = strlen(t);
    while (tl && t[tl - 1] == ' ') t[--tl] = 0;
    if (!tl) continue;
    const char *p = t;
    if (!strncmp(p, "udp://", 6)) p += 6;
    char host[256];
    int port = 6969;
    const char *slash = strchr(p, '/');
    size_t hl = slash ? (size_t)(slash - p) : strlen(p);
    if (hl >= sizeof(host)) continue;
    memcpy(host, p, hl);
    host[hl] = 0;
    char *colon = strrchr(host, ':');
    if (colon) { *colon = 0; port = atoi(colon + 1); }
    struct hostent *he = gethostbyname(host);
    if (!he || !he->h_addr_list[0]) continue;
    memset(&out[n], 0, sizeof(out[n]));
    out[n].sin_family = AF_INET;
    out[n].sin_port = htons((uint16_t)port);
    memcpy(&out[n].sin_addr.s_addr, he->h_addr_list[0], 4);
    n++;
  }
  free(copy);
  return n;
}

okudp_share *okudp_share_start(const char *share_dir, int port,
                               const char *rendezvous, const char *trackers,
                               int punch, int verbose) {
  okudp_share *s = xcalloc(1, sizeof(*s));
  s->share_dir = xstrdup(share_dir);
  s->verbose = verbose;
  pthread_mutex_init(&s->lock, NULL);
  for (int i = 0; i < OKUDP_MAX_SESS; i++) s->sess[i].fd = -1;
  s->fd = udp_bind(NULL, port);
  if (s->fd < 0) { pthread_mutex_destroy(&s->lock); free(s->share_dir); free(s); return NULL; }
  set_nonblock(s->fd);
  struct sockaddr_in self;
  socklen_t sl = sizeof(self);
  if (getsockname(s->fd, (struct sockaddr *)&self, &sl) == 0) s->port = ntohs(self.sin_port);
  else s->port = port;

  okudp_scan(s);

  if (rendezvous && *rendezvous) {
    char host[256];
    int rp = 0;
    if (parse_hostport(rendezvous, host, sizeof(host), &rp) == 0) {
      struct hostent *he = gethostbyname(host);
      if (he && he->h_addr_list[0]) {
        memset(&s->rv, 0, sizeof(s->rv));
        s->rv.sin_family = AF_INET;
        s->rv.sin_port = htons((uint16_t)rp);
        memcpy(&s->rv.sin_addr.s_addr, he->h_addr_list[0], 4);
        s->has_rv = 1;
      }
    }
  }

  s->punch_enabled = punch;
  if (punch && !(trackers && !strcasecmp(trackers, "off"))) {
    s->ntr = parse_endpoints(trackers,
                             "udp://tracker.opentrackr.org:1337/announce,"
                             "udp://tracker.torrent.eu.org:451/announce",
                             s->trs, 8);
    s->nstun = parse_endpoints("stun.cloudflare.com:3478,stun.l.google.com:19302",
                               "", s->stuns, 8);
  }
  memcpy(s->peer_id, "-OKUD1-", 8);
  rand_bytes(s->peer_id + 8, 12);
  s->key = rand32();
  s->rv_next = now_mono() + (s->has_rv ? 0.0 : 1e9);
  s->stun_next = now_mono();   /* 打洞/宣告计时器：启动即做一次 STUN 刷新 */

  pthread_create(&s->th, NULL, okudp_thread, s);
  logmsg("OKUDP 共享已启动: UDP %d，文件 %zu 个，信令 %s，打洞 %s，stun=%d tracker=%d",
         s->port, s->nfiles, s->has_rv ? "已配置" : "未配置",
         s->punch_enabled ? "启用" : "关闭", s->nstun, s->ntr);
  return s;
}

int okudp_share_file_count(okudp_share *s) {
  if (!s) return 0;
  pthread_mutex_lock(&s->lock);
  int n = (int)s->nfiles;
  pthread_mutex_unlock(&s->lock);
  return n;
}


void okudp_share_add_target(okudp_share *s, unsigned ip_host, unsigned short port, int pri) {
  if (!s || !ip_host || !port) return;
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = ip_host;      /* 已是网络序 */
  a.sin_port = htons(port);
  pthread_mutex_lock(&s->lock);
  for (int i = 0; i < s->ntargets; i++)
    if (s->targets[i].a.sin_addr.s_addr == a.sin_addr.s_addr &&
        s->targets[i].a.sin_port == a.sin_port) { pthread_mutex_unlock(&s->lock); return; }
  if (s->ntargets < 32) punch_targets_add_locked(s, &a, pri);
  pthread_mutex_unlock(&s->lock);
}

void okudp_share_refresh(okudp_share *s) {
  if (!s) return;
  okudp_scan(s);
}

void okudp_share_close(okudp_share *s) {
  if (!s) return;
  s->stop = 1;
  /* 线程可能卡在阻塞调用里，join 无限等会把 systemd 停机拖成 deactivating */
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += 3;
  if (pthread_timedjoin_np(s->th, NULL, &ts) != 0) {
    pthread_detach(s->th);
    logmsg("OKUDP 线程未在 3 秒内退出，已分离，进程继续退出");
    return;
  }
  for (int i = 0; i < OKUDP_MAX_SESS; i++) if (s->sess[i].used) sess_close(s, &s->sess[i], 0);
  if (s->fd >= 0) close(s->fd);
  for (size_t i = 0; i < s->nfiles; i++) file_free(&s->files[i]);
  free(s->files);
  pthread_mutex_destroy(&s->lock);
  free(s->share_dir);
  free(s);
}

/* ---------------- 打洞信令服务 ---------------- */

struct okudp_rv {
  int fd;
  int port;
  int ttl;
  int verbose;
  int stop;
  struct reg_entry {
    uint8_t hash[16];
    struct sockaddr_in addr;
    double exp;
  } regs[512];
  size_t nregs;
};

static void rv_handle(okudp_rv *rv, const uint8_t *data, size_t n,
                      const struct sockaddr_in *from, double now) {
  if (n < 5 || memcmp(data, OKR_MAGIC, 4)) return;
  uint8_t typ = data[4];
  struct sockaddr_in addr = *from;
  size_t w = 0;
  for (size_t i = 0; i < rv->nregs; i++)
    if (rv->regs[i].exp >= now) rv->regs[w++] = rv->regs[i];
  rv->nregs = w;

  if (typ == OKR_REGISTER && n >= 21) {
    for (size_t i = 0; i < rv->nregs; i++) {
      if (!memcmp(rv->regs[i].hash, data + 5, 16) &&
          rv->regs[i].addr.sin_addr.s_addr == addr.sin_addr.s_addr &&
          rv->regs[i].addr.sin_port == addr.sin_port) {
        rv->regs[i].exp = now + rv->ttl;
        return;
      }
    }
    if (rv->nregs == 512) { memmove(&rv->regs[0], &rv->regs[1], 511 * sizeof(rv->regs[0])); rv->nregs = 511; }
    struct reg_entry *e = &rv->regs[rv->nregs++];
    memcpy(e->hash, data + 5, 16);
    e->addr = addr;
    e->exp = now + rv->ttl;
    if (rv->verbose)
      logmsg("信令注册: %s:%d %02X%02X...", inet_ntoa(addr.sin_addr), ntohs(addr.sin_port),
             e->hash[0], e->hash[1]);
    return;
  }
  if (typ == OKR_LOOKUP && n >= 21) {
    struct sockaddr_in peers[4];
    size_t np = 0;
    for (size_t i = 0; i < rv->nregs && np < 4; i++) {
      if (!memcmp(rv->regs[i].hash, data + 5, 16)) peers[np++] = rv->regs[i].addr;
    }
    buf_t rep; buf_init(&rep);
    buf_addstr(&rep, OKR_MAGIC);
    buf_addc(&rep, OKR_PEER);
    buf_add(&rep, data + 5, 16);
    buf_addc(&rep, (char)np);
    for (size_t i = 0; i < np; i++) okr_pack_addr(&rep, &peers[i]);
    sendto(rv->fd, rep.p, rep.len, 0, (const struct sockaddr *)&addr, sizeof(addr));
    buf_free(&rep);
    buf_t trig; buf_init(&trig);
    buf_addstr(&trig, OKR_MAGIC);
    buf_addc(&trig, OKR_PUNCH);
    okr_pack_addr(&trig, &addr);
    for (size_t i = 0; i < np; i++)
      for (int k = 0; k < 8; k++)
        sendto(rv->fd, trig.p, trig.len, 0, (const struct sockaddr *)&peers[i], sizeof(peers[i]));
    buf_free(&trig);
    if (rv->verbose)
      logmsg("信令查寻: %s:%d → %zu 个候选", inet_ntoa(addr.sin_addr), ntohs(addr.sin_port), np);
    return;
  }
  if (typ == 0) {
    uint8_t rep[5];
    memcpy(rep, OKR_MAGIC, 4);
    rep[4] = 1;
    sendto(rv->fd, rep, sizeof(rep), 0, (const struct sockaddr *)&addr, sizeof(addr));
  }
}

okudp_rv *okudp_rv_start(int port, int ttl, int verbose) {
  okudp_rv *rv = xcalloc(1, sizeof(*rv));
  rv->fd = udp_bind(NULL, port);
  if (rv->fd < 0) { free(rv); return NULL; }
  set_nonblock(rv->fd);
  struct sockaddr_in self;
  socklen_t sl = sizeof(self);
  if (getsockname(rv->fd, (struct sockaddr *)&self, &sl) == 0) rv->port = ntohs(self.sin_port);
  else rv->port = port;
  rv->ttl = ttl < 10 ? 10 : ttl;
  rv->verbose = verbose;
  return rv;
}

int okudp_rv_serve(okudp_rv *rv) {
  if (!rv) return -1;
  logmsg("OKUDP 打洞信令服务已启动: UDP %d（TTL %d 秒）", rv->port, rv->ttl);
  uint8_t buf[4096];
  while (!rv->stop) {
    struct timeval tv = {0, 500000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(rv->fd, &rf);
    int rc = select(rv->fd + 1, &rf, NULL, NULL, &tv);
    if (rc > 0 && FD_ISSET(rv->fd, &rf)) {
      for (int k = 0; k < 32; k++) {
        struct sockaddr_in from;
        socklen_t sl = sizeof(from);
        ssize_t r = recvfrom(rv->fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &sl);
        if (r <= 0) break;
        rv_handle(rv, buf, (size_t)r, &from, now_mono());
      }
    }
  }
  return 0;
}

void okudp_rv_close(okudp_rv *rv) {
  if (!rv) return;
  rv->stop = 1;
  if (rv->fd >= 0) close(rv->fd);
  free(rv);
}

/* ---------------- rendezvous 子命令 ---------------- */

int cmd_rendezvous(int argc, char **argv) {
  int port = 4666, ttl = 120, verbose = 0;
  for (int i = 0; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "--port") && i + 1 < argc) { port = atoi(argv[++i]); }
    else if (!strcmp(a, "--ttl") && i + 1 < argc) { ttl = atoi(argv[++i]); }
    else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) verbose = 1;
    else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
      fprintf(stderr, "用法: okshareserver rendezvous [--port 4666] [--ttl 120] [-v]\n");
      return 0;
    }
  }
  g_verbose = verbose;
  okudp_rv *rv = okudp_rv_start(port, ttl, verbose);
  if (!rv) { logerr("信令服务启动失败（端口 %d）", port); return 1; }
  int rc = okudp_rv_serve(rv);
  okudp_rv_close(rv);
  return rc;
}

int okudp_share_tracker_peers(okudp_share *s) { return s ? s->tr_peers : 0; }

int okudp_share_is_direct(okudp_share *s) { return s ? s->direct_public : 0; }
