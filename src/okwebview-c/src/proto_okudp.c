/* okget 的 OKUDP/1 下载引擎：与 Python 版、okshareserver 服务端报文完全一致
 * 头: 'OKU1' + type u8 + session u32 + seq u32（均小端）
 * 信令: 'OKR1' + type u8 + payload
 */
#include "ok.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define U_MAGIC "OKU1"
#define U_HELLO 1
#define U_HELLO_ACK 2
#define U_HASH_REQ 3
#define U_HASH_DATA 4
#define U_REQ 5
#define U_DATA 6
#define U_ACK 7
#define U_DONE 8
#define U_ERROR 9
#define U_PUNCH 10

#define U_BLOCK 1024   /* 仅本地默认值，实际块长以服务端 HELLO_ACK 通告为准 */
#define U_HASH_CHUNK 64
#define U_ACK_BITS 2048
#define U_ACK_BYTES (U_ACK_BITS / 8)
#define U_REQ_CHUNK 64
#define U_MAX_PEERS 8
#define U_ED2K_TSIZE 9728000ull

#define R_MAGIC "OKR1"
#define R_LOOKUP 3
#define R_PEER 4

typedef struct { struct sockaddr_in a; int okudp; } upeer;

typedef struct {
  uint64_t size;
  uint32_t bs;
  uint16_t namelen;
  uint32_t nparts;
  char name[256];
} u_meta;

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void upkt(uint8_t *out, size_t *n, uint8_t type, uint32_t sid, uint32_t seq,
                 const void *pl, size_t plen) {
  memcpy(out, U_MAGIC, 4);
  out[4] = type;
  wr32(out + 5, sid);
  wr32(out + 9, seq);
  if (plen) memcpy(out + 13, pl, plen);
  *n = 13 + plen;
}

static int usend(int fd, uint8_t type, uint32_t sid, uint32_t seq,
                 const void *pl, size_t plen, const struct sockaddr_in *to) {
  uint8_t buf[2048];
  size_t n = 0;
  if (plen > sizeof(buf) - 13) return -1;
  upkt(buf, &n, type, sid, seq, pl, plen);
  return (int)sendto(fd, buf, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

static int addrs_same(const struct sockaddr_in *a, const struct sockaddr_in *b) {
  return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

static const char *fmt_addr(const struct sockaddr_in *a, char *buf, size_t n) {
  char ip[64];
  inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
  snprintf(buf, n, "%.*s:%d", n > 8 ? (int)(n - 8) : 16, ip, ntohs(a->sin_port));
  return buf;
}

/* host[:port] / udp://host:port / [v6]:port → 仅取 IPv4 */
static int parse_endpoint(const char *spec, int defport, struct sockaddr_in *out) {
  char host[256], buf[300];
  int port = defport;
  snprintf(buf, sizeof(buf), "%s", spec);
  char *s = buf;
  if (strstr(s, "://")) s = strstr(s, "://") + 3;
  char *slash = strchr(s, '/');
  if (slash) *slash = 0;
  char *colon = strrchr(s, ':');
  if (colon && !strchr(colon + 1, ':')) {
    *colon = 0;
    port = atoi(colon + 1);
  }
  snprintf(host, sizeof(host), "%.*s", (int)sizeof(host) - 1, s);
  if (!host[0] || port <= 0 || port > 65535) return -1;
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
  out->sin_port = htons((uint16_t)port);
  freeaddrinfo(res);
  return 0;
}

static int source_is_punch(const char *t) {
  return !strcasecmp(t, "punch") || !strcasecmp(t, "rdv") ||
         !strcasecmp(t, "rendezvous") || !strcasecmp(t, "tracker") || !strcasecmp(t, "stun");
}

/* ---------------- 分片哈希与续传 ---------------- */
typedef struct { int ok; } part_state;

static int64_t part_len(uint64_t size, uint32_t pi) {
  uint64_t base = (uint64_t)pi * U_ED2K_TSIZE;
  if (base >= size) return 0;
  uint64_t left = size - base;
  return (int64_t)(left > U_ED2K_TSIZE ? U_ED2K_TSIZE : left);
}

static int verify_part(int fd, uint64_t size, uint32_t pi, const uint8_t *want) {
  int64_t plen = part_len(size, pi);
  if (plen <= 0) return 0;
  uint8_t *buf = xmalloc((size_t)plen);
  ssize_t got = pread(fd, buf, (size_t)plen, (off_t)((uint64_t)pi * U_ED2K_TSIZE));
  int ok = 0;
  if (got == plen) {
    uint8_t h[16];
    md4_buf(buf, (size_t)plen, h);
    ok = !memcmp(h, want, 16);
  }
  free(buf);
  return ok;
}

int okget_okudp(const dl_opts *o) {
  /* 解析 okudp://hash@host[:port]/name[?rv=host:port] */
  const char *u = o->url;
  char hhex[40] = {0}, hostport[256] = {0}, name[256] = {0}, rv[256] = {0};
  const char *p = u;
  if (strncasecmp(p, "okudp://", 8)) { fprintf(stderr, "不是 okudp 链接: %s\n", u); return -1; }
  p += 8;
  const char *at = strchr(p, '@');
  if (!at) { fprintf(stderr, "okudp 链接缺少主机地址: %s\n", u); return -1; }
  size_t hl = (size_t)(at - p);
  if (hl >= sizeof(hhex)) return -1;
  memcpy(hhex, p, hl);
  hhex[hl] = 0;
  for (size_t i = 0; i < hl; i++) hhex[i] = (char)toupper((unsigned char)hhex[i]);
  if (hl != 32) { fprintf(stderr, "okudp 链接缺少 32 位文件 hash: %s\n", u); return -1; }
  p = at + 1;
  const char *slash = strchr(p, '/');
  const char *qmark = strchr(p, '?');
  const char *hend = slash ? slash : (qmark ? qmark : p + strlen(p));
  size_t hp = (size_t)(hend - p);
  if (hp >= sizeof(hostport)) return -1;
  memcpy(hostport, p, hp);
  hostport[hp] = 0;
  if (slash) snprintf(name, sizeof(name), "%s", slash + 1);
  if (qmark) {
    const char *r = strstr(qmark, "rv=");
    if (r) {
      r += 3;
      size_t i = 0;
      while (r[i] && r[i] != '&' && i + 1 < sizeof(rv)) { rv[i] = r[i]; i++; }
      rv[i] = 0;
    }
  }
  if (name[0]) {
    /* 去掉查询串残留 */
    char *q = strchr(name, '?');
    if (q) *q = 0;
  }

  uint8_t fhash[16];
  for (int i = 0; i < 16; i++) {
    char two[3] = {hhex[i * 2], hhex[i * 2 + 1], 0};
    fhash[i] = (uint8_t)strtoul(two, NULL, 16);
  }

  int punch_link = source_is_punch(hostport);
  struct sockaddr_in targets[U_MAX_PEERS];
  int ntargets = 0;
  if (!punch_link) {
    struct sockaddr_in t;
    int port = 4665;
    char hp2[256];
    snprintf(hp2, sizeof(hp2), "%s", hostport);
    char *c = strrchr(hp2, ':');
    if (c) port = atoi(c + 1);
    if (parse_endpoint(hp2, port, &t) == 0) targets[ntargets++] = t;
  }
  int punch = punch_link || o->no_okudp_punch == 0;
  const char *src = o->okudp_source ? o->okudp_source : getenv("OKUDP_SOURCE");
  if (src) {
    char *copy = xstrdup(src);
    char *save = NULL;
    for (char *t = strtok_r(copy, ", \t", &save); t; t = strtok_r(NULL, ", \t", &save)) {
      if (source_is_punch(t)) { punch = 1; continue; }
      struct sockaddr_in ep;
      if (parse_endpoint(t, 4665, &ep) == 0 && ntargets < U_MAX_PEERS)
        targets[ntargets++] = ep;
      else
        fprintf(stderr, "okudp 忽略无效来源: %s\n", t);
    }
    free(copy);
  }
  const char *rv_spec = rv[0] ? rv : (o->okudp_rv ? o->okudp_rv : getenv("OKUDP_RENDEZVOUS"));
  struct sockaddr_in rva;
  int has_rv = 0;
  if (rv_spec && *rv_spec) {
    if (parse_endpoint(rv_spec, 4666, &rva) == 0) has_rv = 1;
    else fprintf(stderr, "okudp 信令地址无效: %s\n", rv_spec);
  }
  if (!ntargets && !punch && !has_rv) {
    fprintf(stderr, "okudp 没有可用的来源地址\n");
    return -1;
  }

  /* 复用确认阶段已经打通的 socket：换 socket 会换 NAT 映射，
     服务端回的 HELLO_ACK 和数据全被本端 NAT 丢掉 */
  int own_fd = 0;
  int fd = g_okufd;
  if (fd < 0) {
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return -1; }
    own_fd = 1;
  }
  int rcvbuf = 4 * 1024 * 1024;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
  if (o->okudp_bind && own_fd) {
    struct sockaddr_in b;
    if (parse_endpoint(o->okudp_bind, 0, &b) == 0) {
      b.sin_port = htons((uint16_t)(strrchr(o->okudp_bind, ':')
                        ? atoi(strrchr(o->okudp_bind, ':') + 1) : 0));
      if (bind(fd, (struct sockaddr *)&b, sizeof(b)) != 0) {
        fprintf(stderr, "okudp 绑定 %s 失败: %s\n", o->okudp_bind, strerror(errno));
        if (own_fd) close(fd);
        return -1;
      }
    }
  }
  set_nonblock(fd);
  uint32_t sid = (uint32_t)(rand32() | 1);

  upeer peers[U_MAX_PEERS];
  u_meta meta;
  memset(&meta, 0, sizeof(meta));
  int npeers = 0, have_meta = 0;
  double first_ack = 0;

  int add_peer(const struct sockaddr_in *a) {
    if (npeers >= U_MAX_PEERS) return 0;
    for (int i = 0; i < npeers; i++) if (addrs_same(&peers[i].a, a)) return 0;
    memset(&peers[npeers], 0, sizeof(peers[npeers]));
    peers[npeers++].a = *a;
    return 1;
  }
  void mark_ok(const struct sockaddr_in *a) {
    for (int i = 0; i < npeers; i++)
      if (addrs_same(&peers[i].a, a)) peers[i].okudp = 1;
  }
  int peer_ok(const struct sockaddr_in *a) {
    for (int i = 0; i < npeers; i++)
      if (addrs_same(&peers[i].a, a)) return peers[i].okudp;
    return 0;
  }

  /* 阶段 1：握手（HELLO 轮询 + 打洞探针） */
  double deadline = now_mono() + 30.0;
  if (has_rv || punch) deadline = now_mono() + 30.0;
  double last_hello = 0, last_lookup = 0, last_probe = 0;
  while (now_mono() < deadline) {
    double now = now_mono();
    if (has_rv && now - last_lookup >= 2.0) {
      uint8_t pkt[64];
      memcpy(pkt, R_MAGIC, 4);
      pkt[4] = R_LOOKUP;
      memcpy(pkt + 5, fhash, 16);
      sendto(fd, pkt, 21, 0, (struct sockaddr *)&rva, sizeof(rva));
      last_lookup = now;
    }
    /* 已确认是 OKUDP 节点的才高频打洞 */
    if (now - last_hello >= 0.25) {
      for (int i = 0; i < npeers; i++)
        if (peers[i].okudp) usend(fd, U_HELLO, sid, 0, fhash, 16, &peers[i].a);
      last_hello = now;
    }
    /* 未确认的只做低频能力探测，确认后才升级 */
    if (now - last_probe >= 2.0) {
      for (int i = 0; i < ntargets; i++)
        if (!peer_ok(&targets[i])) usend(fd, U_HELLO, sid, 0, fhash, 16, &targets[i]);
      last_probe = now;
    }
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    struct timeval tv = {0, 50000};
    if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      uint8_t buf[65536];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
      if (n <= 0) break;
      if (n >= 4 && !memcmp(buf, R_MAGIC, 4)) {
        if (has_rv && n >= 22 && buf[4] == R_PEER) {
          int cnt = buf[21];
          size_t off = 22;
          for (int i = 0; i < cnt && off + 6 <= (size_t)n; i++) {
            struct sockaddr_in pa;
            memset(&pa, 0, sizeof(pa));
            pa.sin_family = AF_INET;
            memcpy(&pa.sin_addr, buf + off, 4);
            pa.sin_port = htons((uint16_t)((buf[off + 4] << 8) | buf[off + 5]));
            off += 6;
            if (add_peer(&pa) && g_verbose) {
              char s[64];
              fprintf(stderr, "  打洞候选: %s\n", fmt_addr(&pa, s, sizeof(s)));
            }
          }
        }
        continue;
      }
      if (n < 13 || memcmp(buf, U_MAGIC, 4)) continue;
      uint8_t typ = buf[4];
      uint32_t rsid = rd32(buf + 5), seq = rd32(buf + 9);
      (void)seq;
      if (typ == U_HELLO) { add_peer(&from); mark_ok(&from); continue; }
      if (typ == U_PUNCH) { add_peer(&from); mark_ok(&from); continue; }
      if (typ == U_ERROR) {
        if (have_meta == 0) fprintf(stderr, "okudp 对端拒绝: %.*s\n", (int)(n - 13), buf + 13);
        continue;
      }
      if (rsid != sid) continue;
      if (typ == U_HELLO_ACK) {
        char s64[64];
        fprintf(stderr, "  收到 HELLO_ACK: %s（%d 字节）\n", fmt_addr(&from, s64, sizeof(s64)), (int)n);
      }
      if (typ == U_HELLO_ACK && n >= 13 + 18) {
        const uint8_t *pl = buf + 13;
        u_meta m;
        m.size = rd64(pl);
        m.bs = rd32(pl + 8);
        m.namelen = (uint16_t)(pl[12] | (pl[13] << 8));
        m.nparts = rd32(pl + 14);
        if (m.bs == 0 || m.bs > 1048576 || m.namelen > n - 31) continue;
        size_t nl = m.namelen < sizeof(m.name) - 1 ? m.namelen : sizeof(m.name) - 1;
        memcpy(m.name, pl + 18, nl);
        m.name[nl] = 0;
        if (!have_meta) { meta = m; have_meta = 1; }
        else if (m.size != meta.size || m.bs != meta.bs || m.nparts != meta.nparts) continue;
        if (add_peer(&from)) {
          mark_ok(&from);
          if (g_verbose) {
            char s[64];
            fprintf(stderr, "  握手成功: %s\n", fmt_addr(&from, s, sizeof(s)));
          }
        }
        if (!first_ack) first_ack = now_mono();
      }
    }
    if (ntargets && npeers > 0 && first_ack && now_mono() - first_ack > 3.0) break;
  }
  if (!npeers) {
    fprintf(stderr, "okudp 握手超时\n");
    if (own_fd) close(fd);
    return -1;
  }
  uint64_t size = meta.size;
  uint32_t bs = meta.bs ? meta.bs : U_BLOCK;
  uint32_t nparts = meta.nparts;
  uint64_t nblocks = size ? (size + bs - 1) / bs : 0;
  char outpath[2048];
  if (o->output && o->output[0]) {
    struct stat st;
    if (stat(o->output, &st) == 0 && S_ISDIR(st.st_mode)) {
      snprintf(outpath, sizeof(outpath), "%s/%s", o->output,
               meta.name[0] ? meta.name : "download.bin");
    } else snprintf(outpath, sizeof(outpath), "%s", o->output);
  } else {
    snprintf(outpath, sizeof(outpath), "%s",
             meta.name[0] ? meta.name : (name[0] ? name : "download.bin"));
  }
  {
    char hs[32];
    snprintf(hs, sizeof(hs), "%.8s", human_size((long long)size));
    fprintf(stderr, "okudp 文件: %s %s %s 块大小 %u 节点 %d 个\n", outpath, hs, hhex, bs, npeers);
  }

  /* 阶段 2：取分片哈希 */
  if (!nparts) { fprintf(stderr, "okudp 分片数异常\n"); if (own_fd) close(fd); return -1; }
  uint8_t *parts = xcalloc(nparts, 16);
  int *got_chunk = xcalloc((nparts + U_HASH_CHUNK - 1) / U_HASH_CHUNK, sizeof(int));
  size_t nchunks = (nparts + U_HASH_CHUNK - 1) / U_HASH_CHUNK;
  /* 只有回了哈希块的节点才算“持有该文件”，光回 ACK 不算 */
  uint8_t *hash_ok = xcalloc((size_t)npeers, 1);
  size_t pending = nchunks;
  double t0 = now_mono(), last_req = 0;
  while (pending && now_mono() - t0 < 60) {
    double now = now_mono();
    if (now - last_req >= 1.2) {
      for (size_t i = 0; i < nchunks; i++)
        if (!got_chunk[i])
          for (int j = 0; j < npeers; j++) usend(fd, U_HASH_REQ, sid, (uint32_t)i, NULL, 0, &peers[j].a);
      last_req = now;
    }
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    struct timeval tv = {0, 50000};
    if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      uint8_t buf[65536];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
      if (n <= 0) break;
      if (n < 13 || memcmp(buf, U_MAGIC, 4)) continue;
      uint8_t typ = buf[4];
      uint32_t seq = rd32(buf + 9);
      if (rd32(buf + 5) != sid) continue;
      if (typ == U_HASH_DATA && seq < nchunks && !got_chunk[seq]) {
        size_t st = (size_t)seq * U_HASH_CHUNK;
        size_t cnt = nparts - st > U_HASH_CHUNK ? U_HASH_CHUNK : nparts - st;
        if (n - 13 >= (ssize_t)(cnt * 16)) {
          memcpy(parts + st * 16, buf + 13, cnt * 16);
          got_chunk[seq] = 1;
          pending--;
          for (int i2 = 0; i2 < npeers; i2++)
            if (addrs_same(&peers[i2].a, &from)) hash_ok[i2] = 1;
        }
      } else if (typ == U_ERROR) {
        for (int i = 0; i < npeers; i++)
          if (addrs_same(&peers[i].a, &from)) { peers[i] = peers[npeers - 1]; npeers--; break; }
        if (!npeers) { fprintf(stderr, "okudp 所有节点均不可用\n"); free(parts); free(got_chunk); if (own_fd) close(fd); return -1; }
      }
    }
  }
  free(got_chunk);
  {
    int nkeep = 0;
    for (int i = 0; i < npeers; i++) {
      if (!hash_ok[i]) {
        if (g_verbose) {
          char s64[64];
          fprintf(stderr, "  节点 %s 未回哈希块，剔除\n", fmt_addr(&peers[i].a, s64, sizeof(s64)));
        }
        continue;
      }
      if (i != nkeep) peers[nkeep] = peers[i];
      nkeep++;
    }
    if (nkeep != npeers) fprintf(stderr, "okudp 持有该文件的节点: %d 个\n", nkeep);
    npeers = nkeep;
  }
  free(hash_ok);
  if (pending) {
    fprintf(stderr, "okudp 获取分片哈希超时\n");
    free(parts);
    if (own_fd) close(fd);
    return -1;
  }

  /* 阶段 3：续传校验 */
  uint8_t *have = xcalloc((size_t)(nblocks ? nblocks : 1), 1);
  uint64_t blocks_per_part = bs ? U_ED2K_TSIZE / bs : 0;
  struct stat st;
  int fdout;
  if (o->resume && stat(outpath, &st) == 0 && (uint64_t)st.st_size == size && blocks_per_part) {
    fdout = open(outpath, O_RDWR);
    if (fdout < 0) { free(parts); free(have); if (own_fd) close(fd); return -1; }
    for (uint32_t pi = 0; pi < nparts; pi++) {
      if (verify_part(fdout, size, pi, parts + pi * 16)) {
        uint64_t b0 = (uint64_t)pi * blocks_per_part;
        int64_t plen = part_len(size, pi);
        uint64_t nb = (uint64_t)((plen + bs - 1) / bs);
        for (uint64_t b = b0; b < b0 + nb && b < nblocks; b++) have[b] = 1;
      }
    }
  } else {
    fdout = open(outpath, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fdout < 0) { perror(outpath); free(parts); free(have); if (own_fd) close(fd); return -1; }
    if (ftruncate(fdout, (off_t)size) != 0) { /* 稀疏失败不致命 */ }
  }

  uint64_t recvd = 0;
  for (uint64_t b = 0; b < nblocks; b++) if (have[b]) recvd++;

  /* 阶段 4：分块拉取 */
  int done_ok = 1;
  double last_global = now_mono(), last_ack = 0, last_print = now_mono();
  uint64_t recvd_base = recvd;
  uint32_t *assigned_end = xcalloc((size_t)npeers, sizeof(uint32_t));  /* 每节点负责的块区间终点 */
  uint32_t *cursor = xcalloc((size_t)npeers, sizeof(uint32_t));
  uint8_t *alive = xcalloc((size_t)npeers, 1);
  int nalive = npeers;
  for (int i = 0; i < npeers; i++) { assigned_end[i] = 0; alive[i] = 1; }
  if (!npeers) {
    free(alive); free(assigned_end); free(cursor); free(parts); free(have);
    if (own_fd) close(fd);
    fprintf(stderr, "okudp 没有持有该文件的节点\nOKGET-FAIL\n");
    return -1;
  }
  double *peer_last = xcalloc((size_t)npeers, sizeof(double));
  for (int i = 0; i < npeers; i++) peer_last[i] = now_mono();

  /* 存活节点平均分摊剩余缺失块：节点掉线后立刻重排，不留空区间 */
  void recompute(void) {
    uint64_t total_missing = nblocks - recvd;
    uint64_t per = nalive ? total_missing / (uint64_t)nalive : 0;
    uint64_t rem = nalive ? total_missing % (uint64_t)nalive : 0;
    uint64_t b = 0;
    uint32_t prev = 0;
    int idx = 0;
    for (int i = 0; i < npeers; i++) {
      if (!alive[i]) { assigned_end[i] = 0; cursor[i] = 0; continue; }
      uint64_t quota = per + ((uint64_t)idx < rem ? 1 : 0);
      uint64_t cnt = 0;
      while (b < nblocks && cnt < quota) {
        if (!have[b]) cnt++;
        b++;
      }
      assigned_end[i] = (uint32_t)b;
      cursor[i] = prev;
      prev = assigned_end[i];
      idx++;
    }
  }
  recompute();

  while (recvd < nblocks) {
    double now = now_mono();
    if (nalive > 1) {
      for (int i = 0; i < npeers; i++) {
        if (!alive[i] || now - peer_last[i] < 10.0) continue;
        char s64[64];
        fprintf(stderr, "  节点 %s 10 秒无数据，剔除后重排\n", fmt_addr(&peers[i].a, s64, sizeof(s64)));
        alive[i] = 0;
        nalive--;
        recompute();
      }
    }
    if (now - last_global > 30.0) { fprintf(stderr, "okudp 接收超时（已收 %.1f%%）\n", nblocks ? 100.0 * recvd / nblocks : 0); done_ok = 0; break; }
    if (now - last_ack >= 0.3) {
      for (int i = 0; i < npeers; i++) {
        if (!alive[i]) continue;
        uint32_t pbase = cursor[i];
        while (pbase < nblocks && have[pbase] && pbase < assigned_end[i]) pbase++;
        uint8_t bm[U_ACK_BYTES];
        memset(bm, 0, sizeof(bm));
        uint32_t lim = pbase + U_ACK_BITS;
        if (lim > nblocks) lim = (uint32_t)nblocks;
        for (uint32_t bk = pbase; bk < lim; bk++)
          if (have[bk]) { uint32_t idx = bk - pbase; bm[idx >> 3] |= (uint8_t)(1u << (idx & 7)); }
        usend(fd, U_ACK, sid, pbase, bm, sizeof(bm), &peers[i].a);
      }
      last_ack = now;
    }
    /* 发送 REQ（未覆盖的块区间） */
    for (int i = 0; i < npeers; i++) {
      if (!alive[i]) continue;
      uint32_t st = cursor[i], en = assigned_end[i];
      while (st < en && have[st]) st++;
      if (st >= en) continue;
      /* 收集连续缺失区间 */
      uint32_t runs[U_REQ_CHUNK][2];
      size_t nruns = 0;
      uint32_t b = st;
      while (b < en && nruns < U_REQ_CHUNK) {
        if (have[b]) { b++; continue; }
        uint32_t s0 = b;
        while (b < en && !have[b]) b++;
        runs[nruns][0] = s0;
        runs[nruns][1] = b - s0;
        nruns++;
      }
      cursor[i] = st;
      if (!nruns) continue;
      uint8_t pl[8 + U_REQ_CHUNK * 8];
      /* 服务端把 total 当作 run 数（need = ceil(total/REQ_CHUNK) 个 chunk），
         填块数会让它永远等不齐 chunk，一块数据都不发 */
      wr32(pl, (uint32_t)nruns);
      pl[4] = 0; pl[5] = 0;
      pl[6] = (uint8_t)(nruns & 0xff);
      pl[7] = (uint8_t)(nruns >> 8);
      size_t off = 8;
      for (size_t k = 0; k < nruns; k++) {
        wr32(pl + off, runs[k][0]);
        wr32(pl + off + 4, runs[k][1]);
        off += 8;
      }
      usend(fd, U_REQ, sid, 0, pl, off, &peers[i].a);
    }

    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    struct timeval tv = {0, 20000};
    if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      uint8_t buf[65536];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
      if (n <= 0) break;
      if (n < 13 || memcmp(buf, U_MAGIC, 4)) continue;
      uint8_t typ = buf[4];
      uint32_t seq = rd32(buf + 9);
      if (rd32(buf + 5) != sid) continue;
      int who = -1;
      for (int i = 0; i < npeers; i++) if (addrs_same(&peers[i].a, &from)) { who = i; break; }
      if (typ == U_DATA) {
        if (seq >= nblocks) continue;
        uint64_t off = (uint64_t)seq * bs;
        size_t want = (size_t)((size - off) < bs ? (size - off) : bs);
        if (n - 13 < (ssize_t)want) continue;
        if (pwrite(fdout, buf + 13, want, (off_t)off) != (ssize_t)want) continue;
        if (!have[seq]) {
          have[seq] = 1;
          recvd++;
          last_global = now_mono();
          if (who >= 0) peer_last[who] = now_mono();
          if (cursor[who >= 0 ? who : 0] == seq) {
            uint32_t *c = &cursor[who >= 0 ? who : 0];
            while (*c < nblocks && have[*c] && *c < assigned_end[who >= 0 ? who : 0]) (*c)++;
          }
        }
      } else if (typ == U_DONE) {
        if (recvd < nblocks) continue;
        break;
      } else if (typ == U_ERROR) {
        if (who >= 0 && alive[who]) {
          char s[64];
          fprintf(stderr, "okudp 节点 %s 错误: %.*s\n", fmt_addr(&from, s, sizeof(s)), (int)(n - 13), buf + 13);
          alive[who] = 0;
          nalive--;
          recompute();
        }
        if (!nalive && recvd < nblocks) { fprintf(stderr, "okudp 所有节点均不可用\n"); done_ok = 0; break; }
      }
    }
    if (!done_ok) break;
    if (g_verbose || now - last_print >= 3.0) {
      fprintf(stderr, "\r  okudp %llu/%llu 块 %.1f%%",
              (unsigned long long)recvd, (unsigned long long)nblocks,
              nblocks ? 100.0 * recvd / nblocks : 0);
      last_print = now;
      if (g_verbose) fputc('\n', stderr);
    }
  }
  if (g_verbose || done_ok) fprintf(stderr, "\n");

  /* 阶段 5：按 eD2K 分片校验 */
  if (done_ok) {
    int64_t bad = 0;
    for (uint32_t pi = 0; pi < nparts; pi++)
      if (!verify_part(fdout, size, pi, parts + pi * 16)) bad++;
    if (bad) {
      fprintf(stderr, "okudp 校验失败：%lld 个分片不匹配\n", (long long)bad);
      done_ok = 0;
    }
  }
  for (int i = 0; i < npeers; i++) usend(fd, U_DONE, sid, 0, NULL, 0, &peers[i].a);
  close(fdout);
  if (own_fd) close(fd);
  free(parts);
  free(have);
  free(assigned_end);
  free(cursor);
  free(alive);
  free(peer_last);
  if (done_ok) {
    fprintf(stderr, "okudp 完成: %s (%llu 字节) 新增 %llu 块\n", outpath,
            (unsigned long long)size, (unsigned long long)(recvd - recvd_base));
    fprintf(stderr, "OKGET-OK %s\n", outpath);
  } else fprintf(stderr, "OKGET-FAIL\n");
  return done_ok ? 0 : -1;
}
