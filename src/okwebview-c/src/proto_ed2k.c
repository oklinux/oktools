/* okget 的 eD2K 下载引擎：server.met 服务器列表、登录取源、peer 握手、
 * 分片哈希集校验、按 18KB 块三连请求拉取、断点续传。
 * 帧格式: 0xe3 + u32le(len=payload+1) + op + payload
 */
#include "ok.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define ED2K_TSIZE 9728000ull
#define ED2K_BSIZE 18432u
#define ED2K_SERVERLIST "http://upd.emule-security.org/server.met"

/* ---------------- 帧 ---------------- */
static void ed_pkt(strb *b, uint8_t op, const void *pl, size_t plen) {
  strb_addc(b, (char)0xe3);
  uint32_t len = (uint32_t)plen + 1;
  char h[4] = {(char)(len & 0xff), (char)((len >> 8) & 0xff),
               (char)((len >> 16) & 0xff), (char)((len >> 24) & 0xff)};
  strb_add(b, h, 4);
  strb_addc(b, (char)op);
  if (plen) strb_add(b, pl, plen);
}

static void put32(strb *b, uint32_t v) {
  char h[4] = {(char)(v & 0xff), (char)((v >> 8) & 0xff),
               (char)((v >> 16) & 0xff), (char)((v >> 24) & 0xff)};
  strb_add(b, h, 4);
}

static void put16(strb *b, uint16_t v) {
  char h[2] = {(char)(v & 0xff), (char)((v >> 8) & 0xff)};
  strb_add(b, h, 2);
}

static uint32_t rd32(const char *p) {
  return (uint32_t)(unsigned char)p[0] | ((uint32_t)(unsigned char)p[1] << 8) |
         ((uint32_t)(unsigned char)p[2] << 16) | ((uint32_t)(unsigned char)p[3] << 24);
}
static uint16_t rd16(const char *p) {
  return (uint16_t)((uint16_t)(unsigned char)p[0] | ((uint16_t)(unsigned char)p[1] << 8));
}

typedef struct {
  int fd;
  strb buf;
} ed_sock;

static int ed_recv_pkt(ed_sock *e, int timeout_ms, uint8_t *proto, uint8_t *op, strb *pl) {
  for (;;) {
    if (e->buf.len >= 6) {
      uint32_t len = rd32(strb_str(&e->buf) + 1);
      if (len < 1 || len > 0x1000000) return -1;
      if (e->buf.len >= 5 + len) {
        const char *p = strb_str(&e->buf);
        *proto = (uint8_t)p[0];
        *op = (uint8_t)p[5];
        strb_free(pl);
        strb_init(pl);
        if (len > 1) strb_add(pl, p + 6, len - 1);
        strb tmp;
        strb_init(&tmp);
        if (e->buf.len > 5 + len) strb_add(&tmp, p + 5 + len, e->buf.len - (5 + len));
        strb_free(&e->buf);
        e->buf = tmp;
        return 0;
      }
    }
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(e->fd, &rf);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(e->fd + 1, &rf, NULL, NULL, &tv) <= 0) return -1;
    char tmp[65536];
    ssize_t r = recv(e->fd, tmp, sizeof(tmp), 0);
    if (r <= 0) return -1;
    strb_add(&e->buf, tmp, (size_t)r);
  }
}

static int send_all(int fd, const void *data, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = send(fd, (const char *)data + off, n - off, MSG_NOSIGNAL);
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static void ed_tag_str(strb *b, uint8_t id, const char *val) {
  size_t n = strlen(val);
  strb_addc(b, 0x02);
  put16(b, 1);
  strb_addc(b, (char)id);
  put16(b, (uint16_t)n);
  strb_add(b, val, n);
}

static void ed_tag_int(strb *b, uint8_t id, uint32_t v) {
  strb_addc(b, 0x03);
  put16(b, 1);
  strb_addc(b, (char)id);
  put32(b, v);
}

static void ed_hello(strb *b) {
  uint8_t rnd[16];
  rand_bytes(rnd, 16);
  strb pl;
  strb_init(&pl);
  strb_addc(&pl, 0x10);
  strb_add(&pl, rnd, 16);
  put32(&pl, 0x00ABCDEF);
  put16(&pl, 4662);
  put32(&pl, 3);
  ed_tag_str(&pl, 0x01, "okwebview");
  ed_tag_int(&pl, 0x11, 0x3c);
  ed_tag_int(&pl, 0xf9, 0);
  put32(&pl, 0);
  put16(&pl, 0);
  ed_pkt(b, 0x01, strb_str(&pl), pl.len);
  strb_free(&pl);
}

static void ed_muleinfo(strb *b) {
  strb rest;
  strb_init(&rest);
  strb_addc(&rest, 1); strb_addc(&rest, 1); strb_addc(&rest, 1);
  put32(&rest, 7);
  ed_tag_int(&rest, 0x20, 0);
  ed_tag_int(&rest, 0x22, 4);
  ed_tag_int(&rest, 0x21, 4662);
  ed_tag_int(&rest, 0x23, 3);
  ed_tag_int(&rest, 0x24, 1);
  ed_tag_int(&rest, 0x25, 2);
  ed_tag_int(&rest, 0x27, 3 | 128);
  strb_addc(b, (char)0xc5);
  put32(b, (uint32_t)rest.len);
  strb_add(b, strb_str(&rest), rest.len);
  strb_free(&rest);
}

static int tcp_open(const char *ip, int port, int timeout_ms) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  char ps[16];
  snprintf(ps, sizeof(ps), "%d", port);
  if (getaddrinfo(ip, ps, &hints, &res) != 0 || !res) return -1;
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0) { freeaddrinfo(res); return -1; }
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) { close(fd); freeaddrinfo(res); return -1; }
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  freeaddrinfo(res);
  return fd;
}

/* ---------------- 服务器列表 ---------------- */
typedef struct { char ip[32]; int port; } ed_server;

static size_t ed_load_servers(ed_server *out, size_t maxn, int insecure) {
  http_opts o;
  memset(&o, 0, sizeof(o));
  o.insecure = insecure;
  o.timeout_ms = 15000;
  http_resp r;
  if (http_request(ED2K_SERVERLIST, "GET", NULL, 0, NULL, &o, &r) != 0) return 0;
  const char *d = strb_str(&r.body);
  size_t len = r.body.len, n = 0;
  if (len < 5 || (unsigned char)d[0] != 0x0e) { http_resp_free(&r); return 0; }
  uint32_t cnt = rd32(d + 1);
  size_t p = 5;
  for (uint32_t i = 0; i < cnt && n < maxn; i++) {
    if (p + 10 > len) break;
    char ip[32];
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
             (unsigned char)d[p], (unsigned char)d[p + 1],
             (unsigned char)d[p + 2], (unsigned char)d[p + 3]);
    int port = rd16(d + p + 4);
    uint32_t tc = rd32(d + p + 6);
    p += 10;
    size_t q = p;
    int bad = 0;
    for (uint32_t k = 0; k < tc; k++) {
      if (q >= len) { bad = 1; break; }
      uint8_t t = (uint8_t)d[q]; q++;
      if (t == 0x02) {
        if (q + 2 > len) { bad = 1; break; }
        uint16_t nl = rd16(d + q); q += 2 + nl;
        if (q + 2 > len) { bad = 1; break; }
        uint16_t vl = rd16(d + q); q += 2 + vl;
      } else if (t == 0x03) {
        if (q + 2 > len) { bad = 1; break; }
        uint16_t nl = rd16(d + q); q += 2 + nl + 4;
      } else { bad = 1; break; }
      if (q > len) { bad = 1; break; }
    }
    if (bad) break;
    p = q;
    if (port > 0 && port < 65536) { snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip); out[n].port = port; n++; }
  }
  http_resp_free(&r);
  return n;
}

static void hex32(const char *h, uint8_t out[16]) {
  for (int i = 0; i < 16; i++) {
    char two[3] = {h[i * 2], h[i * 2 + 1], 0};
    out[i] = (uint8_t)strtoul(two, NULL, 16);
  }
}

static size_t ed_find_sources(ed_server *servers, size_t nsrv, const uint8_t hb[16],
                              uint64_t size, ed_server *out, size_t maxout, int timeout_ms) {
  size_t nout = 0;
  for (size_t i = 0; i < nsrv && nout < maxout && i < 40; i++) {
    int fd = tcp_open(servers[i].ip, servers[i].port, timeout_ms);
    if (fd < 0) continue;
    ed_sock e;
    memset(&e, 0, sizeof(e));
    e.fd = fd;
    strb_init(&e.buf);

    strb hello;
    strb_init(&hello);
    uint8_t rnd[16];
    rand_bytes(rnd, 16);
    strb pl;
    strb_init(&pl);
    strb_add(&pl, rnd, 16);
    put32(&pl, 0x11223344);
    put16(&pl, 4662);
    put32(&pl, 6);
    ed_tag_str(&pl, 0x01, "okwebview");
    ed_tag_int(&pl, 0x11, 0x3c);
    ed_tag_int(&pl, 0x20, 0x011d);
    ed_tag_int(&pl, 0x0f, 4662);
    ed_tag_int(&pl, 0xf9, 0);
    ed_tag_int(&pl, 0xfb, 60 << 10);
    ed_pkt(&hello, 0x01, strb_str(&pl), pl.len);
    send_all(fd, strb_str(&hello), hello.len);
    strb_free(&hello);
    strb_free(&pl);

    uint8_t proto = 0, op = 0;
    strb rp;
    strb_init(&rp);
    int got_id = 0;
    for (int k = 0; k < 12; k++) {
      if (ed_recv_pkt(&e, timeout_ms, &proto, &op, &rp) != 0) break;
      if (proto == 0xe3 && op == 0x40) { got_id = 1; break; }
    }
    if (!got_id) { strb_free(&e.buf); strb_free(&rp); close(fd); continue; }

    strb req;
    strb_init(&req);
    strb_add(&req, hb, 16);
    put32(&req, (uint32_t)size);
    ed_pkt(&req, 0x19, strb_str(&req), 0);
    /* 重新构造：先头再负载 */
    strb_free(&req);
    strb_init(&req);
    strb body;
    strb_init(&body);
    strb_add(&body, hb, 16);
    put32(&body, (uint32_t)size);
    ed_pkt(&req, 0x19, strb_str(&body), body.len);
    strb_free(&body);
    send_all(fd, strb_str(&req), req.len);
    strb_free(&req);

    double t0 = now_mono();
    while ((now_mono() - t0) * 1000 < timeout_ms) {
      if (ed_recv_pkt(&e, timeout_ms, &proto, &op, &rp) != 0) break;
      if (proto != 0xe3 || op != 0x42 || rp.len < 17) continue;
      if (memcmp(strb_str(&rp), hb, 16)) continue;
      int cnt = (unsigned char)strb_str(&rp)[16];
      size_t p = 17;
      for (int k = 0; k < cnt && p + 6 <= rp.len && nout < maxout; k++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
                 (unsigned char)strb_str(&rp)[p], (unsigned char)strb_str(&rp)[p + 1],
                 (unsigned char)strb_str(&rp)[p + 2], (unsigned char)strb_str(&rp)[p + 3]);
        int port = rd16(strb_str(&rp) + p + 4);
        p += 6;
        if (!strcmp(ip, "0.0.0.0") || port == 0) continue;
        int dup = 0;
        for (size_t j = 0; j < nout; j++)
          if (!strcmp(out[j].ip, ip) && out[j].port == port) dup = 1;
        if (dup) continue;
        snprintf(out[nout].ip, sizeof(out[nout].ip), "%s", ip);
        out[nout].port = port;
        nout++;
      }
      break;
    }
    if (g_verbose)
      fprintf(stderr, "  %s:%d 累计源 %zu 个\n", servers[i].ip, servers[i].port, nout);
    strb_free(&e.buf);
    strb_free(&rp);
    close(fd);
  }
  return nout;
}

static int src_ok(const char *ip, int port) {
  int a, b, c, d;
  if (sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d) != 4) return 0;
  if (a == 127 && b == 0 && c == 0 && d == 1) return 1;
  if (a == 0 || a >= 240 || a == 127 || (a == 169 && b == 254)) return 0;
  if (a <= 15 || (a >= 224 && a <= 239)) return 0;
  if (b == 0 && c == 0) return 0;
  if (port <= 0 || port >= 65536) return 0;
  return 1;
}

typedef struct {
  int fd;
  ed_sock e;
  uint8_t *bitfield;
  size_t bitfield_len;
  uint8_t *part_hashes;
  size_t nparts;
  uint64_t size;
} ed_peer;

static int peer_connect(ed_peer *p, const char *ip, int port, const uint8_t hb[16],
                        uint64_t size, int timeout_ms) {
  memset(p, 0, sizeof(*p));
  p->size = size;
  p->fd = tcp_open(ip, port, timeout_ms);
  if (p->fd < 0) return -1;
  p->e.fd = p->fd;
  strb_init(&p->e.buf);

  strb out;
  strb_init(&out);
  ed_hello(&out);
  ed_muleinfo(&out);
  send_all(p->fd, strb_str(&out), out.len);
  strb_free(&out);

  uint8_t proto, op;
  strb pl;
  strb_init(&pl);
  int got_hello = 0;
  double t0 = now_mono();
  while ((now_mono() - t0) * 1000 < timeout_ms) {
    if (ed_recv_pkt(&p->e, timeout_ms, &proto, &op, &pl) != 0) break;
    if (proto == 0xe3 && op == 0x4c) { got_hello = 1; break; }
    if (proto == 0xe3 && (op == 0x48 || op == 0x4e)) { strb_free(&pl); close(p->fd); p->fd = -1; return -1; }
  }
  if (!got_hello) { strb_free(&pl); close(p->fd); p->fd = -1; return -1; }

  /* 文件名 */
  strb req;
  strb_init(&req);
  ed_pkt(&req, 0x58, hb, 16);
  send_all(p->fd, strb_str(&req), req.len);
  strb_free(&req);
  t0 = now_mono();
  int got_name = 0;
  while ((now_mono() - t0) * 1000 < timeout_ms) {
    if (ed_recv_pkt(&p->e, timeout_ms, &proto, &op, &pl) != 0) break;
    if (proto != 0xe3) continue;
    if (op == 0x59) { got_name = 1; break; }
    if (op == 0x48) break;
  }
  if (!got_name) { strb_free(&pl); close(p->fd); p->fd = -1; return -1; }

  /* 文件状态（bitfield） */
  strb_init(&req);
  ed_pkt(&req, 0x4f, hb, 16);
  send_all(p->fd, strb_str(&req), req.len);
  strb_free(&req);
  t0 = now_mono();
  int got_status = 0;
  while ((now_mono() - t0) * 1000 < timeout_ms) {
    if (ed_recv_pkt(&p->e, timeout_ms, &proto, &op, &pl) != 0) break;
    if (proto != 0xe3) continue;
    if (op == 0x50) {
      if (pl.len >= 18) {
        uint16_t cnt = rd16(strb_str(&pl) + 16);
        if (cnt) {
          p->bitfield_len = (size_t)(cnt + 7) / 8;
          p->bitfield = xmalloc(p->bitfield_len);
          size_t avail = pl.len - 18;
          size_t take = p->bitfield_len < avail ? p->bitfield_len : avail;
          memcpy(p->bitfield, strb_str(&pl) + 18, take);
          if (take < p->bitfield_len) memset(p->bitfield + take, 0, p->bitfield_len - take);
        }
      }
      got_status = 1;
      break;
    }
    if (op == 0x48) break;
  }
  if (!got_status) { strb_free(&pl); close(p->fd); p->fd = -1; return -1; }

  /* 分片哈希集 */
  if (size > ED2K_TSIZE) {
    strb_init(&req);
    ed_pkt(&req, 0x51, hb, 16);
    send_all(p->fd, strb_str(&req), req.len);
    strb_free(&req);
    t0 = now_mono();
    while ((now_mono() - t0) * 1000 < timeout_ms) {
      if (ed_recv_pkt(&p->e, timeout_ms, &proto, &op, &pl) != 0) break;
      if (proto == 0xe3 && op == 0x52 && pl.len >= 18) {
        uint16_t n = rd16(strb_str(&pl) + 16);
        if (pl.len < 18 + (size_t)n * 16) break;
        p->nparts = n;
        p->part_hashes = xmalloc((size_t)n * 16);
        memcpy(p->part_hashes, strb_str(&pl) + 18, (size_t)n * 16);
        break;
      }
    }
    if (!p->part_hashes) { strb_free(&pl); close(p->fd); p->fd = -1; return -1; }
  }

  /* 排队请求 */
  strb_init(&req);
  ed_pkt(&req, 0x54, hb, 16);
  send_all(p->fd, strb_str(&req), req.len);
  strb_free(&req);
  t0 = now_mono();
  while ((now_mono() - t0) * 1000 < timeout_ms) {
    if (ed_recv_pkt(&p->e, timeout_ms, &proto, &op, &pl) != 0) break;
    if (proto == 0xe3 && op == 0x55) { strb_free(&pl); return 0; }
    if (proto == 0xe3 && (op == 0x5c || op == 0x4e || op == 0x57)) break;
    if (proto == 0xc5 && op == 0x60 && pl.len >= 2 && rd16(strb_str(&pl)) > 0) break;
  }
  strb_free(&pl);
  close(p->fd);
  p->fd = -1;
  return -1;
}

/* eD2K 文件主 hash：各分片 MD4 拼起来再 MD4；整除 9728000 时补一个空分片 hash */
int ed2k_hash_path(const char *path, unsigned char out[16], uint64_t *size_out) {
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  strb all;
  strb_init(&all);
  uint8_t *buf = xmalloc(ED2K_TSIZE);
  uint64_t total = 0;
  size_t nparts = 0;
  for (;;) {
    size_t got = fread(buf, 1, (size_t)ED2K_TSIZE, f);
    if (!got) break;
    uint8_t h[16];
    md4_buf(buf, got, h);
    strb_add(&all, h, 16);
    total += got;
    nparts++;
    if (got < ED2K_TSIZE) break;
  }
  if (total && total % ED2K_TSIZE == 0) {
    uint8_t empty[16];
    md4_buf("", 0, empty);
    strb_add(&all, empty, 16);
    if (nparts == 0) { /* 空文件 */ }
  }
  fclose(f);
  free(buf);
  md4_buf(strb_str(&all), all.len, out);
  strb_free(&all);
  if (size_out) *size_out = total;
  return 0;
}

static int peer_has_part(ed_peer *p, size_t pi) {
  if (!p->bitfield) return 1;
  size_t byte = pi / 8;
  if (byte >= p->bitfield_len) return 0;
  return (p->bitfield[byte] & (1u << (7 - (pi % 8)))) ? 1 : 0;
}

int okget_ed2k(const dl_opts *o) {
  /* 解析 ed2k://|file|name|size|hash|/ */
  const char *u = o->url;
  char name[512] = {0}, hhex[40] = {0};
  unsigned long long size = 0;
  const char *p = strstr(u, "|file|");
  if (!p) { fprintf(stderr, "不是合法的 ed2k 链接: %s\n", u); return -1; }
  p += 6;
  const char *bar = strchr(p, '|');
  if (!bar) return -1;
  size_t nl = (size_t)(bar - p);
  if (nl >= sizeof(name)) nl = sizeof(name) - 1;
  memcpy(name, p, nl);
  name[nl] = 0;
  size = strtoull(bar + 1, NULL, 10);
  const char *h = strchr(bar + 1, '|');
  if (!h) return -1;
  h++;
  snprintf(hhex, sizeof(hhex), "%.32s", h);
  for (int i = 0; hhex[i]; i++) hhex[i] = (char)toupper((unsigned char)hhex[i]);
  uint8_t hb[16];
  hex32(hhex, hb);

  char path[2048];
  struct stat stt;
  if (o->output && o->output[0] && stat(o->output, &stt) == 0 && S_ISDIR(stt.st_mode))
    snprintf(path, sizeof(path), "%s/%s", o->output, name);
  else if (o->output && o->output[0]) snprintf(path, sizeof(path), "%s", o->output);
  else snprintf(path, sizeof(path), "%s", name);

  fprintf(stderr, "ed2k 文件: %s %llu 字节 %s\n", path, size, hhex);

  /* 已有且校验通过则直接返回 */
  if (stat(path, &stt) == 0 && (uint64_t)stt.st_size == size) {
    uint8_t fh[16];
    uint64_t fsz = 0;
    if (ed2k_hash_path(path, fh, &fsz) == 0 && !memcmp(fh, hb, 16)) {
      fprintf(stderr, "已存在且校验通过: %s\nOKGET-OK %s\n", path, path);
      return 0;
    }
  }

  if (o->via_okudp) {
    char link[1024];
    const char *src = o->okudp_source ? o->okudp_source : getenv("OKUDP_SOURCE");
    snprintf(link, sizeof(link), "okudp://%s@%s/%s", hhex, src && *src ? src : "punch", name);
    dl_opts sub = *o;
    sub.url = link;
    fprintf(stderr, "ed2k 经 OKUDP 传输: %s\n", hhex);
    return okget_okudp(&sub);
  }

  ed_server servers[128];
  size_t nsrv = 0;
  if (o->ed2k_servers && *o->ed2k_servers) {
    char *copy = xstrdup(o->ed2k_servers);
    char *save = NULL;
    for (char *t = strtok_r(copy, ", ", &save); t && nsrv < 128; t = strtok_r(NULL, ", ", &save)) {
      char ip[64];
      int port = 0;
      if (sscanf(t, "%63[^:]:%d", ip, &port) == 2) {
        snprintf(servers[nsrv].ip, sizeof(servers[nsrv].ip), "%.*s",
                 (int)sizeof(servers[nsrv].ip) - 1, ip);
        servers[nsrv].port = port;
        nsrv++;
      }
    }
    free(copy);
  }
  if (!nsrv) {
    fprintf(stderr, "服务器列表拉取中…\n");
    nsrv = ed_load_servers(servers, 128, o->insecure);
  }
  fprintf(stderr, "服务器 %zu 个，找源中…\n", nsrv);

  ed_server sources[256];
  size_t nsrc = 0;
  if (o->ed2k_peer && *o->ed2k_peer) {
    char *copy = xstrdup(o->ed2k_peer);
    char *save = NULL;
    for (char *t = strtok_r(copy, ", ", &save); t && nsrc < 256; t = strtok_r(NULL, ", ", &save)) {
      char ip[64];
      int port = 0;
      if (sscanf(t, "%63[^:]:%d", ip, &port) == 2) {
        snprintf(sources[nsrc].ip, sizeof(sources[nsrc].ip), "%.*s",
                 (int)sizeof(sources[nsrc].ip) - 1, ip);
        sources[nsrc].port = port;
        nsrc++;
      }
    }
    free(copy);
  }
  if (nsrv) nsrc += ed_find_sources(servers, nsrv, hb, size, sources + nsrc, 256 - nsrc, 8000);

  /* 过滤内网/无效源 */
  ed_server good[256];
  size_t ngood = 0;
  for (size_t i = 0; i < nsrc; i++)
    if (src_ok(sources[i].ip, sources[i].port)) good[ngood++] = sources[i];
  fprintf(stderr, "可用源地址 %zu 个\n", ngood);
  if (!ngood) {
    fprintf(stderr, "没找到源（该文件可能没被服务器收录，或所有源都离线）\nOKGET-FAIL\n");
    return -1;
  }

  /* 准备文件 */
  int fdout = open(path, O_RDWR | O_CREAT, 0644);
  if (fdout < 0) { perror(path); return -1; }
  if ((uint64_t)stt.st_size != size && ftruncate(fdout, (off_t)size) != 0) { /* 忽略 */ }

  size_t nparts = (size_t)((size + ED2K_TSIZE - 1) / ED2K_TSIZE);
  size_t nblocks_total = (size_t)((size + ED2K_BSIZE - 1) / ED2K_BSIZE);
  uint8_t *have = xcalloc(nblocks_total ? nblocks_total : 1, 1);
  uint8_t *part_hash = xcalloc(nparts ? nparts : 1, 16);

  /* 续传：已存在部分按分片 MD4 校验（需要 hash 集，稍后从 peer 得到；此处先按全量文件 hash 判断跳过） */
  uint64_t got_blocks = 0;
  int have_hashset = 0;

  /* 拉取 */
  ed_peer pe;
  size_t peer_i = 0;
  int ok = 0;
  while (peer_i < ngood && got_blocks < nblocks_total) {
    if (peer_connect(&pe, good[peer_i].ip, good[peer_i].port, hb, size, 10000) != 0) {
      peer_i++;
      continue;
    }
    if (!have_hashset && pe.part_hashes) {
      memcpy(part_hash, pe.part_hashes, (pe.nparts < nparts ? pe.nparts : nparts) * 16);
      have_hashset = 1;
    }
    fprintf(stderr, "  连接到源 %s:%d\n", good[peer_i].ip, good[peer_i].port);

    /* 请求块：每次最多 3 块，18KB/块 */
    uint8_t proto, op;
    strb pl;
    strb_init(&pl);
    for (size_t pi = 0; pi < nparts && got_blocks < nblocks_total; pi++) {
      if (!peer_has_part(&pe, pi)) continue;
      uint64_t base = (uint64_t)pi * ED2K_TSIZE;
      uint64_t plen = size - base < ED2K_TSIZE ? size - base : ED2K_TSIZE;
      for (uint64_t off = 0; off < plen; off += (uint64_t)ED2K_BSIZE * 3) {
        uint32_t st[3], en[3];
        int grp = 0;
        for (int k = 0; k < 3; k++) {
          uint64_t o2 = off + (uint64_t)k * ED2K_BSIZE;
          if (o2 >= plen) break;
          st[k] = (uint32_t)(base + o2);
          en[k] = (uint32_t)(base + (o2 + ED2K_BSIZE < plen ? o2 + ED2K_BSIZE : plen));
          grp++;
        }
        if (!grp) break;
        strb req;
        strb_init(&req);
        strb body;
        strb_init(&body);
        strb_add(&body, hb, 16);
        for (int k = 0; k < 3; k++) put32(&body, k < grp ? st[k] : 0);
        for (int k = 0; k < 3; k++) put32(&body, k < grp ? en[k] : 0);
        ed_pkt(&req, 0x47, strb_str(&body), body.len);
        strb_free(&body);
        if (send_all(pe.fd, strb_str(&req), req.len) != 0) { strb_free(&req); break; }
        strb_free(&req);

        /* 收 0x46 数据 */
        int recvd = 0;
        double t0 = now_mono();
        while (recvd < grp && (now_mono() - t0) * 1000 < 20000) {
          if (ed_recv_pkt(&pe.e, 20000, &proto, &op, &pl) != 0) break;
          if (proto != 0xe3) continue;
          if (op == 0x46 && pl.len >= 24) {
            uint32_t a = rd32(strb_str(&pl) + 16), b = rd32(strb_str(&pl) + 20);
            if (b > a) {
              const char *data = strb_str(&pl) + 24;
              size_t dn = pl.len - 24;
              if (pwrite(fdout, data, dn, (off_t)a) == (ssize_t)dn) {
                size_t bi = a / ED2K_BSIZE;
                if (bi < nblocks_total && !have[bi]) { have[bi] = 1; got_blocks++; }
              }
              recvd++;
            }
          } else if (op == 0x48 || op == 0x4e) {
            break;
          }
        }
        if (recvd < grp) break;
      }
      if (g_verbose || (pi % 3 == 0))
        fprintf(stderr, "\r  ed2k %zu/%zu 分片 %.1f%%", pi + 1, nparts,
                nparts ? 100.0 * (pi + 1) / nparts : 0);
    }
    fprintf(stderr, "\n");
    if (got_blocks < nblocks_total) {
      /* 该源没给全，换下一个源补 */
      close(pe.fd);
      free(pe.bitfield);
      free(pe.part_hashes);
      strb_free(&pe.e.buf);
      strb_free(&pl);
      peer_i++;
      continue;
    }
    ok = 1;
    close(pe.fd);
    free(pe.bitfield);
    free(pe.part_hashes);
    strb_free(&pe.e.buf);
    strb_free(&pl);
    break;
  }

  /* 校验：分片 MD4 与文件主 hash */
  if (ok) {
    uint8_t fh[16];
    uint64_t fsz = 0;
    if (ed2k_hash_path(path, fh, &fsz) != 0 || memcmp(fh, hb, 16)) {
      fprintf(stderr, "ed2k 文件主 hash 校验失败\n");
      ok = 0;
    } else if (have_hashset && pe.nparts) {
      /* 逐分片核对（hash 集来自源） */
      for (size_t pi = 0; pi < nparts; pi++) {
        uint64_t base = (uint64_t)pi * ED2K_TSIZE;
        uint64_t plen = size - base < ED2K_TSIZE ? size - base : ED2K_TSIZE;
        uint8_t *buf = xmalloc((size_t)plen);
        ssize_t rd = pread(fdout, buf, (size_t)plen, (off_t)base);
        if (rd == (ssize_t)plen) {
          uint8_t h2[16];
          md4_buf(buf, (size_t)plen, h2);
          if (memcmp(h2, part_hash + pi * 16, 16)) {
            fprintf(stderr, "  分片 %zu 校验失败\n", pi);
            ok = 0;
          }
        } else ok = 0;
        free(buf);
      }
    }
  }
  close(fdout);
  free(have);
  free(part_hash);
  if (ok) {
    fprintf(stderr, "ed2k 完成: %s (%llu 字节)\nOKGET-OK %s\n", path, size, path);
    return 0;
  }
  fprintf(stderr, "OKGET-FAIL\n");
  return -1;
}
