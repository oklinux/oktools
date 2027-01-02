/* okget 的 BT 下载引擎：.torrent / magnet(ut_metadata) / tracker(HTTP) / LSD / DHT /
 * peer 线协议（TCP 或 uTP）/ sha1 校验 / 续传 / webseed / 可选做种。
 */
#include "ok.h"
#include "okbencode.h"
#include "okproto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define BT_BLOCK 16384

typedef struct {
  char *name;
  uint32_t piece_len;
  unsigned char *pieces;
  size_t n_pieces;
  unsigned char infohash[20];
  uint64_t total;
  struct { char *rel; uint64_t off, len; } *files;
  size_t nfiles;
  char **announce;
  size_t nannounce;
  char **webseed;
  size_t nwebseed;
} bt_meta;

static void bt_meta_free(bt_meta *m) {
  free(m->name);
  free(m->pieces);
  for (size_t i = 0; i < m->nfiles; i++) free(m->files[i].rel);
  free(m->files);
  for (size_t i = 0; i < m->nannounce; i++) free(m->announce[i]);
  free(m->announce);
  for (size_t i = 0; i < m->nwebseed; i++) free(m->webseed[i]);
  free(m->webseed);
  memset(m, 0, sizeof(*m));
}

static void add_str_list(char ***list, size_t *n, const char *s, size_t len) {
  *list = xrealloc(*list, sizeof(char *) * (*n + 1));
  (*list)[*n] = xmalloc(len + 1);
  memcpy((*list)[*n], s, len);
  (*list)[*n][len] = 0;
  (*n)++;
}

static int bt_meta_from_info(bt_meta *m, const node *info, const char *info_raw,
                             size_t info_raw_len, const node *meta) {
  memset(m, 0, sizeof(*m));
  const char *name = nstr(info, "name", NULL);
  m->name = xstrdup(name ? name : "download");
  long long pl = nint(info, "piece length", 0);
  if (pl <= 0) return -1;
  m->piece_len = (uint32_t)pl;
  size_t plen = 0;
  const char *pieces = nstr(info, "pieces", &plen);
  if (!pieces || !plen || plen % 20) return -1;
  m->n_pieces = plen / 20;
  m->pieces = xmalloc(plen);
  memcpy(m->pieces, pieces, plen);
  sha1_buf(info_raw, info_raw_len, m->infohash);

  if (ndget(info, "files")) {
    node *files = ndget(info, "files");
    uint64_t off = 0;
    m->files = xcalloc(files->n ? files->n : 1, sizeof(*m->files));
    for (size_t i = 0; i < files->n; i++) {
      node *f = files->items[i];
      node *path = ndget(f, "path");
      strb rel;
      strb_init(&rel);
      strb_adds(&rel, m->name);
      if (path && path->t == N_LIST) {
        for (size_t j = 0; j < path->n; j++) {
          strb_addc(&rel, '/');
          strb_add(&rel, path->items[j]->s, path->items[j]->slen);
        }
      } else strb_adds(&rel, "/part");
      uint64_t ln = (uint64_t)nint(f, "length", 0);
      m->files[i].rel = xstrdup(strb_str(&rel));
      m->files[i].off = off;
      m->files[i].len = ln;
      off += ln;
      strb_free(&rel);
    }
    m->nfiles = files->n;
    m->total = off;
  } else {
    m->nfiles = 1;
    m->files = xcalloc(1, sizeof(*m->files));
    m->files[0].rel = xstrdup(m->name);
    m->files[0].off = 0;
    m->files[0].len = (uint64_t)nint(info, "length", 0);
    m->total = m->files[0].len;
  }
  node *ul = ndget(info, "url-list");
  if (ul && ul->t == N_STR) add_str_list(&m->webseed, &m->nwebseed, ul->s, ul->slen);
  else if (ul && ul->t == N_LIST)
    for (size_t i = 0; i < ul->n; i++)
      if (ul->items[i]->t == N_STR)
        add_str_list(&m->webseed, &m->nwebseed, ul->items[i]->s, ul->items[i]->slen);

  if (meta) {
    node *ann = ndget(meta, "announce");
    if (ann && ann->t == N_STR) add_str_list(&m->announce, &m->nannounce, ann->s, ann->slen);
    node *al = ndget(meta, "announce-list");
    if (al && al->t == N_LIST)
      for (size_t i = 0; i < al->n; i++) {
        node *tier = al->items[i];
        if (tier->t == N_LIST)
          for (size_t j = 0; j < tier->n; j++)
            if (tier->items[j]->t == N_STR)
              add_str_list(&m->announce, &m->nannounce, tier->items[j]->s, tier->items[j]->slen);
      }
  }
  return 0;
}

/* ---------------- BEP 15 UDP tracker ---------------- */
static void ub32(unsigned char *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void ub64(unsigned char *p, uint64_t v) { for (int i = 7; i >= 0; i--) { p[i] = (unsigned char)(v & 0xff); v >>= 8; } }
static uint32_t gb32(const unsigned char *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t gb64(const unsigned char *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
  return v;
}

/* udp://host:port/announce → host/port */
static int udp_url_split(const char *url, char *host, size_t cap, int *port) {
  if (strncasecmp(url, "udp://", 6)) return -1;
  const char *p = url + 6;
  const char *slash = strchr(p, '/');
  size_t len = slash ? (size_t)(slash - p) : strlen(p);
  char auth[300];
  if (len == 0 || len >= sizeof auth) return -1;
  memcpy(auth, p, len);
  auth[len] = 0;
  char *colon = strrchr(auth, ':');
  *port = 1337;
  if (colon) { *port = atoi(colon + 1); *colon = 0; }
  if (auth[0] == '[') {
    char *rb = strchr(auth, ']');
    if (!rb) return -1;
    *rb = 0;
    snprintf(host, cap, "%s", auth + 1);
  } else {
    snprintf(host, cap, "%s", auth);
  }
  return (*port > 0) ? 0 : -1;
}

static int udp_tracker_conn(const char *host, int port, struct sockaddr_storage *sa, socklen_t *slen) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  char ps[16];
  snprintf(ps, sizeof ps, "%d", port);
  if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
  memcpy(sa, res->ai_addr, res->ai_addrlen);
  *slen = res->ai_addrlen;
  int fd = socket(res->ai_family, SOCK_DGRAM, 0);
  freeaddrinfo(res);
  return fd;
}

static int udp_roundtrip(int fd, const unsigned char *req, size_t rlen,
                         unsigned char *resp, size_t rcap) {
  if (send(fd, req, rlen, 0) != (ssize_t)rlen) return -1;
  ssize_t n = recv(fd, resp, rcap, 0);
  return n < 0 ? -1 : (int)n;
}

/* 交给 UDP tracker 的 announce：connect(16B) → announce(98B)，返回 peer 数 */
/* ---- okudp 本体 socket：STUN 拿真实映射端口，announce 与打洞都用这一个 ---- */
int g_okufd = -1;
static int g_okport = 0;
static char g_okip[64] = {0};

static int bt_stun_parse(const unsigned char *d, size_t n, struct sockaddr_in *out) {
  if (n < 20) return -1;
  size_t i = 20;
  while (i + 4 <= n) {
    unsigned t = ((unsigned)d[i] << 8) | d[i + 1];
    unsigned l = ((unsigned)d[i + 2] << 8) | d[i + 3];
    if (t == 0x0020 && l >= 8 && i + 12 <= n) {
      out->sin_family = AF_INET;
      out->sin_port = htons((unsigned short)((((unsigned)d[i + 6] << 8) | d[i + 7]) ^ 0x2112));
      out->sin_addr.s_addr = htonl((((unsigned)(d[i + 8] ^ 0x21)) << 24) |
                                   (((unsigned)(d[i + 9] ^ 0x12)) << 16) |
                                   (((unsigned)(d[i + 10] ^ 0xA4)) << 8) |
                                   ((unsigned)(d[i + 11] ^ 0x42)));
      return 0;
    }
    i += 4 + ((l + 3) & ~3u);
  }
  return -1;
}

static int bt_okudp_open(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in me;
  memset(&me, 0, sizeof(me));
  me.sin_family = AF_INET;
  me.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(fd, (struct sockaddr *)&me, sizeof(me)) != 0) { close(fd); return -1; }
  g_okufd = fd;
  g_okport = 0;
  struct timeval tv = {1, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  const char *sts[3] = {"stun.l.google.com:19302", "stun.cloudflare.com:3478",
                        "stun.l.google.com:19302"};
  const char *env = getenv("OKUDP_STUN");
  for (int r = 0; r < 3 && !g_okport; r++) {
    for (int si = 0; si < 3 && !g_okport; si++) {
      char host[256];
      snprintf(host, sizeof(host), "%s", env ? env : sts[si]);
      int sp = 19302;
      char *c = strrchr(host, ':');
      if (c) { sp = atoi(c + 1); *c = 0; }
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      sa.sin_port = htons((uint16_t)sp);
      struct hostent *he = gethostbyname(host);
      if (!he || he->h_addrtype != AF_INET) continue;
      memcpy(&sa.sin_addr, he->h_addr, 4);
      unsigned char req[20];
      req[0] = 0; req[1] = 1; req[2] = 0; req[3] = 0;
      req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;
      uint32_t rv = rand32();
      memcpy(req + 8, &rv, 4);
      memset(req + 12, 0x5a, 8);
      sendto(fd, req, 20, 0, (struct sockaddr *)&sa, sizeof(sa));
      unsigned char buf[1024];
      for (int k = 0; k < 2; k++) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 20) break;
        struct sockaddr_in mp;
        if (bt_stun_parse(buf, (size_t)n, &mp) == 0) {
          g_okport = ntohs(mp.sin_port);
          inet_ntop(AF_INET, &mp.sin_addr, g_okip, sizeof(g_okip));
          break;
        }
      }
    }
  }
  int fl = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  if (g_verbose) {
    char ip[64] = "?";
    if (g_okport) {
      /* 记录映射端口即可，IP 由 tracker 侧看源地址 */
      fprintf(stderr, "  okudp 本地端口映射: %d（announce 用这个端口）\n", g_okport);
      (void)ip;
    } else {
      fprintf(stderr, "  okudp STUN 未拿到映射，announce 退回 6881\n");
    }
  }
  return fd;
}

static size_t bt_announce_udp(bt_meta *m, const char *url, const char *peer_id, int port,
                              bt_peer *out, size_t maxout) {
  char host[300];
  int tport = 0;
  if (udp_url_split(url, host, sizeof host, &tport) != 0) return 0;
  struct sockaddr_storage sa;
  socklen_t slen = 0;
  int fd = udp_tracker_conn(host, tport, &sa, &slen);
  if (fd < 0) return 0;
  struct timeval tv = {3, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  if (connect(fd, (struct sockaddr *)&sa, slen) != 0) { close(fd); return 0; }

  unsigned char req[128], resp[2048];
  uint32_t txid = (uint32_t)(getpid() * 2654435761u) ^ (uint32_t)port;
  memset(req, 0, 16);
  ub64(req, 0x41727101980ULL);
  ub32(req + 8, 0);              /* action: connect */
  ub32(req + 12, txid);
  int n = udp_roundtrip(fd, req, 16, resp, sizeof resp);
  if (n < 16 || gb32(resp) != 0 || gb32(resp + 4) != txid) { close(fd); return 0; }
  uint64_t conn = gb64(resp + 8);

  memset(req, 0, 98);
  ub64(req, conn);
  ub32(req + 8, 1);              /* action: announce */
  ub32(req + 12, txid);
  memcpy(req + 16, m->infohash, 20);
  memcpy(req + 36, peer_id, 20);
  ub64(req + 56, 0);             /* downloaded */
  ub64(req + 64, (uint64_t)m->total);
  ub64(req + 72, 0);             /* uploaded */
  ub32(req + 80, 2);             /* event: started */
  ub32(req + 84, 0);             /* ip */
  ub32(req + 88, txid);          /* key */
  ub32(req + 92, (uint32_t)maxout);
  req[96] = (unsigned char)((port >> 8) & 0xff);
  req[97] = (unsigned char)(port & 0xff);

  n = udp_roundtrip(fd, req, 98, resp, sizeof resp);
  size_t nout = 0;
  if (n >= 20 && gb32(resp) == 1 && gb32(resp + 4) == txid) {
    for (int o = 20; o + 6 <= n && nout < maxout; o += 6) {
      const unsigned char *b = resp + o;
      snprintf(out[nout].ip, sizeof out[nout].ip, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
      out[nout].port = (b[4] << 8) | b[5];
      nout++;
    }
  }
  close(fd);
  return nout;
}

static size_t bt_announce(bt_meta *m, const char *peer_id, int port,
                          bt_peer *out, size_t maxout, int insecure) {
  size_t nout = 0;
  for (size_t i = 0; i < m->nannounce && nout < maxout; i++) {
    const char *url = m->announce[i];
    if (!strncasecmp(url, "udp://", 6)) {
      size_t got = bt_announce_udp(m, url, peer_id, port, out + nout, maxout - nout);
      if (g_verbose) fprintf(stderr, "  UDP tracker %s 给出 %zu 个对端\n", url, got);
      nout += got;
      continue;
    }
    if (strncasecmp(url, "http", 4)) continue;
    strb q;
    strb_init(&q);
    strb_adds(&q, url);
    strb_adds(&q, strchr(url, '?') ? "&" : "?");
    strb_adds(&q, "info_hash=");
    url_encode_binary((const char *)m->infohash, 20, &q);
    strb_printf(&q, "&peer_id=%s&port=%d&uploaded=0&downloaded=0&left=%llu"
                    "&compact=1&numwant=80&event=started",
                peer_id, port, (unsigned long long)m->total);
    http_opts o;
    memset(&o, 0, sizeof(o));
    o.insecure = insecure;
    o.timeout_ms = 15000;
    o.follow_redirects = 1;
    http_resp r;
    if (http_request(strb_str(&q), "GET", NULL, 0, NULL, &o, &r) != 0) {
      strb_free(&q);
      continue;
    }
    const char *p = strb_str(&r.body), *end = p + r.body.len;
    const char *nx = NULL;
    node *root = bdec(p, end, &nx);
    if (root) {
      node *peers = ndget(root, "peers");
      if (peers && peers->t == N_STR) {
        for (size_t k = 0; k + 6 <= peers->slen && nout < maxout; k += 6) {
          const unsigned char *b = (const unsigned char *)peers->s + k;
          snprintf(out[nout].ip, sizeof(out[nout].ip), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
          out[nout].port = (b[4] << 8) | b[5];
          nout++;
        }
      } else if (peers && peers->t == N_LIST) {
        for (size_t k = 0; k < peers->n && nout < maxout; k++) {
          const char *ip = nstr(peers->items[k], "ip", NULL);
          long long pt = nint(peers->items[k], "port", 0);
          if (!ip || pt <= 0) continue;
          snprintf(out[nout].ip, sizeof(out[nout].ip), "%s", ip);
          out[nout].port = (int)pt;
          nout++;
        }
      }
      nfree(root);
    }
    http_resp_free(&r);
    strb_free(&q);
  }
  return nout;
}

/* ---------------- peer 线协议（跑在 bts 上） ---------------- */
static int bt_read_msg(bts *s, strb *msg, int timeout_ms) {
  if (!bts_readable(s, timeout_ms)) return -1;
  unsigned char hdr[4];
  if (bts_read(s, hdr, 4) != 0) return -1;
  size_t len = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | hdr[3];
  if (len > 2 * 1024 * 1024) return -1;
  strb_free(msg);
  strb_init(msg);
  if (len) {
    char *buf = xmalloc(len);
    if (bts_read(s, buf, len) != 0) { free(buf); return -1; }
    strb_add(msg, buf, len);
    free(buf);
  }
  return 0;
}

static int bt_send(bts *s, unsigned char id, const void *pl, size_t plen) {
  unsigned char hdr[5];
  hdr[0] = (unsigned char)((plen + 1) >> 24);
  hdr[1] = (unsigned char)((plen + 1) >> 16);
  hdr[2] = (unsigned char)((plen + 1) >> 8);
  hdr[3] = (unsigned char)(plen + 1);
  hdr[4] = id;
  if (bts_write(s, hdr, 5) != 0) return -1;
  if (plen && bts_write(s, pl, plen) != 0) return -1;
  return 0;
}

static bts *bt_handshake(const bt_peer *peer, const unsigned char ih[20],
                         const char *peer_id, int use_utp, int allow_tcp) {
  (void)allow_tcp;
  bts *s = NULL;
  int only_utp = getenv("OKGET_UTP_ONLY") != NULL;
  if (!only_utp) s = bts_tcp(peer->ip, peer->port, 3000);
  if (!s && use_utp) s = bts_utp(peer->ip, peer->port, ih, 6000);
  if (!s) return NULL;
  unsigned char hs[68];
  hs[0] = 19;
  memcpy(hs + 1, "BitTorrent protocol", 19);
  memset(hs + 20, 0, 8);
  hs[25] |= 0x10;
  memcpy(hs + 28, ih, 20);
  memcpy(hs + 48, peer_id, 20);
  if (bts_write(s, hs, 68) != 0) { bts_close(s); return NULL; }
  unsigned char back[68];
  if (bts_read(s, back, 68) != 0) { bts_close(s); return NULL; }
  if (back[0] != 19 || memcmp(back + 1, "BitTorrent protocol", 19) ||
      memcmp(back + 28, ih, 20) != 0) {
    if (g_verbose) fprintf(stderr, "  握手被拒/不匹配 %s:%d\n", peer->ip, peer->port);
    bts_close(s);
    return NULL;
  }
  if (g_verbose) fprintf(stderr, "  握手成功 %s:%d\n", peer->ip, peer->port);
  return s;
}

static char *bt_fetch_info(bts *s, size_t *out_len, int timeout_ms) {
  strb msg;
  strb_init(&msg);
  size_t meta_size = 0;
  int their_ut_meta = 0;
  char *buf = NULL;
  size_t npieces = 0, got = 0;
  const char *decl = "d1:md11:ut_metadatai1ee13:metadata_sizei0e1:v11:okwebview-ce";
  size_t decllen = strlen(decl);
  {
    size_t total = decllen + 2;
    unsigned char hdr[5];
    hdr[0] = (unsigned char)(total >> 24);
    hdr[1] = (unsigned char)(total >> 16);
    hdr[2] = (unsigned char)(total >> 8);
    hdr[3] = (unsigned char)total;
    hdr[4] = 20;
    unsigned char *pkt = xmalloc(total + 5);
    memcpy(pkt, hdr, 5);
    pkt[5] = 0;
    memcpy(pkt + 6, decl, decllen);
    bts_write(s, pkt, total + 5);
    free(pkt);
  }

  for (int loop = 0; loop < 400; loop++) {
    if (bt_read_msg(s, &msg, timeout_ms) != 0) break;
    if (msg.len < 3) continue;
    unsigned char id = (unsigned char)strb_str(&msg)[0];
    if (id != 20) continue;
    unsigned char ext_id = (unsigned char)strb_str(&msg)[1];
    const char *pl = strb_str(&msg) + 2;
    size_t pll = msg.len - 2;
    if (ext_id == 0) {
      const char *nx = NULL;
      node *d = bdec(pl, pl + pll, &nx);
      if (d) {
        node *ms = ndget(d, "metadata_size");
        if (ms && ms->t == N_INT) meta_size = (size_t)ms->i;
        node *mm = ndget(d, "m");
        node *ut = mm ? ndget(mm, "ut_metadata") : NULL;
        if (ut && ut->t == N_INT) their_ut_meta = (int)ut->i;
        nfree(d);
      }
      if (meta_size && their_ut_meta) {
        npieces = (meta_size + 16383) / 16384;
        buf = xcalloc(npieces ? npieces : 1, 16384);
        for (size_t i = 0; i < npieces; i++) {
          char req[64];
          int n = snprintf(req, sizeof(req), "d8:msg_typei0e5:piecei%zuee", i);
          size_t total = (size_t)n + 2;
          unsigned char hdr[5];
          hdr[0] = (unsigned char)(total >> 24);
          hdr[1] = (unsigned char)(total >> 16);
          hdr[2] = (unsigned char)(total >> 8);
          hdr[3] = (unsigned char)total;
          hdr[4] = 20;
          unsigned char *pkt = xmalloc(total + 5);
          memcpy(pkt, hdr, 5);
          pkt[5] = (unsigned char)their_ut_meta;
          memcpy(pkt + 6, req, (size_t)n);
          bts_write(s, pkt, total + 5);
          free(pkt);
        }
      }
    } else if (ext_id == (unsigned char)their_ut_meta && pll > 2) {
      const char *nx = NULL;
      node *d = bdec(pl, pl + pll, &nx);
      if (d) {
        long long mt = nint(d, "msg_type", -1);
        long long pi = nint(d, "piece", -1);
        size_t hdrlen = (size_t)(nx - pl);
        if (mt == 1 && pi >= 0 && (size_t)pi < npieces) {
          size_t off = (size_t)pi * 16384;
          size_t len = pll - hdrlen;
          if (off + len <= meta_size) {
            if (!buf) buf = xcalloc(meta_size ? meta_size : 1, 1);
            memcpy(buf + off, nx, len);
            got++;
          }
        }
        nfree(d);
      }
    }
  }
  strb_free(&msg);
  if (buf && npieces && got >= npieces) {
    *out_len = meta_size;
    return buf;
  }
  free(buf);
  return NULL;
}

static int64_t piece_len_at(const bt_meta *m, size_t idx) {
  uint64_t off = (uint64_t)idx * m->piece_len;
  if (off >= m->total) return 0;
  uint64_t left = m->total - off;
  return (int64_t)(left > m->piece_len ? m->piece_len : left);
}

static int bt_open_files(const bt_meta *m, const char *outdir, int **fds) {
  *fds = xcalloc(m->nfiles ? m->nfiles : 1, sizeof(int));
  for (size_t i = 0; i < m->nfiles; i++) {
    char path[4096];
    if (outdir && outdir[0]) snprintf(path, sizeof(path), "%s/%s", outdir, m->files[i].rel);
    else snprintf(path, sizeof(path), "%s", m->files[i].rel);
    char dir[4096];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
      *slash = 0;
      mkdir_p(dir);
    }
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
      for (size_t j = 0; j < i; j++) close((*fds)[j]);
      free(*fds);
      *fds = NULL;
      return -1;
    }
    (*fds)[i] = fd;
  }
  return 0;
}

static int bt_write_at(const bt_meta *m, int *fds, uint64_t off, const char *data, size_t n) {
  size_t done = 0;
  while (done < n) {
    uint64_t pos = off + done;
    int hit = 0;
    for (size_t i = 0; i < m->nfiles; i++) {
      uint64_t s0 = m->files[i].off, s1 = s0 + m->files[i].len;
      if (pos >= s0 && pos < s1) {
        uint64_t rel = pos - s0;
        size_t take = (size_t)((s1 - pos) < (n - done) ? (s1 - pos) : (n - done));
        if (pwrite(fds[i], data + done, take, (off_t)rel) != (ssize_t)take) return -1;
        done += take;
        hit = 1;
        break;
      }
    }
    if (!hit) return -1;
  }
  return 0;
}

static int bt_read_at(const bt_meta *m, int *fds, uint64_t off, char *buf, size_t n) {
  size_t done = 0;
  while (done < n) {
    uint64_t pos = off + done;
    int hit = 0;
    for (size_t i = 0; i < m->nfiles; i++) {
      uint64_t s0 = m->files[i].off, s1 = s0 + m->files[i].len;
      if (pos >= s0 && pos < s1) {
        uint64_t rel = pos - s0;
        size_t take = (size_t)((s1 - pos) < (n - done) ? (s1 - pos) : (n - done));
        ssize_t got = pread(fds[i], buf + done, take, (off_t)rel);
        if (got != (ssize_t)take) return -1;
        done += take;
        hit = 1;
        break;
      }
    }
    if (!hit) return -1;
  }
  return 0;
}

static int bt_webseed_piece(const bt_meta *m, size_t idx, char *buf, int64_t plen,
                            int insecure) {
  if (!m->nwebseed || plen <= 0) return -1;
  uint64_t from = (uint64_t)idx * m->piece_len;
  uint64_t to = from + (uint64_t)plen - 1;
  for (size_t w = 0; w < m->nwebseed; w++) {
    strb url;
    strb_init(&url);
    strb_adds(&url, m->webseed[w]);
    size_t bl = url.len;
    if (bl && strb_str(&url)[bl - 1] == '/') strb_adds(&url, m->name);
    http_opts o;
    memset(&o, 0, sizeof(o));
    o.insecure = insecure;
    o.timeout_ms = 20000;
    http_conn c;
    if (http_conn_open(strb_str(&url), (long long)from, (long long)to, &o, &c) != 0) {
      strb_free(&url);
      continue;
    }
    int64_t got = 0;
    while (got < plen) {
      long long r = http_conn_read(&c, buf + got, (size_t)(plen - got));
      if (r <= 0) break;
      got += r;
    }
    http_conn_close(&c);
    strb_free(&url);
    if (got == plen) return 0;
  }
  return -1;
}

/* 与服务端一致的 okudp 文件 key：sha1("okudp-bt/1:" + infohash20 + 0x00 + rel) 前 16 字节 */
static void bt_okudp_key(const bt_meta *m, unsigned char out[16]) {
  const char *rel = (m->nfiles == 1 && m->files && m->files[0].rel) ? m->files[0].rel
                    : (m->name ? m->name : "");
  size_t rl = strlen(rel);
  size_t tl = 11 + 20 + 1 + rl;
  unsigned char *b = xcalloc(tl, 1);
  memcpy(b, "okudp-bt/1:", 11);
  memcpy(b + 11, m->infohash, 20);
  memcpy(b + 32, rel, rl);
  unsigned char full[20];
  sha1_buf(b, tl, full);
  free(b);
  memcpy(out, full, 16);
}

/* 向打洞信令查同一文件的 OKUDP 节点 */
static size_t bt_rv_lookup(const char *rv_spec, const unsigned char key[16],
                           bt_peer *out, size_t max, int timeout_ms) {
  char host[256];
  int port = 4666;
  snprintf(host, sizeof(host), "%s", rv_spec);
  char *c = strrchr(host, ':');
  if (c) { port = atoi(c + 1); *c = 0; }
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return 0;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return 0;
  unsigned char q[21];
  memcpy(q, "OKR1", 4);
  q[4] = 3;                       /* R_LOOKUP */
  memcpy(q + 5, key, 16);
  sendto(fd, q, 21, 0, (struct sockaddr *)&sa, sizeof(sa));
  size_t nout = 0;
  double t0 = now_mono();
  while (now_mono() - t0 < timeout_ms / 1000.0) {
    struct timeval tv = {0, 50000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      unsigned char buf[2048];
      ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
      if (n <= 0) break;
      if (n < 22 || memcmp(buf, "OKR1", 4) || buf[4] != 4) continue;
      size_t cnt = (unsigned char)buf[21];
      size_t off = 22;
      for (size_t i = 0; i < cnt && off + 6 <= (size_t)n && nout < max; i++, off += 6) {
        char ip[64];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", buf[off], buf[off + 1], buf[off + 2], buf[off + 3]);
        int p = (buf[off + 4] << 8) | buf[off + 5];
        if (!p) continue;
        snprintf(out[nout].ip, sizeof(out[nout].ip), "%s", ip);
        out[nout].port = p;
        nout++;
      }
    }
  }
  close(fd);
  return nout;
}

/* 先确认候选里谁是 OKUDP 节点：只对回了 OKU1 的地址优先走打洞，不对普通 BT peer 盲目打洞 */
static size_t bt_confirm_okudp(bt_peer *peers, size_t np, int timeout_ms,
                              const unsigned char *key, uint64_t want_size) {
  int own = 0;
  int fd = g_okufd;
  if (fd < 0) {
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct sockaddr_in me;
    memset(&me, 0, sizeof(me));
    me.sin_family = AF_INET;
    me.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&me, sizeof(me)) != 0) { close(fd); return 0; }
    own = 1;
  }
  /* HELLO 必须带 16 字节文件 key：服务端只对拥有该文件的对端回 HELLO_ACK，
     不带 key 的 13 字节 HELLO 服务端直接丢弃，确认就退化成盲扫 */
  unsigned char pkt[29];
  memcpy(pkt, "OKU1", 4);
  pkt[4] = 1;                     /* U_HELLO */
  uint32_t sid = (uint32_t)(rand32() | 1);
  memcpy(pkt + 5, &sid, 4);
  memset(pkt + 9, 0, 4);
  if (key) memcpy(pkt + 13, key, 16); else memset(pkt + 13, 0, 16);
  const size_t pklen = key ? 29 : 13;
  size_t sent = np < 200 ? np : 200;
  for (size_t i = 0; i < sent; i++) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)peers[i].port);
    if (inet_pton(AF_INET, peers[i].ip, &a.sin_addr) != 1) continue;
    sendto(fd, pkt, pklen, 0, (struct sockaddr *)&a, sizeof(a));
  }
  bt_peer ok[256];
  size_t nok = 0;
  double t0 = now_mono();
  double next_send = 0;
  while (now_mono() - t0 < timeout_ms / 1000.0) {
    if (now_mono() >= next_send) {
      for (size_t i = 0; i < sent; i++) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)peers[i].port);
        if (inet_pton(AF_INET, peers[i].ip, &a.sin_addr) != 1) continue;
        sendto(fd, pkt, pklen, 0, (struct sockaddr *)&a, sizeof(a));
      }
      next_send = now_mono() + 0.2;
    }
    struct timeval tv = {0, 50000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(fd, &rf);
    if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      unsigned char buf[2048];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
      if (n <= 0) break;
      if (n < 4 || memcmp(buf, "OKU1", 4)) continue;
      if (nok >= 256) continue;
      char ip[64];
      if (!inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip))) continue;
      if (n >= 31 && buf[4] == 2) {
        /* HELLO_ACK：只认文件大小与种子总长一致的对端，
           别的 OKUDP 节点也会回 ACK，但它没有这个文件 */
        uint64_t sz = 0;
        for (int k = 7; k >= 0; k--) sz = (sz << 8) | buf[13 + k];
        if (want_size && sz != want_size) {
          if (g_verbose)
            fprintf(stderr, "  跳过非本文件节点: %s:%u（%llu 字节）\n", ip,
                    (unsigned)ntohs(from.sin_port), (unsigned long long)sz);
          continue;
        }
      }
      int dup = 0;
      for (size_t k = 0; k < nok; k++)
        if (!strcmp(ok[k].ip, ip) && ok[k].port == (int)ntohs(from.sin_port)) dup = 1;
      if (dup) continue;
      snprintf(ok[nok].ip, sizeof(ok[nok].ip), "%s", ip);
      ok[nok].port = (int)ntohs(from.sin_port);
      nok++;
      if (g_verbose) fprintf(stderr, "  OKUDP 节点: %s:%d\n", ip, ok[nok - 1].port);
    }
  }
  if (own) close(fd);
  size_t head = 0;
  for (size_t k = 0; k < nok; k++)
    for (size_t i = head; i < np; i++)
      if (!strcmp(peers[i].ip, ok[k].ip) && peers[i].port == ok[k].port) {
        bt_peer t = peers[head];
        peers[head] = peers[i];
        peers[i] = t;
        head++;
        break;
      }
  return nok;
}

int okget_bt(const dl_opts *o) {
  bt_meta m;
  memset(&m, 0, sizeof(m));
  unsigned char *info_raw = NULL;
  size_t info_raw_len = 0;

  int use_utp = o->no_utp ? 0 : 1;
  int allow_tcp = o->allow_tcp || o->no_utp;
  int use_dht = o->no_dht ? 0 : 1;

  int magnet = !strncasecmp(o->url, "magnet:", 7);
  if (magnet) {
    unsigned char ih[20];
    char hexh[64] = {0}, dn[256] = {0};
    const char *p = o->url;
    while ((p = strstr(p, "xt="))) {
      const char *b = strcasestr(p, "btih:");
      if (b) {
        b += 5;
        size_t i = 0;
        while (b[i] && b[i] != '&' && i < sizeof(hexh) - 1) { hexh[i] = b[i]; i++; }
        hexh[i] = 0;
        break;
      }
      p += 3;
    }
    const char *d = strstr(o->url, "dn=");
    if (d) {
      d += 3;
      size_t i = 0;
      while (d[i] && d[i] != '&' && i < sizeof(dn) - 1) { dn[i] = d[i]; i++; }
      dn[i] = 0;
    }
    if (strlen(hexh) != 40) { fprintf(stderr, "磁力链接的 btih 长度不对\n"); return -1; }
    for (int i = 0; i < 20; i++) {
      char two[3] = {hexh[i * 2], hexh[i * 2 + 1], 0};
      ih[i] = (unsigned char)strtoul(two, NULL, 16);
    }
    const char *t = o->url;
    while ((t = strstr(t, "tr="))) {
      t += 3;
      size_t i = 0;
      char tmp[1024];
      while (t[i] && t[i] != '&' && i + 1 < sizeof(tmp)) { tmp[i] = t[i]; i++; }
      tmp[i] = 0;
      strb dec;
      strb_init(&dec);
      url_decode_into(tmp, &dec);
      add_str_list(&m.announce, &m.nannounce, strb_str(&dec), dec.len);
      strb_free(&dec);
    }
    m.name = xstrdup(dn[0] ? dn : "download");
    memcpy(m.infohash, ih, 20);

    char peer_id[24];
    snprintf(peer_id, sizeof(peer_id), "-OK0001-%012d", (int)(rand32() % 1000000000));
    bt_peer peers[256];
    if (o->via_okudp && g_okufd < 0) bt_okudp_open();
    size_t np = bt_announce(&m, peer_id, (o->via_okudp && g_okport) ? g_okport : 6881,
                            peers, 256, o->insecure);
    fprintf(stderr, "  磁力链接：tracker 给出 peer %zu 个\n", np);
    if (use_dht) {
      dht_cli *dc = dht_start(ih, 0, g_verbose);
      if (dc) {
        np += dht_find_peers(dc, peers + np, 256 - np, 8000);
        dht_stop(dc);
      }
    }
    int got_meta = 0;
    for (size_t i = 0; i < np && i < 60 && !got_meta; i++) {
      bts *s = bt_handshake(&peers[i], ih, peer_id, use_utp, allow_tcp);
      if (!s) continue;
      size_t ml = 0;
      char *raw = bt_fetch_info(s, &ml, 15000);
      bts_close(s);
      if (!raw) continue;
      unsigned char h[20];
      sha1_buf(raw, ml, h);
      if (memcmp(h, ih, 20)) { free(raw); continue; }
      const char *nx = NULL;
      node *info = bdec(raw, raw + ml, &nx);
      if (!info || info->t != N_DICT) { free(raw); continue; }
      if (bt_meta_from_info(&m, info, raw, ml, NULL) != 0) { nfree(info); free(raw); continue; }
      nfree(info);
      info_raw = (unsigned char *)raw;
      info_raw_len = ml;
      got_meta = 1;
      fprintf(stderr, "  元数据取到：%s（%zu 个分片）\n", m.name, m.n_pieces);
    }
    if (!got_meta) { fprintf(stderr, "没有从 peer 取到元数据\n"); bt_meta_free(&m); return -1; }
  } else {
    strb data;
    strb_init(&data);
    FILE *f = fopen(o->url, "rb");
    if (!f) { fprintf(stderr, "打不开种子文件: %s\n", o->url); return -1; }
    char buf[65536];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) strb_add(&data, buf, r);
    fclose(f);
    const char *p = strb_str(&data), *end = p + data.len;
    const char *nx = NULL;
    node *meta = bdec(p, end, &nx);
    if (!meta || meta->t != N_DICT) { fprintf(stderr, "不是有效 torrent\n"); strb_free(&data); return -1; }
    node *info = ndget(meta, "info");
    if (!info) { fprintf(stderr, "缺少 info，不是有效 torrent\n"); nfree(meta); strb_free(&data); return -1; }
    const char *ip = strstr(p, "4:info");
    if (!ip) { nfree(meta); strb_free(&data); return -1; }
    ip += 6;
    const char *tmp = NULL;
    node *probe = bdec(ip, end, &tmp);
    if (!probe) { nfree(meta); strb_free(&data); return -1; }
    info_raw_len = (size_t)(tmp - ip);
    nfree(probe);
    info_raw = xmalloc(info_raw_len);
    memcpy(info_raw, ip, info_raw_len);
    if (bt_meta_from_info(&m, info, (const char *)info_raw, info_raw_len, meta) != 0) {
      fprintf(stderr, "种子元数据不完整\n");
      nfree(meta);
      strb_free(&data);
      return -1;
    }
    nfree(meta);
    strb_free(&data);
  }

  size_t n_pieces = m.n_pieces;
  fprintf(stderr, "BT 文件: %s 共 %llu 字节 %zu 分片（%u 字节/片）%s\n", m.name,
          (unsigned long long)m.total, n_pieces, m.piece_len,
          m.nwebseed ? "  [有 webseed]" : "");

  const char *outdir = o->output ? o->output : ".";
  int *fds = NULL;
  if (bt_open_files(&m, outdir, &fds) != 0) { fprintf(stderr, "创建文件失败\n"); bt_meta_free(&m); return -1; }

  unsigned char *have = xcalloc(n_pieces ? n_pieces : 1, 1);
  size_t have_n = 0;
  if (o->resume) {
    for (size_t i = 0; i < n_pieces; i++) {
      int64_t plen = piece_len_at(&m, i);
      if (plen <= 0) continue;
      char *buf = xmalloc((size_t)plen);
      if (bt_read_at(&m, fds, (uint64_t)i * m.piece_len, buf, (size_t)plen) == 0) {
        unsigned char h[20];
        sha1_buf(buf, (size_t)plen, h);
        if (!memcmp(h, m.pieces + i * 20, 20)) { have[i] = 1; have_n++; }
      }
      free(buf);
    }
    if (have_n) fprintf(stderr, "  已有 %zu/%zu 分片校验通过\n", have_n, n_pieces);
  }

  char peer_id[24];
  snprintf(peer_id, sizeof(peer_id), "-OK0001-%012d", (int)(rand32() % 1000000000));
  bt_peer peers[512];
  if (o->via_okudp && g_okufd < 0) bt_okudp_open();
  size_t np = bt_announce(&m, peer_id, (o->via_okudp && g_okport) ? g_okport : 6881,
                          peers, 256, o->insecure);
  fprintf(stderr, "  tracker peer %zu 个\n", np);

  /* okudp 专用通告：infohash=sha1("okudp/1:"+文件key)、端口=STUN 映射端口，
     与服务端 okudp 通告同一个 infohash，才能在同一批 tracker 上相遇 */
  if (o->via_okudp && g_okport) {
    unsigned char key[16];
    bt_okudp_key(&m, key);
    unsigned char *bb = xcalloc(8 + 16, 1);
    memcpy(bb, "okudp/1:", 8);
    memcpy(bb + 8, key, 16);
    unsigned char oih[20];
    sha1_buf(bb, 24, oih);
    free(bb);
    {
      const char *rl = (m.nfiles == 1 && m.files && m.files[0].rel) ? m.files[0].rel
                      : (m.name ? m.name : "");
      fprintf(stderr, "  okudp rel=[%s] nf=%zu ih=", rl, m.nfiles);
      for (int q = 0; q < 20; q++) fprintf(stderr, "%02x", m.infohash[q]);
      fprintf(stderr, " key=%02x%02x%02x%02x IH=%02x%02x%02x%02x\n",
              key[0], key[1], key[2], key[3], oih[0], oih[1], oih[2], oih[3]);
    }
    bt_meta m2 = m;
    memcpy(m2.infohash, oih, 20);
    size_t n2 = bt_announce(&m2, peer_id, g_okport, peers + np, 512 - np, o->insecure);
    if (n2) fprintf(stderr, "  okudp 通告: 拿到 %zu 个 OKUDP 候选（端口 %d）\n", n2, g_okport);
    np += n2;
  }

  lsd_sock *lsd = lsd_start(m.infohash, 6881, g_verbose);
  if (lsd) {
    lsd_announce(lsd);
    size_t n = lsd_collect(lsd, peers + np, 512 - np);
    if (n) fprintf(stderr, "  LSD peer %zu 个\n", n);
    np += n;
  }
  if (use_dht) {
    dht_cli *dc = dht_start(m.infohash, 0, g_verbose);
    if (dc) {
      size_t n = dht_find_peers(dc, peers + np, 512 - np, 8000);
      if (n) fprintf(stderr, "  DHT peer %zu 个\n", n);
      np += n;
      dht_announce_peer(dc, 6881);
      dht_stop(dc);
    }
  }
  if (o->bt_peer) {
    size_t start = np;
    char *copy = xstrdup(o->bt_peer);
    char *save = NULL;
    for (char *t = strtok_r(copy, ", ", &save); t && np < 512; t = strtok_r(NULL, ", ", &save)) {
      char host[128];
      int port = 0;
      if (sscanf(t, "%127[^:]:%d", host, &port) == 2) {
        snprintf(peers[np].ip, sizeof(peers[np].ip), "%.*s", (int)sizeof(peers[np].ip) - 1, host);
        peers[np].port = port;
        np++;
      }
    }
    free(copy);
    size_t nm = np - start;
    if (nm > 64) nm = 64;
    if (nm && start) {                 /* 手动指定的 peer 优先试 */
      bt_peer tmp[64];
      memcpy(tmp, peers + start, nm * sizeof(bt_peer));
      memmove(peers + nm, peers, start * sizeof(bt_peer));
      memcpy(peers, tmp, nm * sizeof(bt_peer));
    }
  }
  fprintf(stderr, "  待尝试 peer %zu 个\n", np);

  /* 先确认候选里有没有 OKUDP 节点：先问信令，再对候选逐个探测，确认的排到最前 */
  if (o->via_okudp && np > 0) {
    const char *rv = o->okudp_rv ? o->okudp_rv : getenv("OKUDP_RENDEZVOUS");
    if (rv && *rv && np < 500) {
      unsigned char key[16];
      bt_okudp_key(&m, key);
      size_t nr = bt_rv_lookup(rv, key, peers + np, 512 - np, 900);
      if (nr) {
        fprintf(stderr, "  信令候选: %zu 个（key %02x%02x%02x%02x）\n", nr, key[0], key[1], key[2], key[3]);
        np += nr;
      }
    }
    unsigned char ck[16];
    bt_okudp_key(&m, ck);
    size_t nok = bt_confirm_okudp(peers, np, 15000, ck, m.total);
    fprintf(stderr, "  OKUDP 节点确认（带文件 key）: %zu 个（候选 %zu 个）\n", nok, np);
    /* 确认到对端后直接用 okudp 协议拉文件：NAT 后 TCP 的 BT 路径打不进去 */
    if (nok > 0) {
      unsigned char k2[16];
      bt_okudp_key(&m, k2);
      const bt_peer *t = NULL;
      for (size_t i = 0; i < nok && i < np; i++) {
        int self = (peers[i].port == g_okport) && g_okip[0] && !strcmp(peers[i].ip, g_okip);
        if (self) continue;
        t = &peers[i];
        break;
      }
      if (t) {
        char hx[33];
        for (int q = 0; q < 16; q++) snprintf(hx + q * 2, 3, "%02x", k2[q]);
        char url[600];
        snprintf(url, sizeof(url), "okudp://%s@%s:%d/%s", hx, t->ip, t->port,
                 m.name ? m.name : "download.bin");
        /* 把全部已确认对端一起带进数据面：只挂一个节点时，
           遇上不应答哈希请求的节点就整轮空转 */
        char src_list[512];
        size_t so = 0;
        int cnt = 0;
        src_list[0] = 0;
        for (size_t i = 0; i < nok && i < np; i++) {
          int self2 = (peers[i].port == g_okport) && g_okip[0] && !strcmp(peers[i].ip, g_okip);
          if (self2) continue;
          if (so + 32 < sizeof(src_list))
            so += (size_t)snprintf(src_list + so, sizeof(src_list) - so, "%s%s:%d",
                                   cnt ? "," : "", peers[i].ip, peers[i].port);
          cnt++;
        }
        fprintf(stderr, "  okudp 数据面: 经 %d 个对端拉取（首选 %s:%d）\n", cnt, t->ip, t->port);
        dl_opts sub = *o;
        sub.url = url;
        if (cnt > 1) sub.okudp_source = src_list;
        int r = okget_okudp(&sub);
        if (r == 0) return 0;
        fprintf(stderr, "  okudp 数据面返回 %d，继续尝试 BT 路径\n", r);
      } else {
        fprintf(stderr, "  okudp 数据面: 确认的都是自己（%s:%d），无外部对端\n", g_okip, g_okport);
      }
    }
  }

  size_t remaining = n_pieces - have_n;
  size_t done = have_n;
  int ok = (remaining == 0);

  for (size_t pi = 0; pi < np && remaining > 0 && pi < 80; pi++) {
    bts *s = bt_handshake(&peers[pi], m.infohash, peer_id, use_utp, allow_tcp);
    if (!s) continue;
    if (g_verbose) fprintf(stderr, "  发 interested 给 %s:%d\n", peers[pi].ip, peers[pi].port);
    bt_send(s, 2, NULL, 0);
    strb msg;
    strb_init(&msg);
    int choked = 1;
    for (int k = 0; k < 40; k++) {
      if (bt_read_msg(s, &msg, 10000) != 0) break;
      if (!msg.len) continue;
      unsigned char id = (unsigned char)strb_str(&msg)[0];
      if (id == 1) choked = 0;
      if (id == 0) choked = 1;
      if (!choked) break;
    }
    if (choked) {
      if (g_verbose) fprintf(stderr, "  一直 choke，放弃该 peer\n");
      strb_free(&msg);
      bts_close(s);
      continue;
    }
    if (g_verbose) fprintf(stderr, "  已 unchoke，开始拉分片\n");

    for (size_t idx = 0; idx < n_pieces && remaining > 0; idx++) {
      if (have[idx]) continue;
      int64_t plen = piece_len_at(&m, idx);
      if (plen <= 0) continue;
      size_t nblocks = ((size_t)plen + BT_BLOCK - 1) / BT_BLOCK;
      char *buf = xcalloc((size_t)plen, 1);
      char *got = xcalloc(nblocks, 1);
      /* 整片一次性把请求发出去，允许对端乱序、重发 */
      for (size_t b = 0; b < nblocks; b++) {
        size_t off = b * BT_BLOCK;
        size_t blk = (size_t)plen - off;
        if (blk > BT_BLOCK) blk = BT_BLOCK;
        unsigned char req[12];
        uint32_t o = (uint32_t)off;
        req[0] = (unsigned char)(idx >> 24); req[1] = (unsigned char)(idx >> 16);
        req[2] = (unsigned char)(idx >> 8); req[3] = (unsigned char)idx;
        req[4] = (unsigned char)(o >> 24); req[5] = (unsigned char)(o >> 16);
        req[6] = (unsigned char)(o >> 8); req[7] = (unsigned char)o;
        req[8] = (unsigned char)(blk >> 24); req[9] = (unsigned char)(blk >> 16);
        req[10] = (unsigned char)(blk >> 8); req[11] = (unsigned char)blk;
        if (bt_send(s, 6, req, sizeof(req)) != 0) break;
      }
      size_t need = nblocks, try_i = 0;
      int failed = 0;
      while (need > 0 && try_i < nblocks + 16) {
        try_i++;
        if (bt_read_msg(s, &msg, 12000) != 0) {
          if (g_verbose) fprintf(stderr, "  分片 %zu 读消息失败（第 %zu 次）\n", idx, try_i);
          failed = 1;
          break;
        }
        if (msg.len < 9) continue;
        unsigned char id = (unsigned char)strb_str(&msg)[0];
        if (id == 0) {
          if (g_verbose) fprintf(stderr, "  分片 %zu 被 choke\n", idx);
          failed = 1;
          break;
        }
        if (id != 7) continue;
        uint32_t midx = ((uint32_t)(unsigned char)strb_str(&msg)[1] << 24) |
                        ((uint32_t)(unsigned char)strb_str(&msg)[2] << 16) |
                        ((uint32_t)(unsigned char)strb_str(&msg)[3] << 8) |
                        (uint32_t)(unsigned char)strb_str(&msg)[4];
        uint32_t moff = ((uint32_t)(unsigned char)strb_str(&msg)[5] << 24) |
                        ((uint32_t)(unsigned char)strb_str(&msg)[6] << 16) |
                        ((uint32_t)(unsigned char)strb_str(&msg)[7] << 8) |
                        (uint32_t)(unsigned char)strb_str(&msg)[8];
        if (midx != idx) continue;
        uint64_t base = (uint64_t)moff;
        if (base >= (uint64_t)plen) continue;
        size_t b = (size_t)(base / BT_BLOCK);
        if (b < nblocks && !got[b]) {
          size_t have_in = msg.len - 9;
          if (base + have_in > (uint64_t)plen) have_in = (size_t)((uint64_t)plen - base);
          memcpy(buf + base, strb_str(&msg) + 9, have_in);
          got[b] = 1;
          need--;
        }
      }
      if (g_verbose) fprintf(stderr, "  分片 %zu: 块 %zu/%zu 收齐（尝试 %zu 次）\n", idx,
                             nblocks - need, nblocks, try_i);
      if (need > 0) failed = 1;
      free(got);
      if (failed) {
        if (m.nwebseed && bt_webseed_piece(&m, idx, buf, plen, o->insecure) == 0) {
          unsigned char h[20];
          sha1_buf(buf, (size_t)plen, h);
          if (!memcmp(h, m.pieces + idx * 20, 20) &&
              bt_write_at(&m, fds, (uint64_t)idx * m.piece_len, buf, (size_t)plen) == 0) {
            have[idx] = 1;
            done++;
            remaining--;
          }
        }
        free(buf);
        break;
      }
      unsigned char h[20];
      sha1_buf(buf, (size_t)plen, h);
      if (memcmp(h, m.pieces + idx * 20, 20)) {
        if (g_verbose)
          fprintf(stderr, "  分片 %zu 校验失败（得 %02x%02x%02x%02x 期望 %02x%02x%02x%02x）\n",
                  idx, h[0], h[1], h[2], h[3], m.pieces[idx * 20], m.pieces[idx * 20 + 1],
                  m.pieces[idx * 20 + 2], m.pieces[idx * 20 + 3]);
        free(buf);
        continue;
      }
      if (bt_write_at(&m, fds, (uint64_t)idx * m.piece_len, buf, (size_t)plen) != 0) {
        fprintf(stderr, "  写盘失败\n");
        free(buf);
        break;
      }
      have[idx] = 1;
      done++;
      remaining--;
      if (done % 4 == 0 || remaining == 0)
        fprintf(stderr, "\r  BT %zu/%zu 分片 %.1f%%", done, n_pieces,
                n_pieces ? 100.0 * done / n_pieces : 0);
      free(buf);
      if (o->bt_pieces && done >= (size_t)o->bt_pieces) break;
    }
    strb_free(&msg);
    bts_close(s);
    if (remaining == 0) break;
  }

  if (remaining > 0 && m.nwebseed) {
    fprintf(stderr, "  剩余 %zu 分片改用 webseed\n", remaining);
    for (size_t idx = 0; idx < n_pieces && remaining > 0; idx++) {
      if (have[idx]) continue;
      int64_t plen = piece_len_at(&m, idx);
      if (plen <= 0) continue;
      char *buf = xmalloc((size_t)plen);
      if (bt_webseed_piece(&m, idx, buf, plen, o->insecure) == 0) {
        unsigned char h[20];
        sha1_buf(buf, (size_t)plen, h);
        if (!memcmp(h, m.pieces + idx * 20, 20) &&
            bt_write_at(&m, fds, (uint64_t)idx * m.piece_len, buf, (size_t)plen) == 0) {
          have[idx] = 1;
          done++;
          remaining--;
        }
      }
      free(buf);
    }
  }
  fprintf(stderr, "\n");

  ok = (remaining == 0);
  if (ok && o->bt_seed > 0) {
    fprintf(stderr, "  做种 %d 秒…\n", o->bt_seed);
    sleep((unsigned)o->bt_seed);
  }
  if (lsd) lsd_stop(lsd);
  for (size_t i = 0; i < m.nfiles; i++) close(fds[i]);
  free(fds);
  free(have);
  free(info_raw);
  bt_meta_free(&m);

  if (ok) {
    fprintf(stderr, "BT 完成\nOKGET-OK\n");
    return 0;
  }
  fprintf(stderr, "BT 未完成（已下 %zu/%zu 分片）\nOKGET-FAIL\n", done, n_pieces);
  return -1;
}
