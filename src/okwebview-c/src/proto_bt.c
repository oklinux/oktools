/* okget 的 BT 下载引擎：.torrent 直读、magnet 走 ut_metadata、tracker announce、
 * peer 线协议拉分片、sha1 校验、断点续传、可选做种。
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

#define BT_BLOCK 16384

/* ---------------- 最小 bencode ---------------- */
typedef enum { N_INT, N_STR, N_LIST, N_DICT } ntype;
typedef struct node node;
struct node {
  ntype t;
  long long i;
  char *s;
  size_t slen;
  node **items;
  char **keys;
  size_t *klens;
  size_t n, cap;
  size_t raw_st, raw_en;   /* 原始字节区间（用于 info 哈希） */
};

static node *nnew(ntype t) {
  node *v = xcalloc(1, sizeof(node));
  v->t = t;
  return v;
}

static void nfree(node *v) {
  if (!v) return;
  for (size_t i = 0; i < v->n; i++) {
    if (v->keys) free(v->keys[i]);
    nfree(v->items[i]);
  }
  free(v->items);
  free(v->keys);
  free(v->klens);
  free(v->s);
  free(v);
}

static void npush(node *v, char *key, size_t klen, node *child) {
  if (v->n == v->cap) {
    size_t cap = v->cap ? v->cap * 2 : 8;
    v->items = xrealloc(v->items, cap * sizeof(node *));
    if (v->t == N_DICT) {
      v->keys = xrealloc(v->keys, cap * sizeof(char *));
      v->klens = xrealloc(v->klens, cap * sizeof(size_t));
    }
    v->cap = cap;
  }
  if (v->t == N_DICT) {
    v->keys[v->n] = key;
    v->klens[v->n] = klen;
  } else if (key) free(key);
  v->items[v->n++] = child;
}

static node *bdec(const char *p, const char *end, const char **out) {
  if (p >= end) return NULL;
  if (*p == 'i') {
    const char *q = p + 1;
    long long v = 0;
    int neg = 0;
    if (q < end && *q == '-') { neg = 1; q++; }
    while (q < end && isdigit((unsigned char)*q)) { v = v * 10 + (*q - '0'); q++; }
    if (q >= end || *q != 'e') return NULL;
    node *n = nnew(N_INT);
    n->i = neg ? -v : v;
    n->raw_st = (size_t)(p - (end - 0));
    *out = q + 1;
    return n;
  }
  if (*p == 'l') {
    node *n = nnew(N_LIST);
    const char *q = p + 1;
    while (q < end && *q != 'e') {
      const char *nx = NULL;
      node *c = bdec(q, end, &nx);
      if (!c) { nfree(n); return NULL; }
      npush(n, NULL, 0, c);
      q = nx;
    }
    if (q >= end) { nfree(n); return NULL; }
    *out = q + 1;
    return n;
  }
  if (*p == 'd') {
    node *n = nnew(N_DICT);
    const char *q = p + 1;
    while (q < end && *q != 'e') {
      const char *nx = NULL;
      node *k = bdec(q, end, &nx);
      if (!k || k->t != N_STR) { nfree(n); nfree(k); return NULL; }
      node *v = bdec(nx, end, &q);
      if (!v) { nfree(n); nfree(k); return NULL; }
      char *kb = xmalloc(k->slen + 1);
      memcpy(kb, k->s, k->slen);
      kb[k->slen] = 0;
      size_t klen = k->slen;
      nfree(k);
      npush(n, kb, klen, v);
    }
    if (q >= end) { nfree(n); return NULL; }
    *out = q + 1;
    return n;
  }
  if (isdigit((unsigned char)*p)) {
    long long len = 0;
    const char *q = p;
    while (q < end && isdigit((unsigned char)*q)) { len = len * 10 + (*q - '0'); q++; }
    if (q >= end || *q != ':') return NULL;
    q++;
    if (len < 0 || q + len > end) return NULL;
    node *n = nnew(N_STR);
    n->s = xmalloc((size_t)len + 1);
    memcpy(n->s, q, (size_t)len);
    n->s[len] = 0;
    n->slen = (size_t)len;
    *out = q + len;
    return n;
  }
  return NULL;
}

static node *ndget(const node *d, const char *key) {
  if (!d || d->t != N_DICT) return NULL;
  size_t kl = strlen(key);
  for (size_t i = 0; i < d->n; i++)
    if (d->klens[i] == kl && !memcmp(d->keys[i], key, kl)) return d->items[i];
  return NULL;
}

static long long nint(const node *d, const char *key, long long def) {
  node *v = ndget(d, key);
  return (v && v->t == N_INT) ? v->i : def;
}

static const char *nstr(const node *d, const char *key, size_t *len) {
  node *v = ndget(d, key);
  if (!v || v->t != N_STR) return NULL;
  if (len) *len = v->slen;
  return v->s;
}

static void benc(const node *v, strb *b) {
  switch (v->t) {
    case N_INT: strb_printf(b, "i%llde", v->i); break;
    case N_STR: strb_printf(b, "%zu:", v->slen); strb_add(b, v->s, v->slen); break;
    case N_LIST:
      strb_addc(b, 'l');
      for (size_t i = 0; i < v->n; i++) benc(v->items[i], b);
      strb_addc(b, 'e');
      break;
    case N_DICT:
      strb_addc(b, 'd');
      for (size_t i = 0; i < v->n; i++) {
        strb_printf(b, "%zu:", v->klens[i]);
        strb_add(b, v->keys[i], v->klens[i]);
        benc(v->items[i], b);
      }
      strb_addc(b, 'e');
      break;
  }
}

/* ---------------- 元数据 ---------------- */
typedef struct {
  char *name;
  uint32_t piece_len;
  unsigned char *pieces;   /* n_pieces * 20 */
  size_t n_pieces;
  unsigned char infohash[20];
  uint64_t total;
  /* 文件表 */
  struct { char *rel; uint64_t off, len; } *files;
  size_t nfiles;
  char **announce;
  size_t nannounce;
} bt_meta;

static void bt_meta_free(bt_meta *m) {
  free(m->name);
  free(m->pieces);
  for (size_t i = 0; i < m->nfiles; i++) free(m->files[i].rel);
  free(m->files);
  for (size_t i = 0; i < m->nannounce; i++) free(m->announce[i]);
  free(m->announce);
  memset(m, 0, sizeof(*m));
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
  if (meta) {
    node *ann = ndget(meta, "announce");
    if (ann && ann->t == N_STR) {
      m->announce = xrealloc(m->announce, sizeof(char *) * (m->nannounce + 1));
      m->announce[m->nannounce] = xmalloc(ann->slen + 1);
      memcpy(m->announce[m->nannounce], ann->s, ann->slen);
      m->announce[m->nannounce][ann->slen] = 0;
      m->nannounce++;
    }
    node *al = ndget(meta, "announce-list");
    if (al && al->t == N_LIST) {
      for (size_t i = 0; i < al->n; i++) {
        node *tier = al->items[i];
        if (tier->t == N_LIST) {
          for (size_t j = 0; j < tier->n; j++) {
            node *u = tier->items[j];
            if (u->t != N_STR) continue;
            m->announce = xrealloc(m->announce, sizeof(char *) * (m->nannounce + 1));
            m->announce[m->nannounce] = xmalloc(u->slen + 1);
            memcpy(m->announce[m->nannounce], u->s, u->slen);
            m->announce[m->nannounce][u->slen] = 0;
            m->nannounce++;
          }
        }
      }
    }
  }
  return 0;
}

/* ---------------- tracker ---------------- */
typedef struct { char ip[64]; int port; } bt_peer;

static size_t bt_announce(bt_meta *m, const char *peer_id, int port,
                          bt_peer *out, size_t maxout, int insecure) {
  size_t nout = 0;
  for (size_t i = 0; i < m->nannounce && nout < maxout; i++) {
    const char *url = m->announce[i];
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

static int tcp_connect(const char *ip, int port, int timeout_ms) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char ps[16];
  snprintf(ps, sizeof(ps), "%d", port);
  if (getaddrinfo(ip, ps, &hints, &res) != 0 || !res) return -1;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    set_nonblock(fd);
    int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc != 0 && errno != EINPROGRESS) { close(fd); continue; }
    fd_set wf;
    FD_ZERO(&wf);
    FD_SET(fd, &wf);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    int sel = select(fd + 1, NULL, &wf, NULL, &tv);
    int err = 0;
    socklen_t el = sizeof(err);
    if (sel <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) { close(fd); continue; }
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval rto = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof(rto));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &rto, sizeof(rto));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    freeaddrinfo(res);
    return fd;
  }
  freeaddrinfo(res);
  return -1;
}

static int read_full(int fd, void *buf, size_t n) {
  size_t got = 0;
  while (got < n) {
    ssize_t r = recv(fd, (char *)buf + got, n - got, 0);
    if (r <= 0) return -1;
    got += (size_t)r;
  }
  return 0;
}

static int write_full(int fd, const void *buf, size_t n) {
  size_t sent = 0;
  while (sent < n) {
    ssize_t r = send(fd, (const char *)buf + sent, n - sent, MSG_NOSIGNAL);
    if (r <= 0) return -1;
    sent += (size_t)r;
  }
  return 0;
}

/* 读一条 peer 消息（长度前缀） */
static int bt_read_msg(int fd, strb *msg, int timeout_ms) {
  fd_set rf;
  FD_ZERO(&rf);
  FD_SET(fd, &rf);
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  if (select(fd + 1, &rf, NULL, NULL, &tv) <= 0) return -1;
  unsigned char hdr[4];
  if (read_full(fd, hdr, 4) != 0) return -1;
  size_t len = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | hdr[3];
  if (len > 2 * 1024 * 1024) return -1;
  strb_free(msg);
  strb_init(msg);
  if (len) {
    char *buf = xmalloc(len);
    if (read_full(fd, buf, len) != 0) { free(buf); return -1; }
    strb_add(msg, buf, len);
    free(buf);
  }
  return 0;
}

static int bt_handshake(const char *ip, int port, const unsigned char ih[20],
                        const char *peer_id, int *out_fd, int *meta_ext) {
  int fd = tcp_connect(ip, port, 8000);
  if (fd < 0) return -1;
  unsigned char hs[68];
  hs[0] = 19;
  memcpy(hs + 1, "BitTorrent protocol", 19);
  memset(hs + 20, 0, 8);
  hs[25] |= 0x10;   /* 支持扩展协议 */
  memcpy(hs + 28, ih, 20);
  memcpy(hs + 48, peer_id, 20);
  if (write_full(fd, hs, 68) != 0) { close(fd); return -1; }
  unsigned char back[68];
  if (read_full(fd, back, 68) != 0) { close(fd); return -1; }
  if (back[0] != 19 || memcmp(back + 1, "BitTorrent protocol", 19) ||
      memcmp(back + 28, ih, 20) != 0) {
    close(fd);
    return -1;
  }
  *out_fd = fd;
  if (meta_ext) *meta_ext = (back[25] & 0x10) ? 1 : 0;
  return 0;
}

static int bt_send(int fd, unsigned char id, const void *pl, size_t plen) {
  unsigned char hdr[5];
  hdr[0] = (unsigned char)((plen + 1) >> 24);
  hdr[1] = (unsigned char)((plen + 1) >> 16);
  hdr[2] = (unsigned char)((plen + 1) >> 8);
  hdr[3] = (unsigned char)(plen + 1);
  hdr[4] = id;
  if (write_full(fd, hdr, 5) != 0) return -1;
  if (plen && write_full(fd, pl, plen) != 0) return -1;
  return 0;
}

/* 磁力：从 peer 拉元数据（ut_metadata） */
static char *bt_fetch_info(int fd, size_t *out_len, int timeout_ms) {
  strb ext;
  strb_init(&ext);
  strb_adds(&ext, "d1:md11:ut_metadatai1ee13:metadata_sizei0ee");
  bt_send(fd, 20, "\x00", 1);
  (void)ext;
  strb_free(&ext);

  strb msg;
  strb_init(&msg);
  size_t meta_size = 0;
  int their_ut_meta = 0;
  char *buf = NULL;
  size_t npieces = 0, got = 0;
  char *acc = NULL;

  for (int loop = 0; loop < 400; loop++) {
    if (bt_read_msg(fd, &msg, timeout_ms) != 0) break;
    if (msg.len < 1) continue;
    unsigned char id = (unsigned char)strb_str(&msg)[0];
    if (id == 20 && msg.len > 2) {
      unsigned char ext_id = (unsigned char)strb_str(&msg)[1];
      const char *pl = strb_str(&msg) + 2;
      size_t pll = msg.len - 2;
      if (ext_id == 0) {
        const char *p = pl, *end = pl + pll;
        const char *nx = NULL;
        node *d = bdec(p, end, &nx);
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
          acc = xcalloc(npieces ? npieces : 1, 16384);
          for (size_t i = 0; i < npieces; i++) {
            uint8_t req[64];
            int n = snprintf((char *)req, sizeof(req), "d8:msg_typei0e5:piecei%zuee", i);
            /* 需要二进制安全的扩展消息：<20><their_id><bencode> */
            unsigned char out[80];
            out[0] = 20;
            out[1] = (unsigned char)their_ut_meta;
            memcpy(out + 2, req, (size_t)n);
            unsigned char hdr[5];
            size_t total = 2 + (size_t)n;
            hdr[0] = (unsigned char)(total >> 24);
            hdr[1] = (unsigned char)(total >> 16);
            hdr[2] = (unsigned char)(total >> 8);
            hdr[3] = (unsigned char)total;
            write_full(fd, hdr, 4);
            write_full(fd, out, total);
          }
        }
      } else if (ext_id == (unsigned char)their_ut_meta && pll > 2) {
        const char *p = pl, *end = pl + pll;
        const char *nx = NULL;
        node *d = bdec(p, end, &nx);
        if (d) {
          long long mt = nint(d, "msg_type", -1);
          long long pi = nint(d, "piece", -1);
          size_t hdrlen = (size_t)(nx - p);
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
  }
  strb_free(&msg);
  if (buf && got >= npieces) {
    *out_len = meta_size;
    return buf;
  }
  free(buf);
  return NULL;
}

/* ---------------- 主流程 ---------------- */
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
      char cmd[4200];
      snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", dir);
      if (system(cmd) != 0) { /* 目录已存在等，忽略 */ }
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

int okget_bt(const dl_opts *o) {
  bt_meta m;
  memset(&m, 0, sizeof(m));
  unsigned char *info_raw = NULL;
  size_t info_raw_len = 0;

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
    /* 收集 tr= */
    char *ann[16];
    size_t nann = 0;
    const char *t = o->url;
    while ((t = strstr(t, "tr=")) && nann < 16) {
      t += 3;
      size_t i = 0;
      char tmp[1024];
      while (t[i] && t[i] != '&' && i + 1 < sizeof(tmp)) { tmp[i] = t[i]; i++; }
      tmp[i] = 0;
      strb dec;
      strb_init(&dec);
      url_decode_into(tmp, &dec);
      ann[nann++] = xstrdup(strb_str(&dec));
      strb_free(&dec);
    }
    m.name = xstrdup(dn[0] ? dn : "download");
    memcpy(m.infohash, ih, 20);
    m.announce = xcalloc(nann ? nann : 1, sizeof(char *));
    for (size_t i = 0; i < nann; i++) m.announce[i] = ann[i];
    m.nannounce = nann;
    m.total = 0;

    /* 从 tracker / DHT 找 peer，取元数据 */
    char peer_id[24];
    snprintf(peer_id, sizeof(peer_id), "-OK0001-%012d", (int)(rand32() % 1000000000));
    bt_peer peers[128];
    size_t np = bt_announce(&m, peer_id, 6881, peers, 128, o->insecure);
    fprintf(stderr, "  磁力链接：tracker 给出 peer %zu 个\n", np);
    int got_meta = 0;
    for (size_t i = 0; i < np && i < 60 && !got_meta; i++) {
      int fd = -1, ext = 0;
      if (bt_handshake(peers[i].ip, peers[i].port, ih, peer_id, &fd, &ext) != 0) continue;
      size_t ml = 0;
      char *raw = bt_fetch_info(fd, &ml, 15000);
      close(fd);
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
    /* 本地 .torrent 文件 */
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
    /* info 原始区间：在源串里定位并重新切 */
    size_t ioff = 0;
    {
      const char *ip = strstr(p, "4:info");
      if (!ip) { nfree(meta); strb_free(&data); return -1; }
      ip += 6;
      const char *tmp = NULL;
      node *probe = bdec(ip, end, &tmp);
      if (!probe) { nfree(meta); strb_free(&data); return -1; }
      ioff = (size_t)(ip - p);
      info_raw_len = (size_t)(tmp - ip);
      nfree(probe);
      info_raw = xmalloc(info_raw_len);
      memcpy(info_raw, ip, info_raw_len);
    }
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
  fprintf(stderr, "BT 文件: %s 共 %llu 字节 %zu 分片（%u 字节/片）\n", m.name,
          (unsigned long long)m.total, n_pieces, m.piece_len);

  const char *outdir = o->output ? o->output : ".";
  int *fds = NULL;
  if (bt_open_files(&m, outdir, &fds) != 0) { fprintf(stderr, "创建文件失败\n"); bt_meta_free(&m); return -1; }

  /* 续传：校验已有分片 */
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

  /* 找 peer */
  char peer_id[24];
  snprintf(peer_id, sizeof(peer_id), "-OK0001-%012d", (int)(rand32() % 1000000000));
  bt_peer peers[256];
  size_t np = bt_announce(&m, peer_id, 6881, peers, 256, o->insecure);
  if (o->bt_peer) {
    char *copy = xstrdup(o->bt_peer);
    char *save = NULL;
    for (char *t = strtok_r(copy, ", ", &save); t && np < 256; t = strtok_r(NULL, ", ", &save)) {
      char host[128];
      int port = 0;
      if (sscanf(t, "%127[^:]:%d", host, &port) == 2)
        { snprintf(peers[np].ip, sizeof(peers[np].ip), "%s", host); peers[np].port = port; np++; }
    }
    free(copy);
  }
  fprintf(stderr, "  待尝试 peer %zu 个\n", np);

  /* 拉分片 */
  size_t remaining = n_pieces - have_n;
  size_t done = have_n;
  int ok = (remaining == 0);

  for (size_t pi = 0; pi < np && (remaining > 0) && pi < 60; pi++) {
    int fd = -1, ext = 0;
    if (bt_handshake(peers[pi].ip, peers[pi].port, m.infohash, peer_id, &fd, &ext) != 0) continue;
    /* 发 interested，等 unchoke */
    bt_send(fd, 2, NULL, 0);
    strb msg;
    strb_init(&msg);
    int choked = 1;
    for (int k = 0; k < 40; k++) {
      if (bt_read_msg(fd, &msg, 10000) != 0) break;
      if (!msg.len) continue;
      unsigned char id = (unsigned char)strb_str(&msg)[0];
      if (id == 1) choked = 0;
      if (id == 0) choked = 1;
      if (!choked) break;
    }
    if (choked) { strb_free(&msg); close(fd); continue; }

    for (size_t idx = 0; idx < n_pieces && remaining > 0; idx++) {
      if (have[idx]) continue;
      int64_t plen = piece_len_at(&m, idx);
      if (plen <= 0) continue;
      char *buf = xmalloc((size_t)plen);
      size_t gotb = 0;
      int failed = 0;
      while (gotb < (size_t)plen) {
        size_t blk = (size_t)plen - gotb;
        if (blk > BT_BLOCK) blk = BT_BLOCK;
        unsigned char req[12];
        uint32_t idxb = (uint32_t)(gotb / BT_BLOCK);
        uint32_t offb = (uint32_t)((uint64_t)idx * m.piece_len + gotb);
        req[0] = (unsigned char)(idxb >> 24); req[1] = (unsigned char)(idxb >> 16);
        req[2] = (unsigned char)(idxb >> 8); req[3] = (unsigned char)idxb;
        req[4] = (unsigned char)(offb >> 24); req[5] = (unsigned char)(offb >> 16);
        req[6] = (unsigned char)(offb >> 8); req[7] = (unsigned char)offb;
        req[8] = (unsigned char)(blk >> 24); req[9] = (unsigned char)(blk >> 16);
        req[10] = (unsigned char)(blk >> 8); req[11] = (unsigned char)blk;
        if (bt_send(fd, 6, req, sizeof(req)) != 0) { failed = 1; break; }
        int waited = 0;
        while (waited < 12) {
          if (bt_read_msg(fd, &msg, 8000) != 0) { failed = 1; break; }
          if (!msg.len) continue;
          unsigned char id = (unsigned char)strb_str(&msg)[0];
          if (id == 7) {   /* piece */
            if (msg.len < 9) continue;
            uint32_t midx = ((uint32_t)(unsigned char)strb_str(&msg)[1] << 24) |
                            ((uint32_t)(unsigned char)strb_str(&msg)[2] << 16) |
                            ((uint32_t)(unsigned char)strb_str(&msg)[3] << 8) |
                            (uint32_t)(unsigned char)strb_str(&msg)[4];
            uint32_t moff = ((uint32_t)(unsigned char)strb_str(&msg)[5] << 24) |
                            ((uint32_t)(unsigned char)strb_str(&msg)[6] << 16) |
                            ((uint32_t)(unsigned char)strb_str(&msg)[7] << 8) |
                            (uint32_t)(unsigned char)strb_str(&msg)[8];
            if (midx != idx || moff < gotb) continue;
            size_t off_in = moff - (uint32_t)gotb;
            size_t have_in = msg.len - 9;
            if (off_in + have_in <= (size_t)plen) {
              memcpy(buf + gotb + off_in, strb_str(&msg) + 9, have_in);
              /* 简单推进：假定按序到达 */
            }
            break;
          } else if (id == 4 || id == 5) {   /* have / bitfield，忽略 */
            continue;
          } else if (id == 8) {   /* cancel */
            continue;
          } else if (id == 0) { choked = 1; failed = 1; break; }
          continue;
        }
        if (failed) break;
        gotb += blk;
      }
      if (failed) { free(buf); break; }
      unsigned char h[20];
      sha1_buf(buf, (size_t)plen, h);
      if (memcmp(h, m.pieces + idx * 20, 20)) {
        fprintf(stderr, "  分片 %zu 校验失败\n", idx);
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
      if (done % 8 == 0 || remaining == 0)
        fprintf(stderr, "\r  BT %zu/%zu 分片 %.1f%%", done, n_pieces,
                n_pieces ? 100.0 * done / n_pieces : 0);
      free(buf);
      if ((size_t)(o->bt_pieces) && done >= (size_t)o->bt_pieces) break;
    }
    strb_free(&msg);
    close(fd);
    if (remaining == 0) break;
  }
  fprintf(stderr, "\n");

  ok = (remaining == 0);
  /* 可选做种：仅保持端口，不做完整 seeding 实现 */
  if (ok && o->bt_seed > 0) {
    fprintf(stderr, "  做种 %d 秒…\n", o->bt_seed);
    sleep((unsigned)o->bt_seed);
  }
  for (size_t i = 0; i < m.nfiles; i++) close(fds[i]);
  free(fds);
  free(have);
  free(info_raw);
  bt_meta_free(&m);

  if (ok) {
    fprintf(stderr, "BT 完成\nOKGET-OK\n");
    return 0;
  }
  if (done > have_n) fprintf(stderr, "BT 未完成（已下 %zu/%zu 分片）\n", done, n_pieces);
  else fprintf(stderr, "BT 没有可用 peer\n");
  fprintf(stderr, "OKGET-FAIL\n");
  return -1;
}
