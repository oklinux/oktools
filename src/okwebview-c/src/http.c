/* HTTP/HTTPS：连接、请求、应答解析；TLS 走 OpenSSL（可用时） */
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
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

static int tcp_connect(const char *host, int port, int timeout_ms) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  char ports[16];
  snprintf(ports, sizeof(ports), "%d", port);
  if (getaddrinfo(host, ports, &hints, &res) != 0) return -1;
  int fd = -1;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) continue;
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd >= 0) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  }
  return fd;
}

#ifdef HAVE_OPENSSL
static SSL_CTX *g_ctx_insecure = NULL, *g_ctx_secure = NULL;

static SSL_CTX *ssl_ctx(int insecure) {
  SSL_CTX **slot = insecure ? &g_ctx_insecure : &g_ctx_secure;
  if (*slot) return *slot;
  SSL_library_init();
  SSL_load_error_strings();
  *slot = SSL_CTX_new(TLS_client_method());
  if (*slot && insecure) SSL_CTX_set_verify(*slot, SSL_VERIFY_NONE, NULL);
  return *slot;
}
#endif

typedef struct {
  int fd;
  int tls;
#ifdef HAVE_OPENSSL
  SSL *ssl;
#endif
} io_t;

static int io_open(io_t *io, const ok_url *u, const http_opts *o) {
  io->fd = tcp_connect(u->host, u->port, o->timeout_ms > 0 ? o->timeout_ms : 20000);
  if (io->fd < 0) return -1;
  io->tls = !strcmp(u->scheme, "https");
#ifdef HAVE_OPENSSL
  io->ssl = NULL;
  if (io->tls) {
    SSL_CTX *ctx = ssl_ctx(o->insecure);
    if (!ctx) return -1;
    io->ssl = SSL_new(ctx);
    SSL_set_fd(io->ssl, io->fd);
    SSL_set_tlsext_host_name(io->ssl, u->host);
    if (SSL_connect(io->ssl) != 1) return -1;
  }
#else
  if (io->tls) { logmsg("该构建未带 OpenSSL，无法访问 https"); return -1; }
#endif
  return 0;
}

static void io_close(io_t *io) {
#ifdef HAVE_OPENSSL
  if (io->ssl) { SSL_shutdown(io->ssl); SSL_free(io->ssl); io->ssl = NULL; }
#endif
  if (io->fd >= 0) { close(io->fd); io->fd = -1; }
}

static long long io_read_raw(io_t *io, void *buf, size_t n) {
#ifdef HAVE_OPENSSL
  if (io->ssl) {
    int r = SSL_read(io->ssl, buf, (int)n);
    if (r <= 0) return 0;
    return r;
  }
#endif
  ssize_t r;
  do { r = recv(io->fd, buf, n, 0); } while (r < 0 && errno == EINTR);
  return r > 0 ? r : 0;
}

static int io_write_all(io_t *io, const void *data, size_t n) {
  const char *p = data;
  size_t off = 0;
  while (off < n) {
#ifdef HAVE_OPENSSL
    if (io->ssl) {
      int r = SSL_write(io->ssl, p + off, (int)(n - off));
      if (r <= 0) return -1;
      off += (size_t)r;
      continue;
    }
#endif
    ssize_t r = send(io->fd, p + off, n - off, MSG_NOSIGNAL);
    if (r <= 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)r;
  }
  return 0;
}

/* 读齐应答头（\r\n\r\n），返回已多读的正文起点（放回 prefix） */
static int read_headers(io_t *io, strb *hdrs, strb *prefix) {
  char tmp[4096];
  for (;;) {
    long long r = io_read_raw(io, tmp, sizeof(tmp));
    if (r <= 0) return -1;
    strb_add(hdrs, tmp, (size_t)r);
    const char *p = hdrs->p ? strstr(hdrs->p, "\r\n\r\n") : NULL;
    if (!p) {
      if (hdrs->len > 256 * 1024) return -1;
      continue;
    }
    size_t head_len = (size_t)(p - hdrs->p) + 4;
    if (hdrs->len > head_len) strb_add(prefix, hdrs->p + head_len, hdrs->len - head_len);
    hdrs->p[head_len - 2] = 0;   /* 让 headers 以空行结尾前截断 */
    hdrs->len = head_len - 2;
    return 0;
  }
}

static const char *hdr_get(const strb *hdrs, const char *name) {
  static __thread char val[1024];
  size_t nl = strlen(name);
  const char *p = hdrs->p;
  if (!p) return NULL;
  while (*p) {
    const char *eol = strstr(p, "\r\n");
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    if (len > nl && !strncasecmp(p, name, nl) && p[nl] == ':') {
      const char *v = p + nl + 1;
      while (*v == ' ') v++;
      size_t vl = len - (size_t)(v - p);
      if (vl >= sizeof(val)) vl = sizeof(val) - 1;
      memcpy(val, v, vl);
      val[vl] = 0;
      return val;
    }
    if (!eol) break;
    p = eol + 2;
  }
  return NULL;
}

static int status_of(const strb *hdrs) {
  const char *p = hdrs->p;
  if (!p) return 0;
  const char *sp = strchr(p, ' ');
  return sp ? atoi(sp + 1) : 0;
}

void http_resp_free(http_resp *r) {
  strb_free(&r->headers);
  strb_free(&r->body);
  free(r->cookie);
  r->cookie = NULL;
}

static int build_request(io_t *io, const ok_url *u, const char *method,
                         const void *body, size_t body_len, const char *ctype,
                         const http_opts *o, long long range_from, long long range_to,
                         int keep_alive) {
  strb req;
  strb_init(&req);
  strb_printf(&req, "%s %s HTTP/1.1\r\n", method, u->path[0] ? u->path : "/");
  strb_printf(&req, "Host: %s", u->host);
  if ((!strcmp(u->scheme, "http") && u->port != 80) || (!strcmp(u->scheme, "https") && u->port != 443))
    strb_printf(&req, ":%d", u->port);
  strb_adds(&req, "\r\nUser-Agent: okwebview-c/" OKWEBVIEW_VERSION "\r\n");
  strb_adds(&req, "Accept: */*\r\nAccept-Encoding: identity\r\n");
  strb_adds(&req, keep_alive ? "Connection: keep-alive\r\n" : "Connection: close\r\n");
  if (o && o->cookie && *o->cookie) strb_printf(&req, "Cookie: %s\r\n", o->cookie);
  if (o && o->auth && *o->auth) {
    char *b = base64_encode(o->auth, strlen(o->auth));
    strb_printf(&req, "Authorization: Basic %s\r\n", b);
    free(b);
  }
  if (u->user[0]) {
    char pair[300];
    snprintf(pair, sizeof(pair), "%s:%s", u->user, u->pass);
    char *b = base64_encode(pair, strlen(pair));
    strb_printf(&req, "Authorization: Basic %s\r\n", b);
    free(b);
  }
  if (range_from > 0 || range_to > 0) {
    if (range_to > 0) strb_printf(&req, "Range: bytes=%lld-%lld\r\n", range_from, range_to);
    else strb_printf(&req, "Range: bytes=%lld-\r\n", range_from);
  }
  if (body && body_len) {
    strb_printf(&req, "Content-Length: %zu\r\n", body_len);
    if (ctype) strb_printf(&req, "Content-Type: %s\r\n", ctype);
  } else if (!strcmp(method, "POST")) {
    strb_adds(&req, "Content-Length: 0\r\n");
  }
  strb_adds(&req, "\r\n");
  int rc = io_write_all(io, req.p, req.len);
  if (rc == 0 && body && body_len) rc = io_write_all(io, body, body_len);
  strb_free(&req);
  return rc;
}

/* 读完整正文（自动处理 chunked） */
static int read_body(io_t *io, const strb *hdrs, strb *prefix, strb *out, int timeout_ms) {
  (void)timeout_ms;
  const char *te = hdr_get(hdrs, "Transfer-Encoding");
  int chunked = te && strcasestr(te, "chunked");
  const char *cl = hdr_get(hdrs, "Content-Length");
  long long want = cl ? atoll(cl) : -1;

  strb buf;
  strb_init(&buf);
  if (prefix->len) strb_add(&buf, prefix->p, prefix->len);

  if (!chunked && want >= 0) {
    while ((long long)buf.len < want) {
      char tmp[8192];
      long long r = io_read_raw(io, tmp, sizeof(tmp));
      if (r <= 0) break;
      strb_add(&buf, tmp, (size_t)r);
    }
    if ((long long)buf.len > want) buf.len = (size_t)want;
    strb_add(out, buf.p, buf.len);
    strb_free(&buf);
    return 0;
  }
  if (!chunked && want < 0) {
    for (;;) {
      char tmp[8192];
      long long r = io_read_raw(io, tmp, sizeof(tmp));
      if (r <= 0) break;
      strb_add(&buf, tmp, (size_t)r);
    }
    strb_add(out, buf.p, buf.len);
    strb_free(&buf);
    return 0;
  }

  /* chunked 解码 */
  size_t off = 0;
  for (;;) {
    const char *p = buf.p ? strstr(buf.p + off, "\r\n") : NULL;
    while (!p) {
      char tmp[8192];
      long long r = io_read_raw(io, tmp, sizeof(tmp));
      if (r <= 0) { strb_free(&buf); return 0; }
      strb_add(&buf, tmp, (size_t)r);
      p = strstr(buf.p + off, "\r\n");
    }
    long long sz = strtoll(buf.p + off, NULL, 16);
    off = (size_t)(p - buf.p) + 2;
    if (sz <= 0) break;
    while (buf.len < off + (size_t)sz + 2) {
      char tmp[8192];
      long long r = io_read_raw(io, tmp, sizeof(tmp));
      if (r <= 0) break;
      strb_add(&buf, tmp, (size_t)r);
    }
    if (buf.len < off + (size_t)sz) break;
    strb_add(out, buf.p + off, (size_t)sz);
    off += (size_t)sz + 2;
  }
  strb_free(&buf);
  return 0;
}

int http_request(const char *url, const char *method,
                 const void *body, size_t body_len, const char *ctype,
                 const http_opts *o, http_resp *out) {
  memset(out, 0, sizeof(*out));
  strb_init(&out->headers);
  strb_init(&out->body);
  http_opts def = {0};
  if (!o) { def.timeout_ms = 20000; def.follow_redirects = 1; o = &def; }

  char *cur = xstrdup(url);
  for (int hop = 0; hop < 6; hop++) {
    ok_url u;
    if (url_parse(cur, &u) != 0 || !u.port) {
      free(cur);
      logmsg("URL 无效: %s", url);
      return -1;
    }
    io_t io;
    if (io_open(&io, &u, o) != 0) {
      free(cur);
      logmsg("连接失败: %s:%d", u.host, u.port);
      return -1;
    }
    if (build_request(&io, &u, method, body, body_len, ctype, o, 0, 0, 0) != 0) {
      io_close(&io);
      free(cur);
      logmsg("发送请求失败");
      return -1;
    }
    strb hdrs, prefix;
    strb_init(&hdrs);
    strb_init(&prefix);
    if (read_headers(&io, &hdrs, &prefix) != 0) {
      io_close(&io); strb_free(&hdrs); strb_free(&prefix); free(cur);
      logmsg("读取应答头失败");
      return -1;
    }
    out->status = status_of(&hdrs);
    const char *loc = hdr_get(&hdrs, "Location");
    if (o->follow_redirects && out->status >= 300 && out->status < 400 && loc) {
      char next[2048];
      if (loc[0] == '/') snprintf(next, sizeof(next), "%s://%s:%d%s", u.scheme, u.host, u.port, loc);
      else snprintf(next, sizeof(next), "%s", loc);
      io_close(&io);
      strb_free(&hdrs);
      strb_free(&prefix);
      free(cur);
      cur = xstrdup(next);
      continue;
    }
    const char *sc = hdr_get(&hdrs, "Set-Cookie");
    if (sc) out->cookie = xstrdup(sc);
    strb_add(&out->headers, hdrs.p ? hdrs.p : "", hdrs.len);
    read_body(&io, &hdrs, &prefix, &out->body, o->timeout_ms);
    io_close(&io);
    strb_free(&hdrs);
    strb_free(&prefix);
    free(cur);
    return 0;
  }
  free(cur);
  logmsg("重定向次数过多");
  return -1;
}

/* ---------------- 分段下载用的流式连接 ---------------- */
int http_conn_open(const char *url, long long range_from, long long range_to,
                   const http_opts *o, http_conn *c) {
  memset(c, 0, sizeof(*c));
  c->fd = -1;
  c->length = -1;
  strb_init(&c->prefix);
  ok_url u;
  if (url_parse(url, &u) != 0 || !u.port) return -1;
  io_t io;
  if (io_open(&io, &u, o) != 0) return -1;
  if (build_request(&io, &u, "GET", NULL, 0, NULL, o, range_from, range_to, 0) != 0) {
    io_close(&io);
    return -1;
  }
  strb hdrs;
  strb_init(&hdrs);
  if (read_headers(&io, &hdrs, &c->prefix) != 0) {
    io_close(&io);
    strb_free(&hdrs);
    return -1;
  }
  c->status = status_of(&hdrs);
  const char *cr = hdr_get(&hdrs, "Content-Range");
  const char *cl = hdr_get(&hdrs, "Content-Length");
  if (cr) {
    const char *slash = strchr(cr, '/');
    if (slash) c->length = atoll(slash + 1);
    c->ranges = 1;
  } else if (cl) {
    c->length = atoll(cl);
  }
  const char *ar = hdr_get(&hdrs, "Accept-Ranges");
  if (ar && !strcasecmp(ar, "bytes")) c->ranges = 1;
  const char *te = hdr_get(&hdrs, "Transfer-Encoding");
  if (te && strcasestr(te, "chunked")) c->chunked = 1;
  strb_free(&hdrs);
  c->fd = io.fd;
  c->ssl_holder = NULL;
#ifdef HAVE_OPENSSL
  if (io.ssl) {
    c->ssl_holder = io.ssl;
    c->tls = 1;
  }
#else
  (void)io;
#endif
  return 0;
}

/* 把 prefix 缓冲补到至少 need 字节；返回 0 表示对端已关闭 */
static int conn_fill(http_conn *c, size_t need) {
  if (c->prefix.len >= need) return 1;
  io_t io;
  memset(&io, 0, sizeof(io));
  io.fd = c->fd;
#ifdef HAVE_OPENSSL
  io.ssl = c->ssl_holder;
#endif
  while (c->prefix.len < need) {
    char tmp[16384];
    long long r = io_read_raw(&io, tmp, sizeof(tmp));
    if (r <= 0) return 0;
    strb_add(&c->prefix, tmp, (size_t)r);
  }
  return 1;
}

static void conn_consume(http_conn *c, size_t n) {
  if (n >= c->prefix.len) { c->prefix.len = 0; if (c->prefix.p) c->prefix.p[0] = 0; return; }
  memmove(c->prefix.p, c->prefix.p + n, c->prefix.len - n);
  c->prefix.len -= n;
  c->prefix.p[c->prefix.len] = 0;
}

/* chunked 流式解码：返回解出的字节数，0 表示正文结束，-1 出错 */
static long long conn_read_chunked(http_conn *c, void *buf, size_t n) {
  for (;;) {
    if (c->chunk_crlf) {
      if (!conn_fill(c, 2)) return -1;
      if (c->prefix.p[0] == '\r' && c->prefix.p[1] == '\n') conn_consume(c, 2);
      c->chunk_crlf = 0;
    }
    if (c->chunk_left > 0) {
      if (!conn_fill(c, 1)) return -1;
      size_t take = c->prefix.len < n ? c->prefix.len : n;
      if ((long long)take > c->chunk_left) take = (size_t)c->chunk_left;
      memcpy(buf, c->prefix.p, take);
      conn_consume(c, take);
      c->chunk_left -= (long long)take;
      if (c->chunk_left == 0) c->chunk_crlf = 1;
      return (long long)take;
    }
    if (c->chunk_done) return 0;
    /* 读 chunk 长度行（hex，到 CRLF） */
    size_t i = 0;
    for (;;) {
      if (i + 1 < c->prefix.len && c->prefix.p[i] == '\r' && c->prefix.p[i + 1] == '\n') break;
      if (i + 1 >= c->prefix.len && !conn_fill(c, i + 2)) return -1;
      if (i > 40) return -1;
      if (i + 1 < c->prefix.len && c->prefix.p[i] == '\r' && c->prefix.p[i + 1] == '\n') break;
      i++;
    }
    char line[64];
    size_t ll = i < sizeof(line) - 1 ? i : sizeof(line) - 1;
    memcpy(line, c->prefix.p, ll);
    line[ll] = 0;
    long long sz = strtoll(line, NULL, 16);
    conn_consume(c, i + 2);
    if (sz <= 0) {
      c->chunk_done = 1;
      return 0;
    }
    c->chunk_left = sz;
  }
}

long long http_conn_read(http_conn *c, void *buf, size_t n) {
  if (c->chunked) return conn_read_chunked(c, buf, n);
  if (c->prefix.len) {
    size_t take = c->prefix.len < n ? c->prefix.len : n;
    memcpy(buf, c->prefix.p, take);
    memmove(c->prefix.p, c->prefix.p + take, c->prefix.len - take);
    c->prefix.len -= take;
    c->prefix.p[c->prefix.len] = 0;
    return (long long)take;
  }
  io_t io;
  memset(&io, 0, sizeof(io));
  io.fd = c->fd;
#ifdef HAVE_OPENSSL
  io.ssl = c->ssl_holder;
#endif
  return io_read_raw(&io, buf, n);
}

void http_conn_close(http_conn *c) {
  io_t io;
  memset(&io, 0, sizeof(io));
  io.fd = c->fd;
#ifdef HAVE_OPENSSL
  io.ssl = c->ssl_holder;
#endif
  io_close(&io);
  strb_free(&c->prefix);
  c->fd = -1;
  c->ssl_holder = NULL;
}
