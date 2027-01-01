/* 基础工具：字符串构造、日志、SHA1/MD4、Base64、时间、URL */
#include "ok.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int g_verbose = 0;

void *xmalloc(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p) { fprintf(stderr, "内存不足\n"); exit(1); }
  return p;
}
void *xcalloc(size_t n, size_t m) {
  void *p = calloc(n ? n : 1, m ? m : 1);
  if (!p) { fprintf(stderr, "内存不足\n"); exit(1); }
  return p;
}
void *xrealloc(void *p, size_t n) {
  void *q = realloc(p, n ? n : 1);
  if (!q) { fprintf(stderr, "内存不足\n"); exit(1); }
  return q;
}
char *xstrdup(const char *s) {
  if (!s) return NULL;
  size_t n = strlen(s) + 1;
  char *p = xmalloc(n);
  memcpy(p, s, n);
  return p;
}

void strb_init(strb *b) { b->p = NULL; b->len = b->cap = 0; }
void strb_free(strb *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }

static void strb_grow(strb *b, size_t need) {
  if (b->len + need + 1 <= b->cap) return;
  size_t cap = b->cap ? b->cap : 256;
  while (cap < b->len + need + 1) cap *= 2;
  b->p = xrealloc(b->p, cap);
  b->cap = cap;
}
void strb_add(strb *b, const void *data, size_t n) {
  strb_grow(b, n);
  memcpy(b->p + b->len, data, n);
  b->len += n;
  b->p[b->len] = 0;
}
void strb_adds(strb *b, const char *s) { if (s) strb_add(b, s, strlen(s)); }
void strb_addc(strb *b, char c) { strb_add(b, &c, 1); }
void strb_printf(strb *b, const char *fmt, ...) {
  char tmp[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if ((size_t)n < sizeof(tmp)) { strb_add(b, tmp, (size_t)n); return; }
  char *big = xmalloc((size_t)n + 1);
  va_start(ap, fmt);
  vsnprintf(big, (size_t)n + 1, fmt, ap);
  va_end(ap);
  strb_add(b, big, (size_t)n);
  free(big);
}
char *strb_take(strb *b) {
  if (!b->p) return xstrdup("");
  char *p = b->p;
  b->p = NULL; b->len = b->cap = 0;
  return p;
}
const char *strb_str(strb *b) { return b->p ? b->p : ""; }

void logmsg(const char *fmt, ...) {
  char tmp[2048];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  fprintf(stderr, "%s\n", tmp);
  fflush(stderr);
}
void vlog(const char *fmt, ...) {
  if (!g_verbose) return;
  char tmp[2048];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  fprintf(stderr, "%s\n", tmp);
  fflush(stderr);
}

double now_mono(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}
void sleep_ms(int ms) {
  if (ms <= 0) return;
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
}

char *human_size(long long n) {
  static char buf[64];
  const char *u[] = {"B", "KB", "MB", "GB", "TB"};
  double v = (double)n;
  int i = 0;
  while (v >= 1024.0 && i < 4) { v /= 1024.0; i++; }
  if (i == 0) snprintf(buf, sizeof(buf), "%lld %s", n, u[i]);
  else snprintf(buf, sizeof(buf), "%.1f %s", v, u[i]);
  return buf;
}

/* ---------------- SHA1 ---------------- */
typedef struct { uint32_t h[5]; uint64_t len; unsigned char buf[64]; size_t n; } sha1_ctx;

static uint32_t rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void sha1_block(sha1_ctx *c, const unsigned char *p) {
  uint32_t w[80];
  for (int i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
           ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
  for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];
  for (int i = 0; i < 80; i++) {
    uint32_t f, k;
    if (i < 20) { f = (b & cc) | ((~b) & d); k = 0x5A827999; }
    else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1; }
    else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
    else { f = b ^ cc ^ d; k = 0xCA62C1D6; }
    uint32_t t = rol(a, 5) + f + e + k + w[i];
    e = d; d = cc; cc = rol(b, 30); b = a; a = t;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

void sha1_buf(const void *data, size_t n, unsigned char out[20]) {
  sha1_ctx c;
  c.h[0] = 0x67452301; c.h[1] = 0xEFCDAB89; c.h[2] = 0x98BADCFE;
  c.h[3] = 0x10325476; c.h[4] = 0xC3D2E1F0;
  c.len = n; c.n = 0;
  const unsigned char *p = data;
  size_t left = n;
  while (left >= 64) { sha1_block(&c, p); p += 64; left -= 64; }
  unsigned char tail[128];
  memset(tail, 0, sizeof(tail));
  memcpy(tail, p, left);
  tail[left] = 0x80;
  size_t tl = (left + 1 + 8 <= 64) ? 64 : 128;
  uint64_t bits = (uint64_t)n * 8;
  for (int i = 0; i < 8; i++) tail[tl - 1 - i] = (unsigned char)((bits >> (8 * i)) & 0xff);
  sha1_block(&c, tail);
  if (tl == 128) sha1_block(&c, tail + 64);
  for (int i = 0; i < 5; i++) {
    out[i * 4] = (unsigned char)(c.h[i] >> 24);
    out[i * 4 + 1] = (unsigned char)(c.h[i] >> 16);
    out[i * 4 + 2] = (unsigned char)(c.h[i] >> 8);
    out[i * 4 + 3] = (unsigned char)(c.h[i]);
  }
}

/* ---------------- MD4 ---------------- */
typedef struct { uint32_t h[4]; uint64_t len; } md4_ctx;

static void md4_block(md4_ctx *c, const unsigned char *p) {
  uint32_t x[16];
  for (int i = 0; i < 16; i++)
    x[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
           ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
  uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
#define F(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define G(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
#define R1(a, b, c, d, k, s) a = rol(a + F(b, c, d) + x[k], s)
#define R2(a, b, c, d, k, s) a = rol(a + G(b, c, d) + x[k] + 0x5A827999u, s)
#define R3(a, b, c, d, k, s) a = rol(a + H(b, c, d) + x[k] + 0x6ED9EBA1u, s)
  R1(a, b, cc, d, 0, 3);  R1(d, a, b, cc, 1, 7);  R1(cc, d, a, b, 2, 11); R1(b, cc, d, a, 3, 19);
  R1(a, b, cc, d, 4, 3);  R1(d, a, b, cc, 5, 7);  R1(cc, d, a, b, 6, 11); R1(b, cc, d, a, 7, 19);
  R1(a, b, cc, d, 8, 3);  R1(d, a, b, cc, 9, 7);  R1(cc, d, a, b, 10, 11); R1(b, cc, d, a, 11, 19);
  R1(a, b, cc, d, 12, 3); R1(d, a, b, cc, 13, 7); R1(cc, d, a, b, 14, 11); R1(b, cc, d, a, 15, 19);
  R2(a, b, cc, d, 0, 3);  R2(d, a, b, cc, 4, 5);  R2(cc, d, a, b, 8, 9);  R2(b, cc, d, a, 12, 13);
  R2(a, b, cc, d, 1, 3);  R2(d, a, b, cc, 5, 5);  R2(cc, d, a, b, 9, 9);  R2(b, cc, d, a, 13, 13);
  R2(a, b, cc, d, 2, 3);  R2(d, a, b, cc, 6, 5);  R2(cc, d, a, b, 10, 9); R2(b, cc, d, a, 14, 13);
  R2(a, b, cc, d, 3, 3);  R2(d, a, b, cc, 7, 5);  R2(cc, d, a, b, 11, 9); R2(b, cc, d, a, 15, 13);
  R3(a, b, cc, d, 0, 3);  R3(d, a, b, cc, 8, 9);  R3(cc, d, a, b, 4, 11); R3(b, cc, d, a, 12, 15);
  R3(a, b, cc, d, 2, 3);  R3(d, a, b, cc, 10, 9); R3(cc, d, a, b, 6, 11); R3(b, cc, d, a, 14, 15);
  R3(a, b, cc, d, 1, 3);  R3(d, a, b, cc, 9, 9);  R3(cc, d, a, b, 5, 11); R3(b, cc, d, a, 13, 15);
  R3(a, b, cc, d, 3, 3);  R3(d, a, b, cc, 11, 9); R3(cc, d, a, b, 7, 11); R3(b, cc, d, a, 15, 15);
#undef F
#undef G
#undef H
#undef R1
#undef R2
#undef R3
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
}

void md4_buf(const void *data, size_t n, unsigned char out[16]) {
  md4_ctx c;
  c.h[0] = 0x67452301u; c.h[1] = 0xEFCDAB89u; c.h[2] = 0x98BADCFEu; c.h[3] = 0x10325476u;
  c.len = n;
  const unsigned char *p = data;
  size_t left = n;
  while (left >= 64) { md4_block(&c, p); p += 64; left -= 64; }
  unsigned char tail[128];
  memset(tail, 0, sizeof(tail));
  memcpy(tail, p, left);
  tail[left] = 0x80;
  size_t tl = (left + 1 + 8 <= 64) ? 64 : 128;
  uint64_t bits = (uint64_t)n * 8;
  for (int i = 0; i < 8; i++) tail[tl - 8 + i] = (unsigned char)((bits >> (8 * i)) & 0xff);
  md4_block(&c, tail);
  if (tl == 128) md4_block(&c, tail + 64);
  for (int i = 0; i < 4; i++) {
    out[i * 4] = (unsigned char)(c.h[i] & 0xff);
    out[i * 4 + 1] = (unsigned char)((c.h[i] >> 8) & 0xff);
    out[i * 4 + 2] = (unsigned char)((c.h[i] >> 16) & 0xff);
    out[i * 4 + 3] = (unsigned char)((c.h[i] >> 24) & 0xff);
  }
}

void hex_encode(const unsigned char *in, size_t n, char *out) {
  static const char *H = "0123456789ABCDEF";
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = H[in[i] >> 4];
    out[i * 2 + 1] = H[in[i] & 0xf];
  }
  out[n * 2] = 0;
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int hex_decode(const char *in, unsigned char *out, size_t maxn) {
  size_t n = 0;
  while (in[0] && in[1]) {
    int a = hexval(in[0]), b = hexval(in[1]);
    if (a < 0 || b < 0) break;
    if (n >= maxn) break;
    out[n++] = (unsigned char)((a << 4) | b);
    in += 2;
  }
  return (int)n;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *base64_encode(const void *data, size_t n) {
  const unsigned char *p = data;
  size_t olen = ((n + 2) / 3) * 4;
  char *out = xmalloc(olen + 1);
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = (uint32_t)p[i] << 16;
    if (i + 1 < n) v |= (uint32_t)p[i + 1] << 8;
    if (i + 2 < n) v |= (uint32_t)p[i + 2];
    out[o++] = B64[(v >> 18) & 0x3f];
    out[o++] = B64[(v >> 12) & 0x3f];
    out[o++] = (i + 1 < n) ? B64[(v >> 6) & 0x3f] : '=';
    out[o++] = (i + 2 < n) ? B64[v & 0x3f] : '=';
  }
  out[o] = 0;
  return out;
}

int base64_decode(const char *in, unsigned char *out, size_t maxn) {
  int rev[256];
  for (int i = 0; i < 256; i++) rev[i] = -1;
  for (int i = 0; i < 64; i++) rev[(unsigned char)B64[i]] = i;
  size_t n = 0;
  uint32_t acc = 0;
  int bits = 0;
  for (const char *p = in; *p; p++) {
    if (*p == '=') break;
    int v = rev[(unsigned char)*p];
    if (v < 0) continue;
    acc = (acc << 6) | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (n < maxn) out[n++] = (unsigned char)((acc >> bits) & 0xff);
      else return (int)n;
    }
  }
  return (int)n;
}

/* ---------------- URL ---------------- */
int url_parse(const char *url, ok_url *out) {
  memset(out, 0, sizeof(*out));
  const char *p = strstr(url, "://");
  const char *rest;
  if (p) {
    size_t sl = (size_t)(p - url);
    if (sl >= sizeof(out->scheme)) return -1;
    memcpy(out->scheme, url, sl);
    out->scheme[sl] = 0;
    for (int i = 0; out->scheme[i]; i++) out->scheme[i] = (char)tolower((unsigned char)out->scheme[i]);
    rest = p + 3;
  } else {
    snprintf(out->scheme, sizeof(out->scheme), "http");
    rest = url;
  }
  /* 去掉 user:pass@ */
  const char *slash = strchr(rest, '/');
  const char *at = NULL;
  for (const char *q = rest; q < (slash ? slash : rest + strlen(rest)); q++)
    if (*q == '@') at = q;
  if (at) {
    const char *colon = NULL;
    for (const char *q = rest; q < at; q++) if (*q == ':') colon = q;
    size_t ul = colon ? (size_t)(colon - rest) : (size_t)(at - rest);
    if (ul >= sizeof(out->user)) ul = sizeof(out->user) - 1;
    memcpy(out->user, rest, ul); out->user[ul] = 0;
    if (colon) {
      size_t pl = (size_t)(at - colon - 1);
      if (pl >= sizeof(out->pass)) pl = sizeof(out->pass) - 1;
      memcpy(out->pass, colon + 1, pl); out->pass[pl] = 0;
    }
    rest = at + 1;
  }
  const char *host_end = rest;
  while (*host_end && *host_end != '/' && *host_end != ':' && *host_end != '?') host_end++;
  size_t hl = (size_t)(host_end - rest);
  if (hl == 0 || hl >= sizeof(out->host)) return -1;
  memcpy(out->host, rest, hl);
  out->host[hl] = 0;
  out->port = 0;
  if (*host_end == ':') {
    out->port = atoi(host_end + 1);
    while (*host_end && *host_end != '/') host_end++;
  }
  if (!out->port) {
    if (!strcmp(out->scheme, "https")) out->port = 443;
    else if (!strcmp(out->scheme, "http")) out->port = 80;
    else out->port = 0;
  }
  if (*host_end == '/') snprintf(out->path, sizeof(out->path), "%s", host_end);
  else if (*host_end == '?') snprintf(out->path, sizeof(out->path), "/%s", host_end);
  else snprintf(out->path, sizeof(out->path), "/");
  return 0;
}

void url_encode_component(const char *in, strb *out) {
  static const char *H = "0123456789ABCDEF";
  for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
    if (isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '~') strb_addc(out, (char)*p);
    else {
      strb_addc(out, '%');
      strb_addc(out, H[*p >> 4]);
      strb_addc(out, H[*p & 0xf]);
    }
  }
}

uint32_t rand32(void) {
  static int seeded = 0;
  if (!seeded) { srand((unsigned)(time(NULL) ^ (long)getpid())); seeded = 1; }
  return ((uint32_t)rand() << 16) ^ (uint32_t)rand();
}

void rand_bytes(uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(rand32() & 0xff);
}

int set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return -1;
  return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

void url_encode_binary(const char *data, size_t n, strb *out) {
  static const char hex[] = "0123456789ABCDEF";
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)data[i];
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') strb_addc(out, (char)c);
    else {
      strb_addc(out, '%');
      strb_addc(out, hex[c >> 4]);
      strb_addc(out, hex[c & 15]);
    }
  }
}

void url_decode_into(const char *in, strb *out) {
  for (size_t i = 0; in[i]; i++) {
    if (in[i] == '%' && in[i + 1] && in[i + 2]) {
      int a = hexval((unsigned char)in[i + 1]), b = hexval((unsigned char)in[i + 2]);
      if (a >= 0 && b >= 0) { strb_addc(out, (char)((a << 4) | b)); i += 2; continue; }
    }
    if (in[i] == '+') { strb_addc(out, ' '); continue; }
    strb_addc(out, in[i]);
  }
}

/* 按当前页地址解析相对链接（Python 版由浏览器引擎代劳） */
char *url_resolve(const char *base, const char *href) {
  if (!href || !*href) return xstrdup(base ? base : "");
  if (strstr(href, "://")) return xstrdup(href);
  if (!base || !*base) return xstrdup(href);
  ok_url b;
  if (url_parse(base, &b) != 0) return xstrdup(href);
  strb out;
  strb_init(&out);
  if (href[0] == '/') {
    strb_printf(&out, "%s://%s:%d%s", b.scheme, b.host, b.port, href);
  } else if (href[0] == '#') {
    strb_printf(&out, "%s://%s:%d%s%s", b.scheme, b.host, b.port, b.path, href);
  } else {
    char dir[2048];
    snprintf(dir, sizeof(dir), "%s", b.path);
    char *slash = strrchr(dir, '/');
    if (slash) *(slash + 1) = 0;
    else snprintf(dir, sizeof(dir), "/");
    strb_printf(&out, "%s://%s:%d%s%s", b.scheme, b.host, b.port, dir, href);
  }
  char *r = strb_take(&out);
  return r;
}

/* 逐级建目录（不用 shell） */
int mkdir_p(const char *path) {
  if (!path || !*path) return -1;
  char tmp[4096];
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t n = strlen(tmp);
  while (n > 1 && tmp[n - 1] == '/') tmp[--n] = 0;
  for (char *p = tmp + 1; *p; p++) {
    if (*p != '/') continue;
    *p = 0;
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) { *p = '/'; return -1; }
    *p = '/';
  }
  if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
  return 0;
}
