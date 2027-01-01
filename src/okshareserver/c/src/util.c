/* 基础工具：动态缓冲、日志、十六进制、时间、随机、文件、URL */
#include "okss.h"
#include <ctype.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <signal.h>

int g_verbose = 0;

void *xmalloc(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p) { fprintf(stderr, "内存不足\n"); exit(1); }
  return p;
}
void *xcalloc(size_t n, size_t sz) {
  void *p = calloc(n ? n : 1, sz ? sz : 1);
  if (!p) { fprintf(stderr, "内存不足\n"); exit(1); }
  return p;
}
void *xrealloc(void *p, size_t n) {
  void *q = realloc(p, n ? n : 1);
  if (!q) { fprintf(stderr, "内存不足\n"); exit(1); }
  return q;
}
char *xstrdup(const char *s) {
  if (!s) s = "";
  size_t n = strlen(s);
  char *p = xmalloc(n + 1);
  memcpy(p, s, n + 1);
  return p;
}

void buf_init(buf_t *b) { b->p = NULL; b->len = 0; b->cap = 0; }
void buf_free(buf_t *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }
void buf_reset(buf_t *b) { b->len = 0; if (b->p) b->p[0] = 0; }

void buf_reserve(buf_t *b, size_t extra) {
  if (b->len + extra + 1 <= b->cap) return;
  size_t cap = b->cap ? b->cap : 64;
  while (cap < b->len + extra + 1) cap *= 2;
  b->p = xrealloc(b->p, cap);
  b->cap = cap;
}

void buf_add(buf_t *b, const void *data, size_t n) {
  if (!n) { buf_reserve(b, 0); if (b->p) b->p[b->len] = 0; return; }
  buf_reserve(b, n);
  memcpy(b->p + b->len, data, n);
  b->len += n;
  b->p[b->len] = 0;
}

void buf_addstr(buf_t *b, const char *s) { if (s) buf_add(b, s, strlen(s)); }
void buf_addc(buf_t *b, char c) { buf_add(b, &c, 1); }

void buf_addf(buf_t *b, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  char tmp[1024];
  int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if ((size_t)n < sizeof(tmp)) { buf_add(b, tmp, (size_t)n); return; }
  char *big = xmalloc((size_t)n + 1);
  va_start(ap, fmt);
  vsnprintf(big, (size_t)n + 1, fmt, ap);
  va_end(ap);
  buf_add(b, big, (size_t)n);
  free(big);
}

const char *buf_cstr(buf_t *b) {
  buf_reserve(b, 0);
  if (!b->p) return "";
  b->p[b->len] = 0;
  return b->p;
}

static pthread_mutex_t g_loglock = PTHREAD_MUTEX_INITIALIZER;

static void log_line(const char *fmt, va_list ap) {
  char tmp[2048];
  vsnprintf(tmp, sizeof(tmp), fmt, ap);
  time_t t = time(NULL);
  struct tm tmv;
  localtime_r(&t, &tmv);
  pthread_mutex_lock(&g_loglock);
  fprintf(stderr, "%02d:%02d:%02d %s\n", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, tmp);
  fflush(stderr);
  pthread_mutex_unlock(&g_loglock);
}

void logmsg(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt); log_line(fmt, ap); va_end(ap);
}
void logerr(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt); log_line(fmt, ap); va_end(ap);
}

void hex_encode(const uint8_t *in, size_t n, char *out) {
  static const char *t = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = t[in[i] >> 4];
    out[i * 2 + 1] = t[in[i] & 15];
  }
  out[n * 2] = 0;
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int hex_decode(const char *in, uint8_t *out, size_t outcap) {
  size_t n = strlen(in);
  if (n % 2) return -1;
  if (n / 2 > outcap) return -1;
  for (size_t i = 0; i < n; i += 2) {
    int a = hexval((unsigned char)in[i]), b = hexval((unsigned char)in[i + 1]);
    if (a < 0 || b < 0) return -1;
    out[i / 2] = (uint8_t)((a << 4) | b);
  }
  return (int)(n / 2);
}

double now_mono(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

void sleep_ms(int ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
}

static pthread_mutex_t g_randlock = PTHREAD_MUTEX_INITIALIZER;

uint32_t rand32(void) {
  static int seeded = 0;
  pthread_mutex_lock(&g_randlock);
  if (!seeded) { srand((unsigned)time(NULL) ^ (unsigned)getpid()); seeded = 1; }
  uint32_t v = ((uint32_t)rand() << 17) ^ ((uint32_t)rand() << 3) ^ (uint32_t)rand();
  pthread_mutex_unlock(&g_randlock);
  return v;
}

void rand_bytes(uint8_t *p, size_t n) {
  static int fd = -1;
  static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_lock(&lk);
  if (fd < 0) {
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
      for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(rand32() & 0xff);
      pthread_mutex_unlock(&lk);
      return;
    }
  }
  size_t got = 0;
  while (got < n) {
    ssize_t r = read(fd, p + got, n - got);
    if (r <= 0) { for (size_t i = got; i < n; i++) p[i] = (uint8_t)(rand32() & 0xff); break; }
    got += (size_t)r;
  }
  pthread_mutex_unlock(&lk);
}

void random_id20(uint8_t out[20]) { rand_bytes(out, 20); }

int read_file(const char *path, buf_t *out) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  char tmp[65536];
  ssize_t r;
  buf_reset(out);
  while ((r = read(fd, tmp, sizeof(tmp))) > 0) buf_add(out, tmp, (size_t)r);
  int bad = (r < 0);
  close(fd);
  return bad ? -1 : 0;
}

int write_file(const char *path, const void *data, size_t n) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return -1;
  const uint8_t *p = data;
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, p + off, n - off);
    if (w <= 0) { close(fd); return -1; }
    off += (size_t)w;
  }
  close(fd);
  return 0;
}

int file_size(const char *path, uint64_t *out) {
  struct stat st;
  if (stat(path, &st) != 0) return -1;
  *out = (uint64_t)st.st_size;
  return 0;
}

int is_dir(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}
int is_file(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

char *path_join(const char *a, const char *b) {
  size_t la = strlen(a);
  int need = (la > 0 && a[la - 1] != '/');
  char *r = xmalloc(la + strlen(b) + 2);
  strcpy(r, a);
  if (need) strcat(r, "/");
  strcat(r, b);
  return r;
}

const char *path_base(const char *path) {
  const char *s = strrchr(path, '/');
  return s ? s + 1 : path;
}

char *url_quote(const char *s) {
  static const char *t = "0123456789ABCDEF";
  buf_t b; buf_init(&b);
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    unsigned char c = *p;
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '_' || c == '.' || c == '~')
      buf_addc(&b, (char)c);
    else {
      char e[3] = { '%', t[c >> 4], t[c & 15] };
      buf_add(&b, e, 3);
    }
  }
  char *out = xstrdup(buf_cstr(&b));
  buf_free(&b);
  return out;
}

char *url_unescape(const char *s) {
  buf_t b; buf_init(&b);
  for (const char *p = s; *p; p++) {
    if (*p == '%' && hexval((unsigned char)p[1]) >= 0 && hexval((unsigned char)p[2]) >= 0) {
      int a = hexval((unsigned char)p[1]), c = hexval((unsigned char)p[2]);
      buf_addc(&b, (char)((a << 4) | c));
      p += 2;
    } else if (*p == '+') {
      buf_addc(&b, ' ');
    } else {
      buf_addc(&b, *p);
    }
  }
  char *out = xstrdup(buf_cstr(&b));
  buf_free(&b);
  return out;
}

/* ---------------- 网络 ---------------- */

int set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return -1;
  return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int set_reuse(int fd) {
  int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
  setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
  return 0;
}

int tcp_listen(const char *bind_ip, int port, int backlog) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  set_reuse(fd);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  sa.sin_addr.s_addr = bind_ip && *bind_ip ? inet_addr(bind_ip) : INADDR_ANY;
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
  if (listen(fd, backlog) != 0) { close(fd); return -1; }
  return fd;
}

int udp_bind(const char *bind_ip, int port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  set_reuse(fd);
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  sa.sin_addr.s_addr = bind_ip && *bind_ip ? inet_addr(bind_ip) : INADDR_ANY;
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
  return fd;
}

int parse_hostport(const char *s, char *host, size_t hostlen, int *port) {
  if (!s || !*s) return -1;
  const char *colon = strrchr(s, ':');
  if (!colon) {
    if (strlen(s) + 1 > hostlen) return -1;
    snprintf(host, hostlen, "%s", s);
    *port = 0;
    return 0;
  }
  size_t hl = (size_t)(colon - s);
  if (hl + 1 > hostlen) return -1;
  memcpy(host, s, hl);
  host[hl] = 0;
  *port = atoi(colon + 1);
  return 0;
}

char *iface_ipv4(const char *iface) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return NULL;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
  char *out = NULL;
  if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
    struct sockaddr_in *sa = (struct sockaddr_in *)&ifr.ifr_addr;
    out = xstrdup(inet_ntoa(sa->sin_addr));
  }
  close(fd);
  return out;
}
