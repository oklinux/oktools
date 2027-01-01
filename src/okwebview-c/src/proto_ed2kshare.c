/* eD2K 共享服务（okget --ed2k-share-dir）：扫描目录、算 eD2K 哈希、
 * 应答 HELLO / 文件名 / 文件状态 / 分片哈希 / 分块上传。帧格式同 ed2k.c。
 */
#include "ok.h"
#include "okproto.h"

#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <unistd.h>

#define SH_TSIZE 9728000ull
#define SH_CHUNK 184320u

typedef struct {
  char *path;
  char *name;
  uint64_t size;
  uint8_t hash[16];
  uint8_t *parts;
  size_t nparts;
} sh_file;

static sh_file *g_files;
static size_t g_nfiles;
static int g_port;
static volatile int g_stop;

static void put16s(strb *b, uint16_t v) {
  char h[2] = {(char)(v & 0xff), (char)((v >> 8) & 0xff)};
  strb_add(b, h, 2);
}
static void put32s(strb *b, uint32_t v) {
  char h[4] = {(char)(v & 0xff), (char)((v >> 8) & 0xff),
               (char)((v >> 16) & 0xff), (char)((v >> 24) & 0xff)};
  strb_add(b, h, 4);
}
static uint32_t rd32s(const char *p) {
  return (uint32_t)(unsigned char)p[0] | ((uint32_t)(unsigned char)p[1] << 8) |
         ((uint32_t)(unsigned char)p[2] << 16) | ((uint32_t)(unsigned char)p[3] << 24);
}

static void mk_pkt(strb *b, uint8_t op, const void *pl, size_t plen) {
  strb_addc(b, (char)0xe3);
  put32s(b, (uint32_t)plen + 1);
  strb_addc(b, (char)op);
  if (plen) strb_add(b, pl, plen);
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

static void hash_share_file(sh_file *f) {
  FILE *fp = fopen(f->path, "rb");
  if (!fp) return;
  strb all;
  strb_init(&all);
  uint8_t *buf = xmalloc((size_t)SH_TSIZE);
  uint64_t total = 0;
  size_t nparts = 0;
  uint8_t *parts = NULL;
  for (;;) {
    size_t got = fread(buf, 1, (size_t)SH_TSIZE, fp);
    if (!got) break;
    uint8_t h[16];
    md4_buf(buf, got, h);
    parts = xrealloc(parts, (nparts + 1) * 16);
    memcpy(parts + nparts * 16, h, 16);
    strb_add(&all, h, 16);
    nparts++;
    total += got;
    if (got < SH_TSIZE) break;
  }
  if (total && total % SH_TSIZE == 0) {
    uint8_t empty[16];
    md4_buf("", 0, empty);
    strb_add(&all, empty, 16);
  }
  fclose(fp);
  free(buf);
  if (nparts == 0) { strb_free(&all); free(parts); return; }
  md4_buf(strb_str(&all), all.len, f->hash);
  strb_free(&all);
  f->size = total;
  f->parts = parts;
  f->nparts = nparts;
}

static void scan_dir(const char *dir) {
  DIR *d = opendir(dir);
  if (!d) return;
  struct dirent *de;
  while ((de = readdir(d))) {
    if (de->d_name[0] == '.') continue;
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
    if (st.st_size < 1) continue;
    g_files = xrealloc(g_files, (g_nfiles + 1) * sizeof(sh_file));
    sh_file *f = &g_files[g_nfiles];
    memset(f, 0, sizeof(*f));
    f->path = xstrdup(path);
    f->name = xstrdup(de->d_name);
    hash_share_file(f);
    if (f->nparts) {
      char hex[40];
      hex_encode(f->hash, 16, hex);
      if (g_verbose) fprintf(stderr, "  共享: %s %llu 字节 %s\n", f->name,
                             (unsigned long long)f->size, hex);
      g_nfiles++;
    } else {
      free(f->path);
      free(f->name);
    }
  }
  closedir(d);
}

static sh_file *lookup(const uint8_t h[16]) {
  for (size_t i = 0; i < g_nfiles; i++)
    if (!memcmp(g_files[i].hash, h, 16)) return &g_files[i];
  return NULL;
}

typedef struct { int fd; } sh_conn;

static int recv_pkt(int fd, uint8_t *proto, uint8_t *op, strb *pl, strb *buf) {
  for (;;) {
    if (buf->len >= 6) {
      uint32_t len = rd32s(strb_str(buf) + 1);
      if (len < 1 || len > 0x1000000) return -1;
      if (buf->len >= 5 + len) {
        const char *p = strb_str(buf);
        *proto = (uint8_t)p[0];
        *op = (uint8_t)p[5];
        strb_free(pl);
        strb_init(pl);
        if (len > 1) strb_add(pl, p + 6, len - 1);
        strb rest;
        strb_init(&rest);
        if (buf->len > 5 + len) strb_add(&rest, p + 5 + len, buf->len - (5 + len));
        strb_free(buf);
        *buf = rest;
        return 0;
      }
    }
    char tmp[65536];
    ssize_t r = recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) return -1;
    strb_add(buf, tmp, (size_t)r);
  }
}

static void *serve_conn(void *arg) {
  sh_conn *c = arg;
  int fd = c->fd;
  free(c);
  strb buf, pl;
  strb_init(&buf);
  strb_init(&pl);
  struct timeval tv = {120, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  while (!g_stop) {
    uint8_t proto = 0, op = 0;
    if (recv_pkt(fd, &proto, &op, &pl, &buf) != 0) break;
    if (proto != 0xe3) continue;
    strb out;
    strb_init(&out);
    if (op == 0x01) {
      /* HELLO 应答：随机 16 + id + port + 3 标签 + 0 */
      strb body;
      strb_init(&body);
      uint8_t rnd[16];
      rand_bytes(rnd, 16);
      strb_add(&body, rnd, 16);
      put32s(&body, 0x11223344);
      put16s(&body, (uint16_t)g_port);
      put32s(&body, 3);
      strb_addc(&body, 0x01);
      strb_addc(&body, 0x01);
      put16s(&body, 13);
      strb_adds(&body, "okshareserver");
      strb_addc(&body, 0x03);
      put16s(&body, 0x11);
      put32s(&body, 0x3c);
      strb_addc(&body, 0x03);
      put16s(&body, 0x0f);
      put32s(&body, (uint32_t)g_port);
      put32s(&body, 0);
      put16s(&body, 0);
      mk_pkt(&out, 0x4c, strb_str(&body), body.len);
      strb_free(&body);
    } else if ((op == 0x58 || op == 0x4f || op == 0x51 || op == 0x54) && pl.len >= 16) {
      const uint8_t *h = (const uint8_t *)strb_str(&pl);
      sh_file *f = lookup(h);
      if (!f) {
        mk_pkt(&out, 0x48, h, 16);   /* 无此文件 */
      } else if (op == 0x58) {
        strb body;
        strb_init(&body);
        strb_add(&body, h, 16);
        put16s(&body, (uint16_t)strlen(f->name));
        strb_adds(&body, f->name);
        mk_pkt(&out, 0x59, strb_str(&body), body.len);
        strb_free(&body);
      } else if (op == 0x4f) {
        strb body;
        strb_init(&body);
        strb_add(&body, h, 16);
        put16s(&body, 0);
        mk_pkt(&out, 0x50, strb_str(&body), body.len);
        strb_free(&body);
      } else if (op == 0x51) {
        strb body;
        strb_init(&body);
        strb_add(&body, h, 16);
        put16s(&body, (uint16_t)f->nparts);
        strb_add(&body, f->parts, f->nparts * 16);
        mk_pkt(&out, 0x52, strb_str(&body), body.len);
        strb_free(&body);
      } else {
        mk_pkt(&out, 0x55, NULL, 0);  /* 允许上传 */
      }
    } else if (op == 0x47 && pl.len >= 40) {
      const uint8_t *h = (const uint8_t *)strb_str(&pl);
      sh_file *f = lookup(h);
      if (f) {
        for (int i = 0; i < 3; i++) {
          uint32_t a = rd32s(strb_str(&pl) + 16 + i * 4);
          uint32_t b2 = rd32s(strb_str(&pl) + 28 + i * 4);
          if (a >= b2 || b2 > f->size) continue;
          int rfd = open(f->path, O_RDONLY);
          if (rfd < 0) break;
          uint8_t *chunk = xmalloc(SH_CHUNK);
          uint64_t pos = a;
          while (pos < b2) {
            size_t want = (size_t)((b2 - pos) < SH_CHUNK ? (b2 - pos) : SH_CHUNK);
            ssize_t got = pread(rfd, chunk, want, (off_t)pos);
            if (got != (ssize_t)want) break;
            strb body;
            strb_init(&body);
            strb_add(&body, h, 16);
            put32s(&body, (uint32_t)pos);
            put32s(&body, (uint32_t)(pos + (uint64_t)got));
            strb_add(&body, chunk, (size_t)got);
            strb pkt;
            strb_init(&pkt);
            mk_pkt(&pkt, 0x46, strb_str(&body), body.len);
            int rc = send_all(fd, strb_str(&pkt), pkt.len);
            strb_free(&pkt);
            strb_free(&body);
            if (rc != 0) break;
            pos += (uint64_t)got;
          }
          free(chunk);
          close(rfd);
        }
      }
    } else if (g_verbose) {
      fprintf(stderr, "  eD2K 未知包 op=%02x len=%zu\n", op, pl.len);
    }
    if (out.len && send_all(fd, strb_str(&out), out.len) != 0) {
      strb_free(&out);
      break;
    }
    strb_free(&out);
  }
  strb_free(&buf);
  strb_free(&pl);
  close(fd);
  return NULL;
}

int okget_ed2k_share(const char *dir, int port, int verbose) {
  g_port = port > 0 ? port : 4662;
  g_verbose = verbose;
  scan_dir(dir);
  fprintf(stderr, "eD2K 共享目录 %s：%zu 个文件，端口 %d\n", dir, g_nfiles, g_port);
  if (!g_nfiles) {
    fprintf(stderr, "共享目录里没有可发布的文件\n");
    return -1;
  }
  int lfd = socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) { perror("socket"); return -1; }
  int one = 1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons((uint16_t)g_port);
  if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    fprintf(stderr, "绑定 %d 失败: %s\n", g_port, strerror(errno));
    close(lfd);
    return -1;
  }
  listen(lfd, 16);
  fprintf(stderr, "eD2K 共享服务已启动（Ctrl-C 结束）\n");
  for (;;) {
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    int fd = accept(lfd, (struct sockaddr *)&from, &fl);
    if (fd < 0) continue;
    if (verbose) {
      char ip[64];
      inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
      fprintf(stderr, "  eD2K 客户端接入: %s:%d\n", ip, ntohs(from.sin_port));
    }
    sh_conn *c = xcalloc(1, sizeof(*c));
    c->fd = fd;
    pthread_t th;
    if (pthread_create(&th, NULL, serve_conn, c) != 0) {
      free(c);
      close(fd);
      continue;
    }
    pthread_detach(th);
  }
  return 0;
}
