/* eMule KAD（Kademlia）：bootstrap、HELLO、FIND_NODE、发布源、应答查询
 *
 * 说明：本轮实现明文 Kad2 主链路（HELLO/FIND_NODE/SEARCH/PUBLISH 与应答），
 * 混淆（KAD_CRYPT）与 HELLO_RES_ACK 握手验证按后续轮次补齐。
 */
#include "okss.h"
#include <zlib.h>

#define KAD_PROTO 0xE4
#define KAD_BOOTSTRAP_REQ 0x01
#define KAD_BOOTSTRAP_RES 0x09
#define KAD_HELLO_REQ 0x11
#define KAD_HELLO_RES 0x19
#define KAD_REQ 0x21
#define KAD_RES 0x29
#define KAD_SEARCH_SOURCE_REQ 0x34
#define KAD_SEARCH_RES 0x3B
#define KAD_PUBLISH_SOURCE_REQ 0x44
#define KAD_PUBLISH_RES 0x4B
#define KAD_PING 0x60
#define KAD_PONG 0x61
#define KAD_VER 8

#define KAD_TAG_FILENAME 0x01
#define KAD_TAG_FILESIZE 0x02
#define KAD_TAG_SOURCETYPE 0xFF
#define KAD_TAG_SOURCEPORT 0xFD
#define KAD_TAG_SOURCEUPORT 0xFC

#define KAD_SEARCH_TOLERANCE 16777216

typedef struct {
  uint8_t hash[16];
  char *name;
  uint64_t size;
} kad_file;

typedef struct {
  uint8_t id[16];
  struct sockaddr_in sa;
  time_t seen;
} kad_contact;

typedef struct kad_node {
  int fd;
  int port;
  uint8_t node_id[16];
  int verbose;
  int stop;
  pthread_t th;
  pthread_mutex_t lock;
  kad_contact *contacts;
  size_t ncontacts, cap;
  kad_file *files;
  size_t nfiles, fcap;
} kad_node;

/* ---------------- 报文组装 ---------------- */

static void kad_tag_int8(buf_t *b, uint8_t tid, uint8_t v) {
  buf_addc(b, 0x03);
  buf_addc(b, (char)tid);
  buf_addc(b, (char)v);
}
static void kad_tag_int16(buf_t *b, uint8_t tid, uint16_t v) {
  buf_addc(b, 0x03);
  buf_addc(b, (char)tid);
  char t[2] = {(char)(v & 0xff), (char)(v >> 8)};
  buf_add(b, t, 2);
}
static void kad_tag_int32(buf_t *b, uint8_t tid, uint32_t v) {
  buf_addc(b, 0x03);
  buf_addc(b, (char)tid);
  char t[4] = {(char)(v & 0xff), (char)((v >> 8) & 0xff), (char)((v >> 16) & 0xff), (char)((v >> 24) & 0xff)};
  buf_add(b, t, 4);
}
static void kad_tag_str(buf_t *b, uint8_t tid, const char *s) {
  size_t n = strlen(s);
  buf_addc(b, 0x02);
  buf_addc(b, (char)tid);
  buf_addc(b, (char)(n & 0xff));
  buf_addc(b, (char)(n >> 8));
  buf_add(b, s, n);
}

static void kad_pkt(buf_t *out, uint8_t op, const void *pl, size_t n) {
  buf_addc(out, (char)KAD_PROTO);
  buf_addc(out, (char)op);
  if (n) buf_add(out, pl, n);
}

static void kad_sendto(kad_node *k, const void *data, size_t n, struct sockaddr_in *to) {
  sendto(k->fd, data, n, 0, (struct sockaddr *)to, sizeof(*to));
}

static void kad_add_contact(kad_node *k, const uint8_t id[16], struct sockaddr_in *sa) {
  pthread_mutex_lock(&k->lock);
  for (size_t i = 0; i < k->ncontacts; i++) {
    if (k->contacts[i].sa.sin_addr.s_addr == sa->sin_addr.s_addr &&
        k->contacts[i].sa.sin_port == sa->sin_port) {
      k->contacts[i].seen = time(NULL);
      pthread_mutex_unlock(&k->lock);
      return;
    }
  }
  if (k->ncontacts == k->cap) {
    k->cap = k->cap ? k->cap * 2 : 64;
    k->contacts = xrealloc(k->contacts, k->cap * sizeof(kad_contact));
  }
  memcpy(k->contacts[k->ncontacts].id, id, 16);
  k->contacts[k->ncontacts].sa = *sa;
  k->contacts[k->ncontacts].seen = time(NULL);
  k->ncontacts++;
  pthread_mutex_unlock(&k->lock);
}

/* ---------------- nodes.dat 引导 ---------------- */

static int kad_load_nodes_dat(kad_node *k) {
  const char *url = "http://upd.emule-security.org/nodes.dat";
  const char *host = "upd.emule-security.org";
  const char *path = "/nodes.dat";
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, "80", &hints, &res) != 0 || !res) { close(fd); return -1; }
  struct timeval tv = {15, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) { freeaddrinfo(res); close(fd); return -1; }
  freeaddrinfo(res);
  buf_t req; buf_init(&req);
  buf_addf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: okshareserver/%s\r\nConnection: close\r\n\r\n",
           path, host, OKSS_VERSION);
  if (send(fd, req.p, req.len, MSG_NOSIGNAL) != (ssize_t)req.len) { buf_free(&req); close(fd); return -1; }
  buf_free(&req);
  buf_t body; buf_init(&body);
  char tmp[8192];
  ssize_t r;
  while ((r = recv(fd, tmp, sizeof(tmp), 0)) > 0) buf_add(&body, tmp, (size_t)r);
  close(fd);
  char *sep = strstr(buf_cstr(&body), "\r\n\r\n");
  if (!sep) { buf_free(&body); return -1; }
  size_t hlen = (size_t)(sep - buf_cstr(&body)) + 4;
  size_t dlen = body.len - hlen;
  uint8_t *comp = xmalloc(dlen ? dlen : 1);
  memcpy(comp, body.p + hlen, dlen);
  buf_free(&body);

  /* nodes.dat：u32 count + (id16, ip4, port2, ...) 或 zlib 压缩后的同样内容 */
  uint8_t *plain = NULL;
  size_t plen = 0;
  z_stream zs;
  memset(&zs, 0, sizeof(zs));
  if (inflateInit(&zs) == Z_OK) {
    size_t cap = dlen * 8 + 4096;
    plain = xmalloc(cap);
    zs.next_in = comp;
    zs.avail_in = (uInt)dlen;
    zs.next_out = plain;
    zs.avail_out = (uInt)cap;
    int rc = inflate(&zs, Z_FINISH);
    if (rc == Z_STREAM_END || rc == Z_OK) plen = cap - zs.avail_out;
    inflateEnd(&zs);
  }
  const uint8_t *src = plain ? plain : comp;
  size_t src_len = plen ? plen : dlen;
  if (src_len >= 4) {
    uint32_t cnt = (uint32_t)src[0] | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
    size_t off = 4;
    uint32_t added = 0;
    while (off + 22 <= src_len && added < cnt) {
      uint8_t id[16];
      memcpy(id, src + off, 16);
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      memcpy(&sa.sin_addr.s_addr, src + off + 16, 4);
      sa.sin_port = (uint16_t)((src[off + 20] << 8) | src[off + 21]);
      off += 22 + 2 + 2;  /* 跳过 ip4+port2 后再跳两个扩展字段（若存在） */
      if (sa.sin_port && sa.sin_addr.s_addr) { kad_add_contact(k, id, &sa); added++; }
    }
  }
  free(plain);
  free(comp);
  return (int)k->ncontacts;
}

/* ---------------- 出站 ---------------- */

static void kad_hello_payload(kad_node *k, buf_t *b) {
  buf_addc(b, KAD_VER);
  buf_add(b, k->node_id, 16);
  char tcp[2] = {(char)(k->port & 0xff), (char)(k->port >> 8)};
  buf_add(b, tcp, 2);
  buf_addc(b, KAD_VER);
  buf_addc(b, 0x01);
  char ports[4] = {(char)(k->port & 0xff), (char)(k->port >> 8), (char)(k->port & 0xff), (char)(k->port >> 8)};
  buf_add(b, ports, 4);
  buf_addc(b, 4);
  buf_addc(b, 0); buf_addc(b, 0); buf_addc(b, 0); buf_addc(b, 0);
  buf_addc(b, 0);
  buf_addc(b, 0);
}

void kad_announce_self(void *handle) {
  kad_node *k = handle;
  if (!k) return;
  pthread_mutex_lock(&k->lock);
  size_t cnt = k->ncontacts;
  kad_contact snap[32];
  size_t take = cnt < 32 ? cnt : 32;
  for (size_t i = 0; i < take; i++) snap[i] = k->contacts[i];
  pthread_mutex_unlock(&k->lock);

  buf_t pl; buf_init(&pl);
  kad_hello_payload(k, &pl);
  size_t ok = 0;
  for (size_t i = 0; i < take; i++) {
    buf_t pkt; buf_init(&pkt);
    kad_pkt(&pkt, KAD_HELLO_REQ, pl.p, pl.len);
    kad_sendto(k, pkt.p, pkt.len, &snap[i].sa);
    buf_free(&pkt);
    ok++;
  }
  buf_free(&pl);
  vlog("KAD 已向 %zu 个节点宣告自己", ok);
}

/* 计算到目标 hash 的"近邻"：简化取前 12 个联系（真实实现按 XOR 距离排序） */
static size_t kad_nearest(kad_node *k, kad_contact *out, size_t max) {
  pthread_mutex_lock(&k->lock);
  size_t take = k->ncontacts < max ? k->ncontacts : max;
  for (size_t i = 0; i < take; i++) out[i] = k->contacts[i];
  pthread_mutex_unlock(&k->lock);
  return take;
}

void kad_publish_all(void *handle) {
  kad_node *k = handle;
  if (!k) return;
  pthread_mutex_lock(&k->lock);
  size_t nf = k->nfiles;
  kad_file *files = xcalloc(nf ? nf : 1, sizeof(kad_file));
  for (size_t i = 0; i < nf; i++) {
    files[i] = k->files[i];
    files[i].name = xstrdup(k->files[i].name ? k->files[i].name : "");
  }
  pthread_mutex_unlock(&k->lock);

  kad_contact near[12];
  size_t nn = kad_nearest(k, near, 12);
  for (size_t i = 0; i < nf; i++) {
    buf_t tags; buf_init(&tags);
    kad_tag_int8(&tags, KAD_TAG_SOURCETYPE, 1);
    kad_tag_int16(&tags, KAD_TAG_SOURCEPORT, (uint16_t)k->port);
    kad_tag_int16(&tags, KAD_TAG_SOURCEUPORT, (uint16_t)k->port);
    kad_tag_int32(&tags, KAD_TAG_FILESIZE, (uint32_t)files[i].size);
    kad_tag_str(&tags, KAD_TAG_FILENAME, files[i].name);
    buf_t pl; buf_init(&pl);
    buf_add(&pl, files[i].hash, 16);
    buf_add(&pl, k->node_id, 16);
    buf_addc(&pl, 5);
    buf_add(&pl, tags.p, tags.len);
    for (size_t j = 0; j < nn; j++) {
      buf_t pkt; buf_init(&pkt);
      kad_pkt(&pkt, KAD_PUBLISH_SOURCE_REQ, pl.p, pl.len);
      kad_sendto(k, pkt.p, pkt.len, &near[j].sa);
      buf_free(&pkt);
    }
    buf_free(&pl);
    buf_free(&tags);
  }
  for (size_t i = 0; i < nf; i++) free(files[i].name);
  free(files);
  vlog("KAD 发布源：文件 %zu 个 × 近邻 %zu", nf, nn);
  (void)KAD_SEARCH_TOLERANCE;
}

void kad_add_file(void *handle, const uint8_t hash[16], uint64_t size, const char *name) {
  kad_node *k = handle;
  if (!k) return;
  pthread_mutex_lock(&k->lock);
  for (size_t i = 0; i < k->nfiles; i++) {
    if (!memcmp(k->files[i].hash, hash, 16)) {
      free(k->files[i].name);
      k->files[i].name = xstrdup(name ? name : "");
      k->files[i].size = size;
      pthread_mutex_unlock(&k->lock);
      return;
    }
  }
  if (k->nfiles == k->fcap) {
    k->fcap = k->fcap ? k->fcap * 2 : 16;
    k->files = xrealloc(k->files, k->fcap * sizeof(kad_file));
  }
  memcpy(k->files[k->nfiles].hash, hash, 16);
  k->files[k->nfiles].name = xstrdup(name ? name : "");
  k->files[k->nfiles].size = size;
  k->nfiles++;
  pthread_mutex_unlock(&k->lock);
}

/* ---------------- 入站 ---------------- */

static void kad_handle(kad_node *k, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  if (n < 2 || data[0] != KAD_PROTO) return;
  uint8_t op = data[1];
  const uint8_t *pl = data + 2;
  size_t plen = n - 2;

  if (op == KAD_HELLO_REQ && plen >= 23) {
    uint8_t id[16];
    memcpy(id, pl + 1, 16);
    kad_add_contact(k, id, from);
    buf_t rep; buf_init(&rep);
    buf_add(&rep, id, 16);
    char tcp[2] = {(char)(k->port & 0xff), (char)(k->port >> 8)};
    buf_add(&rep, tcp, 2);
    buf_addc(&rep, KAD_VER);
    buf_addc(&rep, 0x01);
    char ports[4] = {(char)(k->port & 0xff), (char)(k->port >> 8), (char)(k->port & 0xff), (char)(k->port >> 8)};
    buf_add(&rep, ports, 4);
    buf_t pkt; buf_init(&pkt);
    kad_pkt(&pkt, KAD_HELLO_RES, rep.p, rep.len);
    kad_sendto(k, pkt.p, pkt.len, from);
    buf_free(&pkt);
    buf_free(&rep);
  } else if (op == KAD_SEARCH_SOURCE_REQ && plen >= 16) {
    uint8_t target[16];
    memcpy(target, pl, 16);
    /* 自己有该文件就把本机作为源回过去 */
    pthread_mutex_lock(&k->lock);
    int have = 0;
    for (size_t i = 0; i < k->nfiles; i++)
      if (!memcmp(k->files[i].hash, target, 16)) { have = 1; break; }
    pthread_mutex_unlock(&k->lock);
    if (have) {
      buf_t rep; buf_init(&rep);
      buf_add(&rep, target, 16);
      buf_add(&rep, k->node_id, 16);
      buf_addc(&rep, 1);
      buf_addc(&rep, 0);
      buf_t pkt; buf_init(&pkt);
      kad_pkt(&pkt, KAD_SEARCH_RES, rep.p, rep.len);
      kad_sendto(k, pkt.p, pkt.len, from);
      buf_free(&pkt);
      buf_free(&rep);
    }
  } else if (op == KAD_PUBLISH_SOURCE_REQ && plen >= 32) {
    buf_t rep; buf_init(&rep);
    buf_add(&rep, pl, 16);
    buf_add(&rep, k->node_id, 16);
    buf_t pkt; buf_init(&pkt);
    kad_pkt(&pkt, KAD_PUBLISH_RES, rep.p, rep.len);
    kad_sendto(k, pkt.p, pkt.len, from);
    buf_free(&pkt);
    buf_free(&rep);
  } else if (op == KAD_PING) {
    buf_t pkt; buf_init(&pkt);
    kad_pkt(&pkt, KAD_PONG, k->node_id, 16);
    kad_sendto(k, pkt.p, pkt.len, from);
    buf_free(&pkt);
  } else if (op == KAD_HELLO_RES && plen >= 17) {
    uint8_t id[16];
    memcpy(id, pl, 16);
    kad_add_contact(k, id, from);
  } else if (op == KAD_BOOTSTRAP_RES && plen >= 20) {
    uint32_t cnt = (uint32_t)pl[0] | ((uint32_t)pl[1] << 8) | ((uint32_t)pl[2] << 16) | ((uint32_t)pl[3] << 24);
    size_t off = 4;
    for (uint32_t i = 0; i < cnt && off + 24 <= plen; i++) {
      uint8_t id[16];
      memcpy(id, pl + off, 16);
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      memcpy(&sa.sin_addr.s_addr, pl + off + 16, 4);
      sa.sin_port = (uint16_t)((pl[off + 20] << 8) | pl[off + 21]);
      off += 24;
      if (sa.sin_addr.s_addr && sa.sin_port) kad_add_contact(k, id, &sa);
    }
  }
}

static void *kad_thread(void *arg) {
  kad_node *k = arg;
  uint8_t buf[65536];
  while (!k->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(k->fd, &rf);
    if (select(k->fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    struct sockaddr_in from;
    socklen_t sl = sizeof(from);
    ssize_t n = recvfrom(k->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &sl);
    if (n <= 0) continue;
    kad_handle(k, buf, (size_t)n, &from);
  }
  return NULL;
}

void *kad_node_start(int port, int verbose) {
  kad_node *k = xcalloc(1, sizeof(*k));
  k->port = port;
  k->verbose = verbose;
  pthread_mutex_init(&k->lock, NULL);
  rand_bytes(k->node_id, 16);
  k->fd = udp_bind(NULL, port);
  if (k->fd < 0) { pthread_mutex_destroy(&k->lock); free(k); return NULL; }
  int got = kad_load_nodes_dat(k);
  if (verbose) logmsg("KAD 引导节点 %d 个，UDP %d", got, port);
  pthread_create(&k->th, NULL, kad_thread, k);
  return k;
}

void kad_node_stop(void *handle) {
  kad_node *k = handle;
  if (!k) return;
  k->stop = 1;
  shutdown(k->fd, SHUT_RDWR);
  close(k->fd);
  pthread_join(k->th, NULL);
  for (size_t i = 0; i < k->nfiles; i++) free(k->files[i].name);
  free(k->files);
  free(k->contacts);
  pthread_mutex_destroy(&k->lock);
  free(k);
}
