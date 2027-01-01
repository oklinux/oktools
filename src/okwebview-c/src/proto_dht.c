/* DHT（BEP5）客户端：bootstrap、find_node、get_peers、announce_peer。
 * 只做下载侧需要的那几条 KRPC，够拿 peer 列表与宣告自己。
 */
#include "ok.h"
#include "okbencode.h"
#include "okproto.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define DHT_MAX_NODES 512
#define DHT_MAX_NEW 200

typedef struct {
  unsigned char id[20];
  struct sockaddr_in a;
  int used;
} dht_node;

struct dht_cli {
  int fd;
  unsigned char myid[20];
  unsigned char ih[20];
  dht_node nodes[DHT_MAX_NODES];
  size_t nnodes;
  char token[64];
  size_t token_len;
  struct sockaddr_in token_from;
  int have_token;
  int verbose;
  int tid;
  double last_query;
};

static const char *BOOT[] = {
  "router.bittorrent.com", "dht.transmissionbt.com",
  "router.utorrent.com", "dht.aelitis.com", NULL
};

static void dht_resolve(const char *host, int port, struct sockaddr_in *out) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  char ps[16];
  snprintf(ps, sizeof(ps), "%d", port);
  if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return;
  *out = *(struct sockaddr_in *)res->ai_addr;
  freeaddrinfo(res);
}

static void dht_send_query(dht_cli *d, struct sockaddr_in *to, const char *q,
                           node *args) {
  node *root = nnew(N_DICT);
  char tid[8];
  snprintf(tid, sizeof(tid), "o%02d", d->tid++);
  ndict_set_str(root, "t", tid, strlen(tid));
  ndict_set_str(root, "y", "q", 1);
  ndict_set_str(root, "q", q, strlen(q));
  ndict_set(root, "a", args);
  strb b;
  strb_init(&b);
  benc(root, &b);
  sendto(d->fd, strb_str(&b), b.len, 0, (struct sockaddr *)to, sizeof(*to));
  strb_free(&b);
  nfree(root);
}

static void dht_add_node(dht_cli *d, const unsigned char *id, struct sockaddr_in *a) {
  for (size_t i = 0; i < d->nnodes; i++)
    if (d->nodes[i].a.sin_addr.s_addr == a->sin_addr.s_addr &&
        d->nodes[i].a.sin_port == a->sin_port) return;
  if (d->nnodes >= DHT_MAX_NODES) {
    memmove(&d->nodes[0], &d->nodes[1], sizeof(dht_node) * (DHT_MAX_NODES - 1));
    d->nnodes = DHT_MAX_NODES - 1;
  }
  dht_node *n = &d->nodes[d->nnodes++];
  memcpy(n->id, id, 20);
  n->a = *a;
  n->used = 1;
}

static void dht_bootstrap(dht_cli *d) {
  for (int i = 0; BOOT[i]; i++) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    dht_resolve(BOOT[i], 6881, &a);
    if (!a.sin_port) continue;
    node *args = nnew(N_DICT);
    ndict_set_str(args, "id", (const char *)d->myid, 20);
    dht_send_query(d, &a, "find_node", args);
    if (d->verbose) fprintf(stderr, "  DHT bootstrap %s\n", BOOT[i]);
  }
}

dht_cli *dht_start(const unsigned char infohash[20], int port, int verbose) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return NULL;
  struct sockaddr_in me;
  memset(&me, 0, sizeof(me));
  me.sin_family = AF_INET;
  me.sin_addr.s_addr = htonl(INADDR_ANY);
  me.sin_port = htons((uint16_t)port);
  if (bind(fd, (struct sockaddr *)&me, sizeof(me)) != 0) { close(fd); return NULL; }
  set_nonblock(fd);
  dht_cli *d = xcalloc(1, sizeof(*d));
  d->fd = fd;
  rand_bytes(d->myid, 20);
  memcpy(d->ih, infohash, 20);
  d->verbose = verbose;
  d->tid = 1;
  dht_bootstrap(d);
  return d;
}

/* 处理一个进来的 KRPC 应答，返回新增 peer 数 */
static size_t dht_handle(dht_cli *d, const char *buf, size_t len, struct sockaddr_in *from,
                         bt_peer *out, size_t max) {
  const char *nx = NULL;
  node *r = bdec(buf, buf + len, &nx);
  if (!r || r->t != N_DICT) { nfree(r); return 0; }
  size_t got = 0;
  node *resp = ndget(r, "r");
  if (resp && resp->t == N_DICT) {
    /* nodes 紧凑列表 26 字节/个 */
    size_t nl = 0;
    const char *nodes = nstr(resp, "nodes", &nl);
    if (nodes) {
      for (size_t i = 0; i + 26 <= nl; i += 26) {
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        memcpy(&a.sin_addr, nodes + i + 20, 4);
        a.sin_port = *(uint16_t *)(nodes + i + 24);
        dht_add_node(d, (const unsigned char *)nodes + i, &a);
      }
    }
    /* values 里的 peer 列表 */
    node *values = ndget(resp, "values");
    if (values && values->t == N_LIST) {
      for (size_t i = 0; i < values->n && got < max; i++) {
        node *v = values->items[i];
        if (v->t != N_STR || v->slen != 6) continue;
        const unsigned char *b = (const unsigned char *)v->s;
        snprintf(out[got].ip, sizeof(out[got].ip), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        out[got].port = (b[4] << 8) | b[5];
        got++;
      }
    }
    /* token（announce 用） */
    size_t tl = 0;
    const char *tok = nstr(resp, "token", &tl);
    if (tok && tl < sizeof(d->token)) {
      memcpy(d->token, tok, tl);
      d->token_len = tl;
      d->token_from = *from;
      d->have_token = 1;
    }
  }
  nfree(r);
  return got;
}

size_t dht_find_peers(dht_cli *d, bt_peer *out, size_t max, int timeout_ms) {
  if (!d) return 0;
  size_t got = 0;
  double t0 = now_mono();
  double last_query = 0;
  while ((now_mono() - t0) * 1000 < timeout_ms && got < max) {
    double now = now_mono();
    if (now - last_query >= 0.5) {
      last_query = now;
      size_t sent = 0;
      for (size_t i = 0; i < d->nnodes && sent < 32; i++) {
        node *args = nnew(N_DICT);
        ndict_set_str(args, "id", (const char *)d->myid, 20);
        ndict_set_str(args, "info_hash", (const char *)d->ih, 20);
        dht_send_query(d, &d->nodes[i].a, "get_peers", args);
        sent++;
      }
      if (!d->nnodes) dht_bootstrap(d);
    }
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(d->fd, &rf);
    struct timeval tv = {0, 100000};
    if (select(d->fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    for (;;) {
      char buf[4096];
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t r = recvfrom(d->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
      if (r <= 0) break;
      size_t n = dht_handle(d, buf, (size_t)r, &from, out + got, max - got);
      got += n;
      if (got >= max) break;
    }
  }
  if (d->verbose) fprintf(stderr, "  DHT 找到 peer %zu 个，节点 %zu 个\n", got, d->nnodes);
  return got;
}

void dht_announce_peer(dht_cli *d, int port) {
  if (!d || !d->have_token) return;
  node *args = nnew(N_DICT);
  ndict_set_str(args, "id", (const char *)d->myid, 20);
  ndict_set_str(args, "info_hash", (const char *)d->ih, 20);
  ndict_set_int(args, "port", port);
  ndict_set_str(args, "token", d->token, d->token_len);
  dht_send_query(d, &d->token_from, "announce_peer", args);
}

void dht_stop(dht_cli *d) {
  if (!d) return;
  close(d->fd);
  free(d);
}
