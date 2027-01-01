/* BT DHT（BEP5）最小实现：bootstrap + get_peers + announce_peer，并应答对端查询 */
#include "okss.h"

typedef struct dht_node {
  int fd;
  int port;
  uint8_t self_id[20];
  uint8_t infohash[20];
  int verbose;
  int stop;
  pthread_t th;
  pthread_mutex_t lock;
  /* 已知节点（简化：线性表） */
  struct { uint8_t id[20]; struct sockaddr_in sa; } nodes[256];
  size_t nnodes;
  /* 已通告的 peer（按 info_hash 归集，回答 get_peers 用） */
  struct { uint8_t ih[20]; struct sockaddr_in sa; double seen; } peers[512];
  size_t npeers;
  /* 谁要：向我做 get_peers 查询的对端 */
  struct { uint8_t ih[20]; struct sockaddr_in sa; double seen; } want[128];
  size_t nwant;
} dht_node;

static const char *BOOTSTRAP[] = {
  "router.bittorrent.com", "dht.transmissionbt.com", "router.utorrent.com", "router.bitcomet.com"
};

static void dht_add_node(dht_node *d, const uint8_t id[20], struct sockaddr_in *sa) {
  pthread_mutex_lock(&d->lock);
  for (size_t i = 0; i < d->nnodes; i++) {
    if (d->nodes[i].sa.sin_addr.s_addr == sa->sin_addr.s_addr && d->nodes[i].sa.sin_port == sa->sin_port) {
      pthread_mutex_unlock(&d->lock);
      return;
    }
  }
  if (d->nnodes < 256) {
    memcpy(d->nodes[d->nnodes].id, id, 20);
    d->nodes[d->nnodes].sa = *sa;
    d->nnodes++;
  } else {
    size_t idx = rand32() % 256;
    memcpy(d->nodes[idx].id, id, 20);
    d->nodes[idx].sa = *sa;
  }
  pthread_mutex_unlock(&d->lock);
}

static void dht_send(dht_node *d, const void *data, size_t n, struct sockaddr_in *to) {
  sendto(d->fd, data, n, 0, (struct sockaddr *)to, sizeof(*to));
}

/* 生成 token：对 IP 做简单哈希，便于 announce 校验 */
static uint32_t dht_token(const struct sockaddr_in *sa) {
  uint32_t v = sa->sin_addr.s_addr ^ 0x5bf03635u;
  return v * 2654435761u;
}

static void dht_parse_nodes(dht_node *d, const uint8_t *p, size_t n) {
  for (size_t i = 0; i + 26 <= n; i += 26) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    memcpy(&sa.sin_addr.s_addr, p + i + 20, 4);
    sa.sin_port = (uint16_t)((p[i + 24] << 8) | p[i + 25]);
    if (sa.sin_port == 0 || sa.sin_addr.s_addr == 0) continue;
    dht_add_node(d, p + i, &sa);
  }
}

/* 处理一条 KRPC 报文 */
static void dht_handle(dht_node *d, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  char err[64];
  bval *msg = bdecode(data, n, NULL, err, sizeof(err));
  if (!msg || msg->t != B_DICT) { bval_free(msg); return; }
  size_t tl = 0;
  const char *t = bval_str(bval_dict_get(msg, "t"), &tl);
  const char *y = bval_str(bval_dict_get(msg, "y"), NULL);

  if (y && !strcmp(y, "r")) {
    /* 应答：取 nodes / values */
    bval *r = bval_dict_get(msg, "r");
    if (r && r->t == B_DICT) {
      bval *nodes = bval_dict_get(r, "nodes");
      if (nodes && nodes->t == B_STR)
        dht_parse_nodes(d, (const uint8_t *)buf_cstr(&nodes->s), nodes->s.len);
      bval *id = bval_dict_get(r, "id");
      if (id && id->t == B_STR && id->s.len == 20) dht_add_node(d, (const uint8_t *)buf_cstr(&id->s), from);
    }
    bval_free(msg);
    return;
  }

  if (y && !strcmp(y, "q")) {
    size_t ql = 0;
    const char *q = bval_str(bval_dict_get(msg, "q"), &ql);
    bval *a = bval_dict_get(msg, "a");
    bval *rep = bval_new(B_DICT);
    bval_dict_set(rep, "id", bval_str_new(d->self_id, 20));
    if (q && !strcmp(q, "ping")) {
      /* 只有 id */
    } else if (q && !strcmp(q, "find_node")) {
      buf_t nodes; buf_init(&nodes);
      pthread_mutex_lock(&d->lock);
      for (size_t i = 0; i < d->nnodes && i < 8; i++) {
        buf_add(&nodes, d->nodes[i].id, 20);
        uint32_t ip = d->nodes[i].sa.sin_addr.s_addr;
        uint16_t pt = d->nodes[i].sa.sin_port;
        uint8_t raw[6];
        memcpy(raw, &ip, 4);
        raw[4] = (uint8_t)(pt >> 8); raw[5] = (uint8_t)(pt & 0xff);
        buf_add(&nodes, raw, 6);
      }
      pthread_mutex_unlock(&d->lock);
      bval_dict_set(rep, "nodes", bval_str_new(nodes.p, nodes.len));
      buf_free(&nodes);
    } else if (q && !strcmp(q, "get_peers")) {
      size_t ihl = 0;
      const char *ih = bval_str(bval_dict_get(a, "info_hash"), &ihl);
      /* 先登记“谁要”：查询方源地址就是它的真实地址 */
      if (ih && ihl == 20) {
        pthread_mutex_lock(&d->lock);
        int dup = 0;
        for (size_t w = 0; w < d->nwant; w++)
          if (!memcmp(d->want[w].ih, ih, 20) &&
              d->want[w].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
              d->want[w].sa.sin_port == from->sin_port) { d->want[w].seen = now_mono(); dup = 1; break; }
        if (!dup && d->nwant < 128) {
          memcpy(d->want[d->nwant].ih, ih, 20);
          d->want[d->nwant].sa = *from;
          d->want[d->nwant].seen = now_mono();
          d->nwant++;
        }
        pthread_mutex_unlock(&d->lock);
      }
      buf_t tok; buf_init(&tok);
      uint32_t tv = dht_token(from);
      char tokstr[16];
      snprintf(tokstr, sizeof(tokstr), "%08x", tv);
      buf_addstr(&tok, tokstr);
      bval_dict_set(rep, "token", bval_str_new(tok.p, tok.len));
      buf_free(&tok);
      buf_t nodes; buf_init(&nodes);
      pthread_mutex_lock(&d->lock);
      for (size_t i = 0; i < d->nnodes && i < 8; i++) {
        buf_add(&nodes, d->nodes[i].id, 20);
        uint32_t ip = d->nodes[i].sa.sin_addr.s_addr;
        uint16_t pt = d->nodes[i].sa.sin_port;
        uint8_t raw[6];
        memcpy(raw, &ip, 4);
        raw[4] = (uint8_t)(pt >> 8); raw[5] = (uint8_t)(pt & 0xff);
        buf_add(&nodes, raw, 6);
      }
      pthread_mutex_unlock(&d->lock);
      bval_dict_set(rep, "nodes", bval_str_new(nodes.p, nodes.len));
      buf_free(&nodes);
      /* 有对端通告过该 info_hash 就返回 values（6 字节/条），否则回 nodes */
      if (ih && ihl == 20) {
        bval *values = bval_new(B_LIST);
        pthread_mutex_lock(&d->lock);
        size_t found = 0;
        for (size_t k = 0; k < d->npeers && found < 50; k++) {
          if (memcmp(d->peers[k].ih, ih, 20)) continue;
          uint8_t peer[6];
          memcpy(peer, &d->peers[k].sa.sin_addr.s_addr, 4);
          peer[4] = (uint8_t)(ntohs(d->peers[k].sa.sin_port) >> 8);
          peer[5] = (uint8_t)(ntohs(d->peers[k].sa.sin_port) & 0xff);
          bval_list_add(values, bval_str_new(peer, 6));
          found++;
        }
        pthread_mutex_unlock(&d->lock);
        if (values->n) bval_dict_set(rep, "values", values);
        else bval_free(values);
      }
    } else if (q && !strcmp(q, "announce_peer")) {
      size_t ihl2 = 0;
      const char *ih2 = bval_str(bval_dict_get(a, "info_hash"), &ihl2);
      int okp = 0;
      long long port = bval_int(bval_dict_get(a, "port"), &okp);
      int implied = 0;
      bval *imp = bval_dict_get(a, "implied_port");
      if (imp) { int ok2 = 0; implied = (int)bval_int(imp, &ok2); }
      if (implied) port = ntohs(from->sin_port);
      if (ih2 && ihl2 == 20 && port > 0 && port < 65536) {
        pthread_mutex_lock(&d->lock);
        size_t same = 0;
        for (size_t k = 0; k < d->npeers; k++)
          if (!memcmp(d->peers[k].ih, ih2, 20) &&
              d->peers[k].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
              ntohs(d->peers[k].sa.sin_port) == (int)port) {
            d->peers[k].seen = now_mono();
            same = 1;
            break;
          }
        if (!same && d->npeers < 512) {
          memcpy(d->peers[d->npeers].ih, ih2, 20);
          d->peers[d->npeers].sa.sin_family = AF_INET;
          d->peers[d->npeers].sa.sin_addr = from->sin_addr;
          d->peers[d->npeers].sa.sin_port = htons((uint16_t)port);
          d->peers[d->npeers].seen = now_mono();
          d->npeers++;
        }
        pthread_mutex_unlock(&d->lock);
      }
    } else {
      bval_free(rep);
      bval_free(msg);
      return;
    }

    bval *out = bval_new(B_DICT);
    bval_dict_set(out, "t", bval_str_new(t, tl));
    bval_dict_set(out, "y", bval_str_new("r", 1));
    bval_dict_set(out, "r", rep);
    buf_t enc; buf_init(&enc);
    bencode(out, &enc);
    dht_send(d, enc.p, enc.len, from);
    buf_free(&enc);
    bval_free(out);
  }
  bval_free(msg);
}

static void *dht_thread(void *arg) {
  dht_node *d = arg;
  uint8_t buf[4096];
  while (!d->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(d->fd, &rf);
    int r = select(d->fd + 1, &rf, NULL, NULL, &tv);
    if (r <= 0) continue;
    struct sockaddr_in from;
    socklen_t sl = sizeof(from);
    ssize_t n = recvfrom(d->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &sl);
    if (n <= 0) continue;
    dht_handle(d, buf, (size_t)n, &from);
  }
  return NULL;
}

void *dht_node_start(const uint8_t infohash[20], int port, int verbose) {
  dht_node *d = xcalloc(1, sizeof(*d));
  d->port = port + 1; /* KAD 端口 +1 的 BT DHT 惯例：避开 uTP/其他用途端口冲突 */
  d->fd = udp_bind(NULL, d->port);
  if (d->fd < 0) d->fd = udp_bind(NULL, 0);
  if (d->fd < 0) { free(d); return NULL; }
  random_id20(d->self_id);
  memcpy(d->infohash, infohash, 20);
  d->verbose = verbose;
  pthread_mutex_init(&d->lock, NULL);

  /* bootstrap: 给每个公共节点发 find_node */
  for (size_t i = 0; i < sizeof(BOOTSTRAP) / sizeof(BOOTSTRAP[0]); i++) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(BOOTSTRAP[i], "6881", &hints, &res) != 0 || !res) continue;
    struct sockaddr_in sa = *(struct sockaddr_in *)res->ai_addr;
    freeaddrinfo(res);
    bval *msg = bval_new(B_DICT);
    char tid[3] = {'b', (char)('0' + i), 0};
    bval_dict_set(msg, "t", bval_str_new(tid, 2));
    bval_dict_set(msg, "y", bval_str_new("q", 1));
    bval_dict_set(msg, "q", bval_str_new("find_node", 9));
    bval *a = bval_new(B_DICT);
    bval_dict_set(a, "id", bval_str_new(d->self_id, 20));
    bval_dict_set(a, "target", bval_str_new(d->self_id, 20));
    bval_dict_set(msg, "a", a);
    buf_t enc; buf_init(&enc);
    bencode(msg, &enc);
    dht_send(d, enc.p, enc.len, &sa);
    buf_free(&enc);
    bval_free(msg);
  }
  pthread_create(&d->th, NULL, dht_thread, d);
  if (verbose) logmsg("DHT 已启动，UDP %d", d->port);
  return d;
}

void dht_seeder_announce(void *handle) {
  dht_node *d = handle;
  if (!d) return;
  pthread_mutex_lock(&d->lock);
  size_t cnt = d->nnodes;
  struct dht_node_entry { uint8_t id[20]; struct sockaddr_in sa; } snap[16];
  size_t take = cnt < 16 ? cnt : 16;
  for (size_t i = 0; i < take; i++) {
    memcpy(snap[i].id, d->nodes[i].id, 20);
    snap[i].sa = d->nodes[i].sa;
  }
  pthread_mutex_unlock(&d->lock);
  for (size_t i = 0; i < take; i++) {
    bval *msg = bval_new(B_DICT);
    char tid[3] = {'g', (char)('0' + (i % 10)), 0};
    bval_dict_set(msg, "t", bval_str_new(tid, 2));
    bval_dict_set(msg, "y", bval_str_new("q", 1));
    bval_dict_set(msg, "q", bval_str_new("get_peers", 9));
    bval *a = bval_new(B_DICT);
    bval_dict_set(a, "id", bval_str_new(d->self_id, 20));
    bval_dict_set(a, "info_hash", bval_str_new(d->infohash, 20));
    bval_dict_set(msg, "a", a);
    buf_t enc; buf_init(&enc);
    bencode(msg, &enc);
    dht_send(d, enc.p, enc.len, &snap[i].sa);
    buf_free(&enc);
    bval_free(msg);
  }
  vlog("DHT 宣告 sent=%zu", take);
}

void dht_node_stop(void *handle) {
  dht_node *d = handle;
  if (!d) return;
  d->stop = 1;
  shutdown(d->fd, SHUT_RDWR);
  close(d->fd);
  pthread_join(d->th, NULL);
  pthread_mutex_destroy(&d->lock);
  free(d);
}

/* 取出本节点缓存里该 info_hash 的对端（"ip:port,..."），供通道路由使用 */
size_t dht_get_peers(void *handle, const uint8_t ih[20], char *out, size_t outlen) {
  dht_node *d = handle;
  if (!d || !out || outlen == 0) return 0;
  out[0] = 0;
  size_t used = 0, cnt = 0;
  pthread_mutex_lock(&d->lock);
  for (size_t k = 0; k < d->npeers; k++) {
    if (memcmp(d->peers[k].ih, ih, 20)) continue;
    char item[32];
    char ip[20];
    uint32_t a = d->peers[k].sa.sin_addr.s_addr;
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u", a & 0xff, (a >> 8) & 0xff, (a >> 16) & 0xff, (a >> 24) & 0xff);
    int len = snprintf(item, sizeof(item), "%s:%u", ip, ntohs(d->peers[k].sa.sin_port));
    if (used + (size_t)len + 2 >= outlen) break;
    if (used) out[used++] = ',';
    memcpy(out + used, item, (size_t)len);
    used += (size_t)len; out[used] = 0; cnt++;
  }
  pthread_mutex_unlock(&d->lock);
  return cnt;
}

/* 取“谁要”列表（按 info_hash） */
size_t dht_get_wanters(void *handle, const uint8_t ih[20], char *out, size_t outlen) {
  dht_node *d = handle;
  if (!d || !out || outlen == 0) return 0;
  out[0] = 0;
  size_t used = 0, cnt = 0;
  pthread_mutex_lock(&d->lock);
  for (size_t i = 0; i < d->nwant; i++) {
    if (memcmp(d->want[i].ih, ih, 20)) continue;
    char item[32];
    const uint8_t *b4 = (const uint8_t *)&d->want[i].sa.sin_addr.s_addr;
    int len = snprintf(item, sizeof(item), "%u.%u.%u.%u:%u", b4[0], b4[1], b4[2], b4[3],
                       ntohs(d->want[i].sa.sin_port));
    if (used + (size_t)len + 2 >= outlen) break;
    if (used) out[used++] = ',';
    memcpy(out + used, item, (size_t)len);
    used += (size_t)len; out[used] = 0; cnt++;
  }
  pthread_mutex_unlock(&d->lock);
  return cnt;
}
