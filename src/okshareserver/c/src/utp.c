/* μTP（BEP29）可靠字节流：SYN/STATE/DATA/FIN/RESET 状态机、按序交付、
 * 累积 ACK、超时重传；BT 会话跑在其上时行为与 TCP 侧一致。
 *
 * 与 Python 版对位的参数：MTU 1300、重传间隔 0.5s、window 1 MiB、
 * 连接号规则（服务端 send_id=对端 conn_id，recv_id=对端 conn_id+1）。
 */
#include "okss.h"

#define UT_VERSION 1
#define ST_DATA 0
#define ST_FIN 1
#define ST_STATE 2
#define ST_RESET 3
#define ST_SYN 4

#define UT_MTU 1300
#define UT_RETRY 0.5
#define UT_MAX_CONN 64
#define UT_UNACKED 512

typedef struct utp_server utp_srv;

struct utp_conn {
  utp_srv *srv;
  struct sockaddr_in peer;
  uint16_t send_id, recv_id;
  uint16_t seq, ack, expected;
  int established, closed;
  int refs;
  uint8_t *rx;
  size_t rx_len, rx_cap;
  struct {
    uint16_t seq;
    size_t len;
    double ts;
    int used;
    uint8_t data[UT_MTU];
  } unacked[UT_UNACKED];
  struct {
    uint16_t seq;
    size_t len;
    uint8_t data[UT_MTU];
  } *pend;
  size_t npend, pendcap;
  double last_seen;
  pthread_mutex_t lock;
  pthread_cond_t cond;
  struct utp_conn *next;
};

struct utp_server {
  int fd;
  int port;
  int verbose;
  int stop;
  pthread_t th;
  uint8_t infohash[20];
  utp_conn_cb cb;
  void *ctx;
  utp_conn *conns;
  pthread_mutex_t lock;
};

static uint16_t ut_rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void ut_wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void ut_wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static int ut_seq_le(uint16_t a, uint16_t b) { return (uint16_t)((a - b) & 0xffff) <= 32768; }

static void ut_send_pkt(utp_conn *c, uint8_t type, const void *data, size_t n,
                        uint16_t conn_id, uint16_t seq, uint16_t ack) {
  uint8_t hdr[20];
  /* 与 Python 版一致：高 4 位是报文类型，低 4 位是版本 */
  hdr[0] = (uint8_t)(((type & 0x0f) << 4) | UT_VERSION);
  hdr[1] = 0;
  ut_wr16(hdr + 2, conn_id);
  ut_wr32(hdr + 4, (uint32_t)(now_mono() * 1000000.0) & 0xffffffffu);
  ut_wr32(hdr + 8, 0);
  ut_wr32(hdr + 12, 1048576);
  ut_wr16(hdr + 16, seq);
  ut_wr16(hdr + 18, ack);
  buf_t b; buf_init(&b);
  buf_add(&b, hdr, 20);
  if (n) buf_add(&b, data, n);
  sendto(c->srv->fd, b.p, b.len, 0, (struct sockaddr *)&c->peer, sizeof(c->peer));
  buf_free(&b);
}

static void ut_send_state(utp_conn *c, uint16_t ack) {
  ut_send_pkt(c, ST_STATE, NULL, 0, c->send_id, c->seq, ack);
}

static uint16_t ut_next_seq(utp_conn *c) {
  c->seq = (uint16_t)((c->seq + 1) & 0xffff);
  return c->seq;
}

/* 把一段数据切成 MTU 包发出并登记为未确认 */
static ssize_t ut_conn_write_locked(utp_conn *c, const uint8_t *data, size_t n) {
  size_t off = 0;
  while (off < n) {
    size_t take = n - off < UT_MTU ? n - off : UT_MTU;
    int slot = -1;
    for (int i = 0; i < UT_UNACKED; i++) if (!c->unacked[i].used) { slot = i; break; }
    if (slot < 0) return (ssize_t)off;
    uint16_t seq = ut_next_seq(c);
    c->unacked[slot].used = 1;
    c->unacked[slot].seq = seq;
    c->unacked[slot].len = take;
    c->unacked[slot].ts = now_mono();
    memcpy(c->unacked[slot].data, data + off, take);
    ut_send_pkt(c, ST_DATA, data + off, take, c->send_id, seq, c->ack);
    off += take;
  }
  return (ssize_t)off;
}

static void ut_rx_append(utp_conn *c, const void *data, size_t n) {
  if (c->rx_len + n > c->rx_cap) {
    size_t cap = c->rx_cap ? c->rx_cap : 8192;
    while (cap < c->rx_len + n) cap *= 2;
    c->rx = xrealloc(c->rx, cap);
    c->rx_cap = cap;
  }
  memcpy(c->rx + c->rx_len, data, n);
  c->rx_len += n;
  pthread_cond_broadcast(&c->cond);
}

static int ut_pend_find(utp_conn *c, uint16_t seq) {
  for (size_t i = 0; i < c->npend; i++) if (c->pend[i].seq == seq) return (int)i;
  return -1;
}

static void ut_pend_add(utp_conn *c, uint16_t seq, const uint8_t *data, size_t n) {
  if (ut_pend_find(c, seq) >= 0) return;
  if (c->npend == c->pendcap) {
    c->pendcap = c->pendcap ? c->pendcap * 2 : 16;
    c->pend = xrealloc(c->pend, c->pendcap * sizeof(*c->pend));
  }
  c->pend[c->npend].seq = seq;
  c->pend[c->npend].len = n;
  memcpy(c->pend[c->npend].data, data, n);
  c->npend++;
}

static void ut_handle_packet(utp_srv *srv, utp_conn *c, uint8_t type, uint16_t seq,
                             uint16_t ack, const uint8_t *payload, size_t plen,
                             const struct sockaddr_in *from) {
  pthread_mutex_lock(&c->lock);
  c->last_seen = now_mono();
  c->peer = *from;
  if (type == ST_FIN || type == ST_RESET) {
    c->closed = 1;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&c->lock);
    return;
  }
  if (type == ST_STATE) {
    if (!c->established) {
      c->ack = seq;
      c->expected = (uint16_t)((seq + 1) & 0xffff);
    }
    c->established = 1;
    for (int i = 0; i < UT_UNACKED; i++)
      if (c->unacked[i].used && ut_seq_le(c->unacked[i].seq, ack)) c->unacked[i].used = 0;
    c->ack = ack;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&c->lock);
    return;
  }
  if (type != ST_DATA) { pthread_mutex_unlock(&c->lock); return; }

  if (seq == c->expected) {
    ut_rx_append(c, payload, plen);
    c->expected = (uint16_t)((c->expected + 1) & 0xffff);
    for (;;) {
      int idx = ut_pend_find(c, c->expected);
      if (idx < 0) break;
      ut_rx_append(c, c->pend[idx].data, c->pend[idx].len);
      c->pend[idx] = c->pend[c->npend - 1];
      c->npend--;
      c->expected = (uint16_t)((c->expected + 1) & 0xffff);
    }
  } else if (ut_pend_find(c, seq) < 0) {
    ut_pend_add(c, seq, payload, plen);
  }
  c->ack = seq;
  for (int i = 0; i < UT_UNACKED; i++)
    if (c->unacked[i].used && ut_seq_le(c->unacked[i].seq, ack)) c->unacked[i].used = 0;
  pthread_mutex_unlock(&c->lock);
  ut_send_state(c, seq);
  (void)srv;
}

/* 解析扩展链，返回负载偏移；失败返回 0 */
static int ut_decode(const uint8_t *data, size_t n, uint8_t *type, uint16_t *conn_id,
                     uint16_t *seq, uint16_t *ack, size_t *plen) {
  if (n < 20) return 0;
  *type = (uint8_t)(data[0] >> 4);
  *conn_id = ut_rd16(data + 2);
  *seq = ut_rd16(data + 16);
  *ack = ut_rd16(data + 18);
  size_t p = 20;
  uint8_t ext = data[1];
  while (ext) {
    if (p + 2 > n) return 0;
    ext = data[p];
    size_t len = data[p + 1];
    p += 2 + len;
    if (p > n) return 0;
  }
  *plen = n - p;
  return (int)p;
}

static utp_conn *ut_conn_new(utp_srv *srv, const struct sockaddr_in *from,
                            uint16_t peer_conn_id, uint16_t peer_seq) {
  utp_conn *c = xcalloc(1, sizeof(*c));
  c->srv = srv;
  c->peer = *from;
  c->send_id = (uint16_t)(peer_conn_id & 0xffff);
  c->recv_id = (uint16_t)((peer_conn_id + 1) & 0xffff);
  c->seq = (uint16_t)(1 + (rand32() % 65535));
  c->ack = peer_seq;
  c->expected = (uint16_t)((peer_seq + 1) & 0xffff);
  c->refs = 1;
  c->last_seen = now_mono();
  pthread_mutex_init(&c->lock, NULL);
  pthread_cond_init(&c->cond, NULL);
  pthread_mutex_lock(&srv->lock);
  c->next = srv->conns;
  srv->conns = c;
  pthread_mutex_unlock(&srv->lock);
  return c;
}

static void ut_conn_free(utp_conn *c) {
  if (c->rx) free(c->rx);
  if (c->pend) free(c->pend);
  pthread_mutex_destroy(&c->lock);
  pthread_cond_destroy(&c->cond);
  free(c);
}

void utp_conn_close(utp_conn *c) {
  if (!c) return;
  pthread_mutex_lock(&c->lock);
  if (c->closed) { pthread_mutex_unlock(&c->lock); return; }
  c->closed = 1;
  ut_send_pkt(c, ST_FIN, NULL, 0, c->send_id, c->seq, c->ack);
  pthread_cond_broadcast(&c->cond);
  pthread_mutex_unlock(&c->lock);
}

utp_conn *utp_conn_ref(utp_conn *c) {
  if (!c) return NULL;
  pthread_mutex_lock(&c->lock);
  c->refs++;
  pthread_mutex_unlock(&c->lock);
  return c;
}

void utp_conn_unref(utp_conn *c) {
  if (!c) return;
  pthread_mutex_lock(&c->lock);
  c->refs--;
  int dead = c->refs <= 0;
  pthread_mutex_unlock(&c->lock);
  if (!dead) return;
  utp_srv *srv = c->srv;
  pthread_mutex_lock(&srv->lock);
  utp_conn **pp = &srv->conns;
  while (*pp) {
    if (*pp == c) { *pp = c->next; break; }
    pp = &(*pp)->next;
  }
  pthread_mutex_unlock(&srv->lock);
  ut_conn_free(c);
}

ssize_t utp_conn_write(utp_conn *c, const void *buf, size_t n) {
  if (!c) return -1;
  pthread_mutex_lock(&c->lock);
  if (c->closed) { pthread_mutex_unlock(&c->lock); return -1; }
  ssize_t rc = ut_conn_write_locked(c, buf, n);
  pthread_mutex_unlock(&c->lock);
  return rc;
}

ssize_t utp_conn_read(utp_conn *c, void *buf, size_t n, int timeout_ms) {
  if (!c || n == 0) return 0;
  double deadline = now_mono() + (timeout_ms > 0 ? timeout_ms / 1000.0 : 20.0);
  pthread_mutex_lock(&c->lock);
  while (c->rx_len == 0 && !c->closed) {
    double left = deadline - now_mono();
    if (left <= 0) { pthread_mutex_unlock(&c->lock); return 0; }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    long add = (long)(left * 1000000000.0);
    ts.tv_nsec += add;
    while (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    pthread_cond_timedwait(&c->cond, &c->lock, &ts);
  }
  if (c->rx_len == 0) { pthread_mutex_unlock(&c->lock); return 0; }
  size_t take = c->rx_len < n ? c->rx_len : n;
  memcpy(buf, c->rx, take);
  if (take < c->rx_len) memmove(c->rx, c->rx + take, c->rx_len - take);
  c->rx_len -= take;
  pthread_mutex_unlock(&c->lock);
  return (ssize_t)take;
}

int utp_conn_peer(utp_conn *c, char *ip, size_t iplen, int *port) {
  if (!c || !ip) return -1;
  snprintf(ip, iplen, "%s", inet_ntoa(c->peer.sin_addr));
  if (port) *port = ntohs(c->peer.sin_port);
  return 0;
}

/* ---------------- 监听与服务线程 ---------------- */

static void ut_dispatch(utp_srv *srv, const uint8_t *data, size_t n,
                        const struct sockaddr_in *from) {
  uint8_t type;
  uint16_t conn_id, seq, ack;
  size_t plen = 0;
  int off = ut_decode(data, n, &type, &conn_id, &seq, &ack, &plen);
  if (off == 0) return;

  if (type == ST_SYN) {
    utp_conn *c = ut_conn_new(srv, from, conn_id, seq);
    c->established = 1;
    ut_send_state(c, c->ack);
    if (srv->verbose)
      vlog("μTP SYN 来自 %s:%d", inet_ntoa(from->sin_addr), ntohs(from->sin_port));
    if (srv->cb) {
      utp_conn *ref = utp_conn_ref(c);
      srv->cb(ref, srv->ctx);
    }
    utp_conn_unref(c);   /* 松掉创建时的那一份，回调自己持有引用 */
    return;
  }

  utp_conn *c = NULL;
  pthread_mutex_lock(&srv->lock);
  for (utp_conn *p = srv->conns; p; p = p->next) {
    if (p->peer.sin_addr.s_addr != from->sin_addr.s_addr || p->peer.sin_port != from->sin_port) continue;
    if (p->recv_id == conn_id || p->send_id == conn_id) { c = p; break; }
  }
  pthread_mutex_unlock(&srv->lock);
  if (!c) return;
  ut_handle_packet(srv, c, type, seq, ack, data + off, plen, from);
}

static void ut_retransmit(utp_srv *srv, double now) {
  pthread_mutex_lock(&srv->lock);
  utp_conn *list[UT_MAX_CONN];
  size_t nl = 0;
  for (utp_conn *p = srv->conns; p && nl < UT_MAX_CONN; p = p->next) list[nl++] = p;
  pthread_mutex_unlock(&srv->lock);
  for (size_t i = 0; i < nl; i++) {
    utp_conn *c = list[i];
    pthread_mutex_lock(&c->lock);
    if (!c->closed) {
      for (int k = 0; k < UT_UNACKED; k++) {
        if (!c->unacked[k].used) continue;
        if (now - c->unacked[k].ts < UT_RETRY) continue;
        c->unacked[k].ts = now;
        ut_send_pkt(c, ST_DATA, c->unacked[k].data, c->unacked[k].len, c->send_id,
                    c->unacked[k].seq, c->ack);
      }
    }
    pthread_mutex_unlock(&c->lock);
  }
}

static void *ut_thread(void *arg) {
  utp_srv *srv = arg;
  uint8_t buf[65536];
  double next_retx = now_mono() + UT_RETRY;
  while (!srv->stop) {
    struct timeval tv = {0, 20000};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(srv->fd, &rf);
    int rc = select(srv->fd + 1, &rf, NULL, NULL, &tv);
    if (rc > 0 && FD_ISSET(srv->fd, &rf)) {
      for (int k = 0; k < 32; k++) {
        struct sockaddr_in from;
        socklen_t sl = sizeof(from);
        ssize_t n = recvfrom(srv->fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &sl);
        if (n <= 0) break;
        if (srv->verbose) vlog("μTP 收包 %zd 字节 来自 %s:%d", n, inet_ntoa(from.sin_addr), ntohs(from.sin_port));
        ut_dispatch(srv, buf, (size_t)n, &from);
      }
    }
    double now = now_mono();
    if (now >= next_retx) {
      next_retx = now + UT_RETRY;
      ut_retransmit(srv, now);
    }
  }
  return NULL;
}

utp_server *utp_server_start(int port, int verbose, utp_conn_cb cb, void *ctx,
                             const uint8_t infohash[20]) {
  utp_srv *srv = xcalloc(1, sizeof(*srv));
  srv->fd = udp_bind(NULL, port);
  if (srv->fd < 0) { free(srv); return NULL; }
  set_nonblock(srv->fd);
  struct sockaddr_in self;
  socklen_t sl = sizeof(self);
  if (getsockname(srv->fd, (struct sockaddr *)&self, &sl) == 0) srv->port = ntohs(self.sin_port);
  else srv->port = port;
  srv->verbose = verbose;
  srv->cb = cb;
  srv->ctx = ctx;
  if (infohash) memcpy(srv->infohash, infohash, 20);
  pthread_mutex_init(&srv->lock, NULL);
  pthread_create(&srv->th, NULL, ut_thread, srv);
  if (verbose) logmsg("μTP 监听: UDP %d", srv->port);
  return srv;
}

void utp_server_stop(utp_server *u) {
  if (!u) return;
  utp_srv *srv = u;
  srv->stop = 1;
  pthread_join(srv->th, NULL);
  pthread_mutex_lock(&srv->lock);
  utp_conn *c = srv->conns;
  while (c) {
    utp_conn *n = c->next;
    c->next = NULL;
    c->refs = 1;
    ut_conn_free(c);
    c = n;
  }
  srv->conns = NULL;
  pthread_mutex_unlock(&srv->lock);
  if (srv->fd >= 0) close(srv->fd);
  pthread_mutex_destroy(&srv->lock);
  free(srv);
}
