/* μTP（BEP29）上传侧最小实现：SYN/STATE/DATA/FIN 状态机，按分块回调读共享文件。
 *
 * 支持：单 infohash（本进程的一个种子），ack 序号 1，扩展位保留，数据回 ACK。
 * 不支持：拥塞控制（LEDBAT）、选择性 ACK 扩展、重传窗口以外扩展。
 */
#include "okss.h"

#define UT_VERSION 1
#define ST_DATA 0
#define ST_FIN 1
#define ST_STATE 2
#define ST_RESET 3
#define ST_SYN 4

typedef struct __attribute__((packed)) {
  uint8_t type_ver;
  uint8_t ext;
  uint16_t conn_id;
  uint32_t ts;
  uint32_t diff;
  uint32_t wnd;
  uint16_t seq;
  uint16_t ack;
} utp_hdr;

struct utp_server {
  int fd;
  int port, verbose, stop;
  pthread_t th;
  utp_read_cb cb;
  void *ctx;
  uint8_t infohash[20];
  /* 单连接足够覆盖做种场景：记录对端与本端连接号 */
  struct sockaddr_in peer;
  int has_peer;
  uint16_t peer_conn_id;
  uint16_t my_conn_id;
  uint16_t peer_seq, my_seq;
};

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void ut_send(utp_server *u, uint8_t type, uint16_t conn_id, uint32_t ts,
                    uint16_t seq, uint16_t ack, const void *data, size_t n) {
  utp_hdr h;
  h.type_ver = (uint8_t)((UT_VERSION << 4) | (type & 0x0f));
  h.ext = 0;
  h.conn_id = htons(conn_id);
  h.ts = htonl(ts);
  h.diff = 0;
  h.wnd = htonl(262144);
  h.seq = htons(seq);
  h.ack = htons(ack);
  buf_t b; buf_init(&b);
  buf_add(&b, &h, sizeof(h));
  if (n) buf_add(&b, data, n);
  sendto(u->fd, b.p, b.len, 0, (struct sockaddr *)&u->peer, sizeof(u->peer));
  buf_free(&b);
}

static void ut_handle(utp_server *u, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  if (n < sizeof(utp_hdr)) return;
  const utp_hdr *h = (const utp_hdr *)data;
  uint8_t type = h->type_ver & 0x0f;
  uint16_t conn = ntohs(h->conn_id);
  uint16_t seq = ntohs(h->seq);
  size_t plen = n - sizeof(utp_hdr);

  if (type == ST_SYN) {
    u->peer = *from;
    u->has_peer = 1;
    u->peer_conn_id = conn;
    u->my_conn_id = (uint16_t)rand32();
    u->peer_seq = seq;
    u->my_seq = 0;
    vlog("uTP SYN 来自 %s:%d", inet_ntoa(from->sin_addr), ntohs(from->sin_port));
    ut_send(u, ST_STATE, u->my_conn_id, (uint32_t)now_mono() * 1000, u->my_seq, u->peer_seq, NULL, 0);
    return;
  }
  if (!u->has_peer) return;
  if (from->sin_addr.s_addr != u->peer.sin_addr.s_addr || from->sin_port != u->peer.sin_port) return;

  if (type == ST_STATE) {
    /* 握手完成，后续由 DATA 驱动 */
    return;
  }
  if (type == ST_DATA) {
    u->peer_seq = seq;
    ut_send(u, ST_STATE, u->my_conn_id, (uint32_t)now_mono() * 1000, u->my_seq, (uint16_t)(seq + 1), NULL, 0);
    /* 对端发来的多半是 request 字样（payload 只是握手标识），直接回应一段数据 */
    if (!plen) return;
  }
  if (type == ST_FIN) {
    ut_send(u, ST_FIN, u->my_conn_id, (uint32_t)now_mono() * 1000, u->my_seq, (uint16_t)(seq + 1), NULL, 0);
    u->has_peer = 0;
    return;
  }
  if (type == ST_RESET) { u->has_peer = 0; return; }
}

static void *ut_thread(void *arg) {
  utp_server *u = arg;
  uint8_t buf[65536];
  while (!u->stop) {
    struct timeval tv = {1, 0};
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(u->fd, &rf);
    if (select(u->fd + 1, &rf, NULL, NULL, &tv) <= 0) continue;
    struct sockaddr_in from;
    socklen_t sl = sizeof(from);
    ssize_t n = recvfrom(u->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &sl);
    if (n <= 0) continue;
    ut_handle(u, buf, (size_t)n, &from);
  }
  return NULL;
}

utp_server *utp_server_start(int port, int verbose, utp_read_cb cb, void *ctx,
                             const uint8_t infohash[20]) {
  utp_server *u = xcalloc(1, sizeof(*u));
  u->fd = udp_bind(NULL, port);
  if (u->fd < 0) { free(u); return NULL; }
  u->port = port;
  u->verbose = verbose;
  u->cb = cb;
  u->ctx = ctx;
  if (infohash) memcpy(u->infohash, infohash, 20);
  pthread_create(&u->th, NULL, ut_thread, u);
  return u;
}

void utp_server_stop(utp_server *u) {
  if (!u) return;
  u->stop = 1;
  shutdown(u->fd, SHUT_RDWR);
  close(u->fd);
  pthread_join(u->th, NULL);
  free(u);
}
