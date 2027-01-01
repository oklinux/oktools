/* 传输抽象：TCP 直连 与 uTP（BEP29，自定义最小可靠流）。
 * uTP 头部 20 字节大端：type<<4|ver, ext, conn_id(2), ts(4), ts_diff(4), wnd(4), seq(2), ack(2)
 */
#include "ok.h"
#include "okproto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define UTP_DATA 0
#define UTP_FIN 1
#define UTP_STATE 2
#define UTP_RESET 3
#define UTP_SYN 4
#define UTP_MTU 1400
#define UTP_WINDOW 256

typedef struct {
  uint16_t seq;
  uint16_t len;
  char data[UTP_MTU];
  double sent_at;
  int acked;
} utp_out;

struct bts {
  int kind;            /* 0=TCP 1=uTP */
  int fd;
  struct sockaddr_in peer;
  uint16_t conn_id;
  uint16_t seq;        /* 我方下一个 seq */
  uint16_t ack;        /* 已收到的对端 seq */
  int established;
  /* 发送队列 */
  utp_out *outq;
  size_t nout, capout;
  /* 接收缓冲 */
  strb inbuf;
  double last_activity;
  uint32_t peer_ts;    /* 对端最近一次 timestamp（微秒） */
  uint32_t my_ts;      /* 我方上次发送的 timestamp */
};

static uint16_t be16(const unsigned char *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void put16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void put32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}
static uint32_t be32(const unsigned char *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ---------------- TCP ---------------- */
static int tcp_open_peer(const char *ip, int port, int timeout_ms) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  char ps[16];
  snprintf(ps, sizeof(ps), "%d", port);
  if (getaddrinfo(ip, ps, &hints, &res) != 0 || !res) return -1;
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0) { freeaddrinfo(res); return -1; }
  set_nonblock(fd);
  int rc = connect(fd, res->ai_addr, res->ai_addrlen);
  if (rc != 0 && errno != EINPROGRESS) { close(fd); freeaddrinfo(res); return -1; }
  fd_set wf;
  FD_ZERO(&wf);
  FD_SET(fd, &wf);
  struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
  int sel = select(fd + 1, NULL, &wf, NULL, &tv);
  int err = 0;
  socklen_t el = sizeof(err);
  if (sel <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) {
    close(fd);
    freeaddrinfo(res);
    return -1;
  }
  int fl = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
  struct timeval rto = {20, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof(rto));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &rto, sizeof(rto));
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  freeaddrinfo(res);
  return fd;
}

bts *bts_tcp(const char *ip, int port, int timeout_ms) {
  int fd = tcp_open_peer(ip, port, timeout_ms);
  if (fd < 0) return NULL;
  bts *s = xcalloc(1, sizeof(*s));
  s->kind = 0;
  s->fd = fd;
  s->established = 1;
  strb_init(&s->inbuf);
  s->last_activity = now_mono();
  return s;
}

/* ---------------- uTP ---------------- */
static void utp_send_pkt(bts *s, uint8_t type, uint16_t seq, uint16_t ack,
                         const void *payload, size_t plen) {
  unsigned char pkt[20 + UTP_MTU];
  pkt[0] = (unsigned char)((type << 4) | 1);
  pkt[1] = 0;
  put16(pkt + 2, s->conn_id);
  s->my_ts = (uint32_t)(now_mono() * 1000000.0);
  put32(pkt + 4, s->my_ts);
  put32(pkt + 8, (uint32_t)(s->my_ts - s->peer_ts));
  put32(pkt + 12, UTP_WINDOW);
  put16(pkt + 16, seq);
  put16(pkt + 18, ack);
  if (plen > UTP_MTU) plen = UTP_MTU;
  if (plen) memcpy(pkt + 20, payload, plen);
  sendto(s->fd, pkt, 20 + plen, 0, (struct sockaddr *)&s->peer, sizeof(s->peer));
}

static void utp_queue(bts *s, const void *data, size_t n) {
  while (n) {
    size_t take = n > UTP_MTU ? UTP_MTU : n;
    if (s->nout == s->capout) {
      s->capout = s->capout ? s->capout * 2 : 32;
      s->outq = xrealloc(s->outq, s->capout * sizeof(utp_out));
    }
    utp_out *o = &s->outq[s->nout++];
    o->seq = s->seq;
    o->len = (uint16_t)take;
    memcpy(o->data, data, take);
    o->sent_at = now_mono();
    o->acked = 0;
    utp_send_pkt(s, UTP_DATA, o->seq, s->ack, o->data, o->len);
    s->seq++;
    data = (const char *)data + take;
    n -= take;
  }
}

/* 处理收到的包；返回 1 表示有进展 */
static int utp_process(bts *s, int timeout_ms) {
  int progress = 0;
  fd_set rf;
  FD_ZERO(&rf);
  FD_SET(s->fd, &rf);
  struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
  if (select(s->fd + 1, &rf, NULL, NULL, &tv) <= 0) return 0;
  for (;;) {
    unsigned char buf[20 + UTP_MTU];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t r = recvfrom(s->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    if (r <= 0) break;
    if (r < 20) continue;
    if (s->peer.sin_port && from.sin_port != s->peer.sin_port) continue;
    if (!s->peer.sin_port) s->peer = from;
    uint8_t type = (uint8_t)(buf[0] >> 4);
    uint16_t seq = be16(buf + 16), ack = be16(buf + 18);
    s->peer_ts = be32(buf + 4);
    if (be16(buf + 2) != s->conn_id) {
      if (g_verbose) fprintf(stderr, "  uTP 收到 conn_id 不匹配的包 type=%u\n", type);
      continue;
    }
    if (g_verbose) fprintf(stderr, "  uTP 收 type=%u seq=%u ack=%u len=%zd\n", type, seq, ack, r - 20);
    s->last_activity = now_mono();
    progress = 1;
    switch (type) {
      case UTP_STATE:
      case UTP_DATA: {
        /* 确认我方已发的包 */
        for (size_t i = 0; i < s->nout; i++)
          if (s->outq[i].seq < ack && !s->outq[i].acked) s->outq[i].acked = 1;
        size_t w = 0;
        for (size_t i = 0; i < s->nout; i++)
          if (!s->outq[i].acked) s->outq[w++] = s->outq[i];
        s->nout = w;
        if (type == UTP_STATE && s->established != 1) {
          /* 收到对端对我方 SYN 的应答 */
          s->established = 1;
          s->ack = seq;              /* STATE 不占序号 */
          s->seq = (uint16_t)(s->seq + 1);
        }
        if (type == UTP_DATA) {
          if ((int16_t)(seq - s->ack) <= 0) {
            size_t plen = (size_t)r - 20;
            strb_add(&s->inbuf, buf + 20, plen);
            s->ack = (uint16_t)(seq + 1);
          }
          utp_send_pkt(s, UTP_STATE, s->seq, s->ack, NULL, 0);
        }
        break;
      }
      case UTP_FIN:
        s->established = 2;
        break;
      case UTP_RESET:
        s->established = -1;
        break;
      case UTP_SYN: {
        /* 被动方：回 STATE */
        s->conn_id = be16(buf + 2);
        s->ack = (uint16_t)(seq + 1);
        s->peer = from;
        s->established = 1;
        utp_send_pkt(s, UTP_STATE, s->seq, s->ack, NULL, 0);
        break;
      }
      default:
        break;
    }
  }
  return progress;
}

static void utp_retransmit(bts *s) {
  double now = now_mono();
  for (size_t i = 0; i < s->nout; i++)
    if (!s->outq[i].acked && now - s->outq[i].sent_at > 0.5) {
      utp_send_pkt(s, UTP_DATA, s->outq[i].seq, s->ack, s->outq[i].data, s->outq[i].len);
      s->outq[i].sent_at = now;
    }
}

bts *bts_utp(const char *ip, int port, const unsigned char infohash[20], int timeout_ms) {
  (void)infohash;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return NULL;
  struct sockaddr_in me;
  memset(&me, 0, sizeof(me));
  me.sin_family = AF_INET;
  me.sin_addr.s_addr = htonl(INADDR_ANY);
  me.sin_port = 0;
  if (bind(fd, (struct sockaddr *)&me, sizeof(me)) != 0) { close(fd); return NULL; }
  set_nonblock(fd);
  bts *s = xcalloc(1, sizeof(*s));
  s->kind = 1;
  s->fd = fd;
  strb_init(&s->inbuf);
  memset(&s->peer, 0, sizeof(s->peer));
  s->peer.sin_family = AF_INET;
  inet_pton(AF_INET, ip, &s->peer.sin_addr);
  s->peer.sin_port = htons((uint16_t)port);
  s->conn_id = (uint16_t)rand32();
  s->seq = (uint16_t)(rand32() & 0x7fff);
  s->ack = 0;
  s->last_activity = now_mono();
  /* SYN 三次握手 */
  for (int i = 0; i < 3 && !s->established; i++) {
    utp_send_pkt(s, UTP_SYN, s->seq, 0, NULL, 0);
    double t0 = now_mono();
    while ((now_mono() - t0) * 1000 < timeout_ms / 3 && !s->established) {
      if (!utp_process(s, 100)) continue;
      if (s->established) break;
    }
  }
  if (s->established != 1) {
    close(fd);
    free(s);
    return NULL;
  }
  return s;
}

/* ---------------- 统一读写 ---------------- */
int bts_write(bts *s, const void *data, size_t n) {
  if (!s) return -1;
  if (s->kind == 0) {
    size_t off = 0;
    while (off < n) {
      ssize_t w = send(s->fd, (const char *)data + off, n - off, MSG_NOSIGNAL);
      if (w <= 0) return -1;
      off += (size_t)w;
    }
    return 0;
  }
  utp_queue(s, data, n);
  return 0;
}

int bts_readable(bts *s, int timeout_ms) {
  if (!s) return 0;
  if (s->kind == 0) {
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(s->fd, &rf);
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    return select(s->fd + 1, &rf, NULL, NULL, &tv) > 0;
  }
  if (s->inbuf.len) return 1;
  return utp_process(s, timeout_ms) && s->inbuf.len;
}

int bts_read(bts *s, void *data, size_t n) {
  if (!s) return -1;
  if (s->kind == 0) {
    size_t got = 0;
    while (got < n) {
      ssize_t r = recv(s->fd, (char *)data + got, n - got, 0);
      if (r <= 0) return -1;
      got += (size_t)r;
    }
    return 0;
  }
  size_t got = 0;
  while (got < n) {
    if (s->inbuf.len) {
      size_t take = s->inbuf.len < (n - got) ? s->inbuf.len : (n - got);
      memcpy((char *)data + got, strb_str(&s->inbuf), take);
      got += take;
      strb rest;
      strb_init(&rest);
      if (s->inbuf.len > take) strb_add(&rest, strb_str(&s->inbuf) + take, s->inbuf.len - take);
      strb_free(&s->inbuf);
      s->inbuf = rest;
      continue;
    }
    if (s->established == 2 || s->established < 0) return got ? (int)got : -1;
    double t0 = now_mono();
    int progressed = 0;
    while ((now_mono() - t0) * 1000 < 20000) {
      utp_retransmit(s);
      if (utp_process(s, 100) && s->inbuf.len) { progressed = 1; break; }
    }
    if (!progressed) return got ? (int)got : -1;
  }
  return 0;
}

void bts_close(bts *s) {
  if (!s) return;
  if (s->kind == 1 && s->established == 1)
    utp_send_pkt(s, UTP_FIN, s->seq, s->ack, NULL, 0);
  close(s->fd);
  free(s->outq);
  strb_free(&s->inbuf);
  free(s);
}
