/* LSD（BEP14）：组播 239.192.152.143:6771 通告 infohash 与端口，也收别人的通告。
 * 报文是 bencode 字典：d1:announce20:<infohash>4:porti<port>ee 之类。
 */
#include "ok.h"
#include "okbencode.h"
#include "okproto.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define LSD_GROUP "239.192.152.143"
#define LSD_PORT 6771

struct lsd_sock {
  int fd;
  unsigned char ih[20];
  int port;
  int verbose;
};

lsd_sock *lsd_start(const unsigned char infohash[20], int port, int verbose) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return NULL;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(LSD_PORT);
  if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(fd);
    return NULL;
  }
  struct ip_mreq mreq;
  memset(&mreq, 0, sizeof(mreq));
  inet_pton(AF_INET, LSD_GROUP, &mreq.imr_multiaddr);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
  unsigned char ttl = 2;
  setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
  setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &one, sizeof(one));
  set_nonblock(fd);
  lsd_sock *l = xcalloc(1, sizeof(*l));
  l->fd = fd;
  memcpy(l->ih, infohash, 20);
  l->port = port;
  l->verbose = verbose;
  return l;
}

void lsd_announce(lsd_sock *l) {
  if (!l) return;
  node *d = nnew(N_DICT);
  ndict_set_str(d, "announce", (const char *)l->ih, 20);
  ndict_set_int(d, "port", l->port);
  ndict_set_str(d, "peer_id", "okwebview-c", 11);
  strb b;
  strb_init(&b);
  benc(d, &b);
  nfree(d);
  struct sockaddr_in dst;
  memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(LSD_PORT);
  inet_pton(AF_INET, LSD_GROUP, &dst.sin_addr);
  sendto(l->fd, strb_str(&b), b.len, 0, (struct sockaddr *)&dst, sizeof(dst));
  strb_free(&b);
  if (l->verbose) fprintf(stderr, "  LSD 通告 %d 字节\n", 64);
}

size_t lsd_collect(lsd_sock *l, bt_peer *out, size_t max) {
  if (!l) return 0;
  size_t n = 0;
  for (;;) {
    char buf[2048];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t r = recvfrom(l->fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
    if (r <= 0) break;
    const char *nx = NULL;
    node *d = bdec(buf, buf + r, &nx);
    if (!d || d->t != N_DICT) { nfree(d); continue; }
    size_t ihlen = 0;
    const char *ih = nstr(d, "announce", &ihlen);
    long long pt = nint(d, "port", 0);
    if (ih && ihlen == 20 && pt > 0 && pt < 65536 && n < max) {
      if (memcmp(ih, l->ih, 20) == 0 && (int)pt != l->port) {
        char ip[64];
        inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
        snprintf(out[n].ip, sizeof(out[n].ip), "%s", ip);
        out[n].port = (int)pt;
        n++;
        if (l->verbose) fprintf(stderr, "  LSD 发现 peer %s:%lld\n", ip, pt);
      }
    }
    nfree(d);
  }
  return n;
}

void lsd_stop(lsd_sock *l) {
  if (!l) return;
  close(l->fd);
  free(l);
}
