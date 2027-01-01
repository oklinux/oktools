/* eMule KAD（Kademlia）：Kad2 混淆封装、HELLO/HELLO_RES_ACK 握手验证、
 * FIND_NODE 收敛、发布源、查询应答、nodes.dat 引导。
 * 与 Python 版 _kad_obf/_kad_deobf/_hello_payload/_hello_res_payload 逐字段对齐。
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
#define KAD_HELLO_RES_ACK 0x22
#define KAD_VER 8
#define KAD_CRYPT_MAGIC 0x395F2EC1u
#define KAD_SEARCH_TOLERANCE 16777216ull

#define KAD_TAG_FILENAME 0x01
#define KAD_TAG_FILESIZE 0x02
#define KAD_TAG_SOURCETYPE 0xFF
#define KAD_TAG_SOURCEIP 0xFE
#define KAD_TAG_SOURCEPORT 0xFD
#define KAD_TAG_SOURCEUPORT 0xFC
#define KAD_TAG_KADMISCOPTIONS 0xF2
#define KAD_KADMISCOPTIONS_REQ_ACK 0x04

static const uint8_t KAD_CRYPT_FORBIDDEN[6] = { 0xC5, 0xE5, 0xE4, 0xA3, 0xB2, 0xD4 };

typedef struct {
  uint8_t hash[16];
  char *name;
  uint64_t size;
} kad_file;

typedef struct {
  uint8_t id[16];
  struct sockaddr_in sa;
  time_t seen;
  uint32_t key;
  int verified;
} kad_contact;

typedef struct kad_node {
  int fd;
  int port;
  uint8_t node_id[16];
  uint32_t verify_key;
  int verbose;
  int stop;
  pthread_t th;
  pthread_mutex_t lock;
  kad_contact *contacts;
  size_t ncontacts, cap;
  kad_file *files;
  size_t nfiles, fcap;
  kad_contact found[64];
  size_t nfound;
  struct { uint8_t ip[4]; uint16_t port; } srcs[64];
  size_t nsrc;
  /* 谁要：向我查询 SEARCH_SOURCE 的对端（源地址=它自己真实打开的地址） */
  struct { uint8_t hash[16]; struct sockaddr_in sa; double seen; } want[64];
  size_t nwant;
} kad_node;

/* ---------------- 标签与包 ---------------- */

static void kad_tag_int8(buf_t *b, uint8_t tid, uint8_t v) {
  buf_addc(b, 0x03); buf_addc(b, (char)tid); buf_addc(b, (char)v);
}
static void kad_tag_int16(buf_t *b, uint8_t tid, uint16_t v) {
  buf_addc(b, 0x03); buf_addc(b, (char)tid);
  char t[2] = {(char)(v & 0xff), (char)(v >> 8)};
  buf_add(b, t, 2);
}
static void kad_tag_int32(buf_t *b, uint8_t tid, uint32_t v) {
  buf_addc(b, 0x03); buf_addc(b, (char)tid);
  char t[4] = {(char)(v & 0xff), (char)((v >> 8) & 0xff), (char)((v >> 16) & 0xff), (char)((v >> 24) & 0xff)};
  buf_add(b, t, 4);
}
static void kad_tag_str(buf_t *b, uint8_t tid, const char *s) {
  size_t n = strlen(s);
  buf_addc(b, 0x02); buf_addc(b, (char)tid);
  buf_addc(b, (char)(n & 0xff)); buf_addc(b, (char)(n >> 8));
  buf_add(b, s, n);
}

static void kad_pkt(buf_t *out, uint8_t op, const void *pl, size_t n) {
  buf_addc(out, (char)KAD_PROTO);
  buf_addc(out, (char)op);
  if (n) buf_add(out, pl, n);
}

/* ---------------- 混淆 ---------------- */

static void kad_obf(buf_t *out, const buf_t *pkt, const uint8_t *target_id,
                    uint32_t recv_key, uint32_t sender_key) {
  uint8_t rand2[2];
  rand_bytes(rand2, 2);
  uint8_t km[18];
  int recv_path = 0;
  size_t kmlen;
  if (target_id) {
    memcpy(km, target_id, 16);
    memcpy(km + 16, rand2, 2);
    kmlen = 18;
  } else if (recv_key) {
    km[0] = (uint8_t)(recv_key & 0xff); km[1] = (uint8_t)((recv_key >> 8) & 0xff);
    km[2] = (uint8_t)((recv_key >> 16) & 0xff); km[3] = (uint8_t)((recv_key >> 24) & 0xff);
    memcpy(km + 4, rand2, 2);
    kmlen = 6;
    recv_path = 1;
  } else {
    buf_add(out, pkt->p, pkt->len);
    return;
  }
  uint8_t key[16];
  md5_buf(km, kmlen, key);

  buf_t plain; buf_init(&plain);
  char magic[4] = {(char)(KAD_CRYPT_MAGIC & 0xff), (char)((KAD_CRYPT_MAGIC >> 8) & 0xff),
                   (char)((KAD_CRYPT_MAGIC >> 16) & 0xff), (char)((KAD_CRYPT_MAGIC >> 24) & 0xff)};
  buf_add(&plain, magic, 4);
  buf_addc(&plain, 0);
  char rk[4] = {(char)(recv_key & 0xff), (char)((recv_key >> 8) & 0xff), (char)((recv_key >> 16) & 0xff), (char)((recv_key >> 24) & 0xff)};
  buf_add(&plain, rk, 4);
  char sk[4] = {(char)(sender_key & 0xff), (char)((sender_key >> 8) & 0xff), (char)((sender_key >> 16) & 0xff), (char)((sender_key >> 24) & 0xff)};
  buf_add(&plain, sk, 4);
  buf_add(&plain, pkt->p, pkt->len);
  rc4_crypt(key, 16, (uint8_t *)plain.p, plain.len);

  uint8_t b0;
  while (1) {
    b0 = (uint8_t)rand32();
    b0 = recv_path ? (uint8_t)((b0 & 0xfe) | 0x02) : (uint8_t)(b0 & 0xfc);
    int bad = 0;
    for (int i = 0; i < 6; i++) if (b0 == KAD_CRYPT_FORBIDDEN[i]) { bad = 1; break; }
    if (!bad) break;
  }
  buf_addc(out, (char)b0);
  buf_add(out, rand2, 2);
  buf_add(out, plain.p, plain.len);
  buf_free(&plain);
}

static int kad_deobf(kad_node *k, const uint8_t *data, size_t n, buf_t *out,
                     uint32_t *rvk, uint32_t *svk) {
  if (n < 12) return 0;
  const uint8_t *rand2 = data + 1;
  uint8_t km[18];
  int ok = 0;
  for (int pass = 0; pass < 2 && !ok; pass++) {
    size_t kmlen;
    if (pass == 0) { memcpy(km, k->node_id, 16); memcpy(km + 16, rand2, 2); kmlen = 18; }
    else {
      km[0] = (uint8_t)(k->verify_key & 0xff); km[1] = (uint8_t)((k->verify_key >> 8) & 0xff);
      km[2] = (uint8_t)((k->verify_key >> 16) & 0xff); km[3] = (uint8_t)((k->verify_key >> 24) & 0xff);
      memcpy(km + 4, rand2, 2); kmlen = 6;
    }
    uint8_t key[16];
    md5_buf(km, kmlen, key);
    buf_t plain; buf_init(&plain);
    buf_add(&plain, data + 3, n - 3);
    rc4_crypt(key, 16, (uint8_t *)plain.p, plain.len);
    if (plain.len >= 4) {
      uint32_t magic = (uint32_t)(uint8_t)plain.p[0] | ((uint32_t)(uint8_t)plain.p[1] << 8) |
                       ((uint32_t)(uint8_t)plain.p[2] << 16) | ((uint32_t)(uint8_t)plain.p[3] << 24);
      if (magic == KAD_CRYPT_MAGIC) {
        size_t pad = (uint8_t)plain.p[4];
        size_t off = 5 + pad;
        if (plain.len >= off + 10) {
          uint32_t r = (uint32_t)(uint8_t)plain.p[off] | ((uint32_t)(uint8_t)plain.p[off+1] << 8) |
                       ((uint32_t)(uint8_t)plain.p[off+2] << 16) | ((uint32_t)(uint8_t)plain.p[off+3] << 24);
          uint32_t sv = (uint32_t)(uint8_t)plain.p[off+4] | ((uint32_t)(uint8_t)plain.p[off+5] << 8) |
                        ((uint32_t)(uint8_t)plain.p[off+6] << 16) | ((uint32_t)(uint8_t)plain.p[off+7] << 24);
          if (rvk) *rvk = r;
          if (svk) *svk = sv;
          buf_reset(out);
          buf_add(out, plain.p + off + 8, plain.len - off - 8);
          ok = 1;
        }
      }
    }
    buf_free(&plain);
  }
  return ok;
}

/* ---------------- 发送 ---------------- */

static void kad_send_raw(kad_node *k, const void *data, size_t n, struct sockaddr_in *to) {
  sendto(k->fd, data, n, 0, (struct sockaddr *)to, sizeof(*to));
}

static void kad_send_enc(kad_node *k, uint8_t op, const void *pl, size_t n,
                         struct sockaddr_in *to, const uint8_t *target_id, uint32_t recv_key) {
  buf_t pkt; buf_init(&pkt);
  kad_pkt(&pkt, op, pl, n);
  buf_t enc; buf_init(&enc);
  if (target_id || recv_key) kad_obf(&enc, &pkt, target_id, recv_key, k->verify_key);
  else buf_add(&enc, pkt.p, pkt.len);
  kad_send_raw(k, enc.p, enc.len, to);
  buf_free(&enc);
  buf_free(&pkt);
}

/* ---------------- 联系人 ---------------- */

static void kad_add_contact(kad_node *k, const uint8_t id[16], struct sockaddr_in *sa, uint32_t key) {
  pthread_mutex_lock(&k->lock);
  for (size_t i = 0; i < k->ncontacts; i++) {
    if (k->contacts[i].sa.sin_addr.s_addr == sa->sin_addr.s_addr &&
        k->contacts[i].sa.sin_port == sa->sin_port) {
      memcpy(k->contacts[i].id, id, 16);
      k->contacts[i].seen = time(NULL);
      if (key) k->contacts[i].key = key;
      pthread_mutex_unlock(&k->lock);
      return;
    }
  }
  if (k->ncontacts == k->cap) {
    k->cap = k->cap ? k->cap * 2 : 64;
    k->contacts = xrealloc(k->contacts, k->cap * sizeof(kad_contact));
  }
  kad_contact *c = &k->contacts[k->ncontacts++];
  memcpy(c->id, id, 16);
  c->sa = *sa;
  c->seen = time(NULL);
  c->key = key;
  c->verified = 0;
  pthread_mutex_unlock(&k->lock);
}

static uint64_t xor_dist(const uint8_t *a, const uint8_t *b) {
  uint64_t d = 0;
  for (int i = 0; i < 8; i++) d = (d << 8) | (uint8_t)(a[i] ^ b[i]);
  return d;
}

static size_t kad_nearest(kad_node *k, const uint8_t target[16], kad_contact *out, size_t n) {
  pthread_mutex_lock(&k->lock);
  size_t cnt = k->ncontacts;
  kad_contact *tmp = xmalloc((cnt ? cnt : 1) * sizeof(kad_contact));
  if (cnt) memcpy(tmp, k->contacts, cnt * sizeof(kad_contact));
  pthread_mutex_unlock(&k->lock);
  for (size_t i = 1; i < cnt; i++) {
    kad_contact key = tmp[i];
    uint64_t kd = xor_dist(key.id, target);
    size_t j = i;
    while (j > 0 && xor_dist(tmp[j - 1].id, target) > kd) { tmp[j] = tmp[j - 1]; j--; }
    tmp[j] = key;
  }
  size_t take = cnt < n ? cnt : n;
  if (take) memcpy(out, tmp, take * sizeof(kad_contact));
  free(tmp);
  return take;
}

/* ---------------- nodes.dat 引导 ---------------- */

static uint32_t kad_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int kad_load_nodes_dat(kad_node *k) {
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
  send(fd, req.p, req.len, MSG_NOSIGNAL);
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

  uint8_t *plain = NULL;
  size_t plen = 0;
  z_stream zs;
  memset(&zs, 0, sizeof(zs));
  if (inflateInit(&zs) == Z_OK) {
    size_t cap = dlen * 8 + 8192;
    plain = xmalloc(cap);
    zs.next_in = comp;
    zs.avail_in = (uInt)dlen;
    zs.next_out = plain;
    zs.avail_out = (uInt)cap;
    int rc = inflate(&zs, Z_FINISH);
    if (rc == Z_STREAM_END || rc == Z_OK) plen = cap - zs.avail_out;
    inflateEnd(&zs);
  }
  const uint8_t *src = (plain && plen) ? plain : comp;
  size_t src_len = (plain && plen) ? plen : dlen;
  if (src_len >= 16) {
    /* nodes.dat 有两种头：v1 直接是 4 字节计数；v2 是 [0][2][count] 12 字节头，
       记录长度随之变化（25/34 字节），按 (总长-头长)/计数 反推步长 */
    size_t off = 0;
    uint32_t cnt = 0;
    if (src_len >= 12 && kad_le32(src) == 0 && kad_le32(src + 4) == 2) {
      cnt = kad_le32(src + 8);
      off = 12;
    } else {
      cnt = kad_le32(src);
      off = 4;
    }
    size_t stride = (cnt && src_len > off) ? (src_len - off) / cnt : 0;
    if (stride < 22) stride = 25;
    for (uint32_t i = 0; i < cnt && off + stride <= src_len; i++, off += stride) {
      uint8_t id[16];
      memcpy(id, src + off, 16);
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      memcpy(&sa.sin_addr.s_addr, src + off + 16, 4);
      sa.sin_port = (uint16_t)((src[off + 20] << 8) | src[off + 21]);
      uint32_t ip = ntohl(sa.sin_addr.s_addr);
      uint32_t a = ip >> 24;
      /* 只收公网地址：排除 0/10/127/169.254/172.16-31/192.168/组播以上 */
      int bad = (ip == 0) || (a == 0) || (a == 10) || (a == 127) || (a >= 224) ||
                (a == 169 && ((ip >> 16) & 0xff) == 254) ||
                (a == 172 && ((ip >> 16) & 0xff) >= 16 && ((ip >> 16) & 0xff) <= 31) ||
                (a == 192 && ((ip >> 16) & 0xff) == 168);
      if (!bad && sa.sin_port) kad_add_contact(k, id, &sa, 0);
    }
  }
  free(plain);
  free(comp);
  return (int)k->ncontacts;
}

/* ---------------- 载荷 ---------------- */

static void kad_hello_payload(kad_node *k, buf_t *b) {
  buf_add(b, k->node_id, 16);
  char tcp[2] = {(char)(k->port & 0xff), (char)(k->port >> 8)};
  buf_add(b, tcp, 2);
  buf_addc(b, KAD_VER);
  buf_addc(b, 0);
}

static void kad_hello_res_payload(kad_node *k, buf_t *b) {
  buf_add(b, k->node_id, 16);
  char tcp[2] = {(char)(k->port & 0xff), (char)(k->port >> 8)};
  buf_add(b, tcp, 2);
  buf_addc(b, KAD_VER);
  buf_addc(b, 2);
  buf_t tags; buf_init(&tags);
  kad_tag_int16(&tags, KAD_TAG_SOURCEUPORT, (uint16_t)k->port);
  kad_tag_int8(&tags, KAD_TAG_KADMISCOPTIONS, KAD_KADMISCOPTIONS_REQ_ACK);
  buf_add(b, tags.p, tags.len);
  buf_free(&tags);
}

/* SEARCH_RES：hash16 + count(u16 LE) + [id16 + tags]，取 SOURCEIP/SOURCEPORT/SOURCEUPORT */
static void kad_parse_src_res(kad_node *k, const uint8_t *pl, size_t plen, const struct sockaddr_in *from) {
  if (plen < 18) return;
  uint16_t count = (uint16_t)(pl[16] | (pl[17] << 8));
  size_t p = 18;
  for (uint16_t i = 0; i < count; i++) {
    if (p + 16 > plen) break;
    p += 16;
    uint8_t ip[4];
    memcpy(ip, &from->sin_addr.s_addr, 4);
    uint16_t tcp = 0;
    while (p + 4 <= plen) {
      uint8_t typ = pl[p];
      uint16_t nl = (uint16_t)(pl[p + 1] | (pl[p + 2] << 8));
      p += 3;
      if (nl != 1 || p >= plen) break;
      uint8_t tid = pl[p++];
      if (typ == 0x02) {                       /* 字符串（u16 长度） */
        if (p + 2 > plen) break;
        uint16_t vl = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        p += 2;
        if (p + vl > plen) break;
        if (tid == KAD_TAG_SOURCEIP && vl >= 4) memcpy(ip, pl + p, 4);
        p += vl;
      } else if (typ == 0x03) {                /* u32 */
        if (p + 4 > plen) break;
        if (tid == KAD_TAG_SOURCEPORT) tcp = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        else if (tid == KAD_TAG_SOURCEUPORT && !tcp) tcp = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        p += 4;
      } else if (typ == 0x08) {                /* u16 */
        if (p + 2 > plen) break;
        if (tid == KAD_TAG_SOURCEPORT && !tcp) tcp = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        else if (tid == KAD_TAG_SOURCEUPORT && !tcp) tcp = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        p += 2;
      } else if (typ == 0x09) {                /* u8 */
        if (p + 1 > plen) break;
        p += 1;
      } else if (typ == 0x07) {                /* bytes（u16 长度） */
        if (p + 2 > plen) break;
        uint16_t vl = (uint16_t)(pl[p] | (pl[p + 1] << 8));
        p += 2;
        if (p + vl > plen) break;
        p += vl;
      } else break;
    }
    if (!tcp || ip[0] == 0 || ip[0] == 255) continue;
    pthread_mutex_lock(&k->lock);
    int dup = 0;
    for (size_t j = 0; j < k->nsrc; j++)
      if (!memcmp(k->srcs[j].ip, ip, 4) && k->srcs[j].port == tcp) { dup = 1; break; }
    if (!dup && k->nsrc < 64) {
      memcpy(k->srcs[k->nsrc].ip, ip, 4);
      k->srcs[k->nsrc].port = tcp;
      k->nsrc++;
    }
    pthread_mutex_unlock(&k->lock);
  }
}

/* ---------------- 对外动作 ---------------- */

void kad_announce_self(void *handle) {
  kad_node *k = handle;
  if (!k) return;
  kad_contact cand[64];
  size_t n = kad_nearest(k, k->node_id, cand, 32);
  buf_t pl; buf_init(&pl);
  kad_hello_payload(k, &pl);
  for (size_t i = 0; i < n; i++)
    kad_send_enc(k, KAD_HELLO_REQ, pl.p, pl.len, &cand[i].sa, cand[i].id, cand[i].verified ? cand[i].key : 0);
  buf_free(&pl);
  vlog("KAD 已向 %zu 个节点宣告自己", n);
}

static size_t kad_find_node(kad_node *k, const uint8_t target[16], kad_contact *out, size_t max) {
  kad_contact near[16];
  size_t nn = kad_nearest(k, target, near, 16);
  buf_t pl; buf_init(&pl);
  buf_add(&pl, target, 16);
  for (size_t i = 0; i < nn; i++) kad_send_enc(k, KAD_REQ, pl.p, pl.len, &near[i].sa, near[i].id, 0);
  buf_free(&pl);
  sleep_ms(600);
  pthread_mutex_lock(&k->lock);
  size_t nf = k->nfound;
  if (nf) memcpy(out, k->found, nf * sizeof(kad_contact));
  k->nfound = 0;
  pthread_mutex_unlock(&k->lock);
  return nf > max ? max : nf;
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

  size_t published = 0;
  for (size_t i = 0; i < nf; i++) {
    kad_contact near[16];
    size_t nn = kad_find_node(k, files[i].hash, near, 12);
    if (nn == 0) nn = kad_nearest(k, files[i].hash, near, 12);
    size_t use = 0;
    for (size_t j = 0; j < nn; j++)
      if ((xor_dist(near[j].id, files[i].hash) >> 60) <= KAD_SEARCH_TOLERANCE) use = j + 1;
    if (use == 0) use = nn < 4 ? nn : 4;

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
    for (size_t j = 0; j < use; j++)
      kad_send_enc(k, KAD_PUBLISH_SOURCE_REQ, pl.p, pl.len, &near[j].sa, near[j].id, 0);
    published += use;
    buf_free(&pl);
    buf_free(&tags);
  }
  for (size_t i = 0; i < nf; i++) free(files[i].name);
  free(files);
  vlog("KAD 发布源：文件 %zu 个，发出 %zu 份", nf, published);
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

/* ---------------- 入站处理 ---------------- */

static void kad_handle_plain(kad_node *k, const uint8_t *data, size_t n, struct sockaddr_in *from,
                             uint32_t peer_key) {
  if (n < 2 || data[0] != KAD_PROTO) return;
  uint8_t op = data[1];
  const uint8_t *pl = data + 2;
  size_t plen = n - 2;

  if (op == KAD_HELLO_REQ && plen >= 20) {
    uint8_t id[16];
    memcpy(id, pl, 16);
    kad_add_contact(k, id, from, peer_key);
    uint32_t rk = 0;
    pthread_mutex_lock(&k->lock);
    for (size_t i = 0; i < k->ncontacts; i++)
      if (k->contacts[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
          k->contacts[i].sa.sin_port == from->sin_port) { rk = k->contacts[i].key; break; }
    pthread_mutex_unlock(&k->lock);
    buf_t rep; buf_init(&rep);
    kad_hello_res_payload(k, &rep);
    kad_send_enc(k, KAD_HELLO_RES, rep.p, rep.len, from, id, rk);
    buf_free(&rep);
  } else if (op == KAD_HELLO_RES && plen >= 20) {
    uint8_t id[16];
    memcpy(id, pl, 16);
    kad_add_contact(k, id, from, peer_key);
    uint8_t ntags = pl[19];
    size_t off = 20;
    int want_ack = 0;
    for (int i = 0; i < ntags && off + 3 <= plen; i++) {
      uint8_t tid = pl[off + 1];
      uint8_t sz = pl[off + 2];
      if (pl[off] == 0x03 && tid == KAD_TAG_KADMISCOPTIONS && sz == 1 && off + 3 < plen &&
          (pl[off + 3] & KAD_KADMISCOPTIONS_REQ_ACK))
        want_ack = 1;
      off += 3 + sz;
    }
    uint32_t key = peer_key;
    if (!key) {
      pthread_mutex_lock(&k->lock);
      for (size_t i = 0; i < k->ncontacts; i++)
        if (k->contacts[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
            k->contacts[i].sa.sin_port == from->sin_port) { key = k->contacts[i].key; break; }
      pthread_mutex_unlock(&k->lock);
    }
    if (want_ack && key) {
      buf_t ack; buf_init(&ack);
      buf_add(&ack, k->node_id, 16);
      buf_addc(&ack, 0);
      kad_send_enc(k, KAD_HELLO_RES_ACK, ack.p, ack.len, from, NULL, key);
      buf_free(&ack);
      sleep_ms(120);
      buf_t hello; buf_init(&hello);
      kad_hello_payload(k, &hello);
      kad_send_enc(k, KAD_HELLO_REQ, hello.p, hello.len, from, id, key);
      buf_free(&hello);
      pthread_mutex_lock(&k->lock);
      for (size_t i = 0; i < k->ncontacts; i++)
        if (k->contacts[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
            k->contacts[i].sa.sin_port == from->sin_port) { k->contacts[i].verified = 1; break; }
      pthread_mutex_unlock(&k->lock);
    }
  } else if (op == KAD_HELLO_RES_ACK) {
    pthread_mutex_lock(&k->lock);
    for (size_t i = 0; i < k->ncontacts; i++)
      if (k->contacts[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
          k->contacts[i].sa.sin_port == from->sin_port) { k->contacts[i].verified = 1; break; }
    pthread_mutex_unlock(&k->lock);
  } else if (op == KAD_REQ && plen >= 16) {
    uint8_t target[16];
    memcpy(target, pl, 16);
    kad_contact near[16];
    size_t nn = kad_nearest(k, target, near, 16);
    buf_t rep; buf_init(&rep);
    buf_add(&rep, k->node_id, 16);
    for (size_t i = 0; i < nn; i++) {
      buf_add(&rep, near[i].id, 16);
      buf_add(&rep, &near[i].sa.sin_addr.s_addr, 4);
      char port[2] = {(char)(ntohs(near[i].sa.sin_port) & 0xff), (char)(ntohs(near[i].sa.sin_port) >> 8)};
      buf_add(&rep, port, 2);
    }
    kad_send_enc(k, KAD_RES, rep.p, rep.len, from, NULL, 0);
    buf_free(&rep);
  } else if (op == KAD_RES && plen >= 16) {
    size_t off = 16;
    pthread_mutex_lock(&k->lock);
    while (off + 24 <= plen && k->nfound < 64) {
      uint8_t id[16];
      memcpy(id, pl + off, 16);
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      memcpy(&sa.sin_addr.s_addr, pl + off + 16, 4);
      sa.sin_port = (uint16_t)((pl[off + 20] << 8) | pl[off + 21]);
      memcpy(k->found[k->nfound].id, id, 16);
      k->found[k->nfound].sa = sa;
      k->found[k->nfound].key = 0;
      k->found[k->nfound].verified = 0;
      k->nfound++;
      off += 24;
    }
    pthread_mutex_unlock(&k->lock);
  } else if (op == KAD_SEARCH_RES) {
    if (k->verbose) {
      logmsg("KAD SEARCH_RES %u 字节 来自 %s:%u", plen,
             inet_ntoa(from->sin_addr), ntohs(from->sin_port));
    }
    kad_parse_src_res(k, pl, plen, from);
  } else if (op == KAD_SEARCH_SOURCE_REQ && plen >= 16) {
    uint8_t target[16];
    memcpy(target, pl, 16);
    /* 先登记“谁要”，再决定回不回：这就是服务端监视的入口 */
    pthread_mutex_lock(&k->lock);
    int dup = 0;
    for (size_t w = 0; w < k->nwant; w++)
      if (!memcmp(k->want[w].hash, target, 16) &&
          k->want[w].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
          k->want[w].sa.sin_port == from->sin_port) { k->want[w].seen = now_mono(); dup = 1; break; }
    if (!dup && k->nwant < 64) {
      memcpy(k->want[k->nwant].hash, target, 16);
      k->want[k->nwant].sa = *from;
      k->want[k->nwant].seen = now_mono();
      k->nwant++;
    }
    pthread_mutex_unlock(&k->lock);
    int have = 0;
    pthread_mutex_lock(&k->lock);
    for (size_t i = 0; i < k->nfiles; i++)
      if (!memcmp(k->files[i].hash, target, 16)) { have = 1; break; }
    pthread_mutex_unlock(&k->lock);
    if (have) {
      buf_t rep; buf_init(&rep);
      buf_add(&rep, target, 16);
      buf_add(&rep, k->node_id, 16);
      buf_addc(&rep, 1);
      buf_addc(&rep, 0);
      kad_send_enc(k, KAD_SEARCH_RES, rep.p, rep.len, from, NULL, 0);
      buf_free(&rep);
    }
  } else if (op == KAD_PUBLISH_SOURCE_REQ && plen >= 32) {
    buf_t rep; buf_init(&rep);
    buf_add(&rep, pl, 16);
    buf_add(&rep, k->node_id, 16);
    kad_send_enc(k, KAD_PUBLISH_RES, rep.p, rep.len, from, NULL, 0);
    buf_free(&rep);
  } else if (op == KAD_PING) {
    kad_send_enc(k, KAD_PONG, k->node_id, 16, from, NULL, 0);
  } else if (op == KAD_BOOTSTRAP_REQ) {
    kad_contact near[16];
    size_t nn = kad_nearest(k, plen >= 16 ? pl : k->node_id, near, 16);
    buf_t rep; buf_init(&rep);
    char cnt[4] = {(char)(nn & 0xff), 0, 0, 0};
    buf_add(&rep, cnt, 4);
    for (size_t i = 0; i < nn; i++) {
      buf_add(&rep, near[i].id, 16);
      buf_add(&rep, &near[i].sa.sin_addr.s_addr, 4);
      char port[2] = {(char)(ntohs(near[i].sa.sin_port) & 0xff), (char)(ntohs(near[i].sa.sin_port) >> 8)};
      buf_add(&rep, port, 2);
      buf_add(&rep, "\0\0", 2);
    }
    kad_send_enc(k, KAD_BOOTSTRAP_RES, rep.p, rep.len, from, NULL, 0);
    buf_free(&rep);
  }
}

static void kad_handle(kad_node *k, const uint8_t *data, size_t n, struct sockaddr_in *from) {
  if (n < 2) return;
  if (data[0] == KAD_PROTO || data[0] == 0xE5) {
    kad_handle_plain(k, data, n, from, 0);
    return;
  }
  buf_t plain; buf_init(&plain);
  uint32_t rvk = 0, svk = 0;
  if (kad_deobf(k, data, n, &plain, &rvk, &svk)) {
    kad_handle_plain(k, (const uint8_t *)plain.p, plain.len, from, svk);
    if (svk) {
      pthread_mutex_lock(&k->lock);
      for (size_t i = 0; i < k->ncontacts; i++)
        if (k->contacts[i].sa.sin_addr.s_addr == from->sin_addr.s_addr &&
            k->contacts[i].sa.sin_port == from->sin_port) { k->contacts[i].key = svk; break; }
      pthread_mutex_unlock(&k->lock);
    }
  }
  buf_free(&plain);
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
  rand_bytes(k->node_id, 16);
  k->verify_key = rand32();
  pthread_mutex_init(&k->lock, NULL);
  k->fd = udp_bind(NULL, port);
  if (k->fd < 0) { pthread_mutex_destroy(&k->lock); free(k); return NULL; }
  int got = kad_load_nodes_dat(k);
  if (verbose) logmsg("KAD 引导节点 %d 个，UDP %d", got, port);
  pthread_create(&k->th, NULL, kad_thread, k);
  return k;
}

/* 按 info hash 搜索持有该文件的节点，返回 "ip:port" 逗号串 */
size_t kad_search_sources(void *handle, const uint8_t hash[16], uint64_t size,
                          int timeout_ms, char *out, size_t outlen) {
  kad_node *k = handle;
  if (!k || !out || outlen == 0) return 0;
  out[0] = 0;
  pthread_mutex_lock(&k->lock);
  k->nsrc = 0;
  pthread_mutex_unlock(&k->lock);

  kad_contact near[16];
  size_t nn = kad_find_node(k, hash, near, 8);
  if (nn == 0) nn = kad_nearest(k, hash, near, 8);
  if (nn > 6) nn = 6;

  for (size_t i = 0; i < nn; i++) {
    buf_t pl; buf_init(&pl);
    buf_add(&pl, hash, 16);
    uint16_t z = 0;
    buf_add(&pl, &z, 2);
    for (int b = 0; b < 8; b++) buf_addc(&pl, (char)((size >> (8 * b)) & 0xff));
    kad_send_enc(k, KAD_SEARCH_SOURCE_REQ, pl.p, pl.len, &near[i].sa, near[i].id, 0);
    buf_free(&pl);
    int wait = timeout_ms / (int)nn;
    if (wait < 500) wait = 500;
    if (wait > 4000) wait = 4000;
    sleep_ms(wait);
  }

  size_t n;
  pthread_mutex_lock(&k->lock);
  n = k->nsrc;
  size_t used = 0;
  for (size_t i = 0; i < n; i++) {
    char item[32];
    int len = snprintf(item, sizeof(item), "%u.%u.%u.%u:%u",
                       k->srcs[i].ip[0], k->srcs[i].ip[1], k->srcs[i].ip[2], k->srcs[i].ip[3],
                       k->srcs[i].port);
    if (used + (size_t)len + 2 >= outlen) break;
    if (used) { out[used++] = ','; }
    memcpy(out + used, item, (size_t)len);
    used += (size_t)len;
    out[used] = 0;
  }
  pthread_mutex_unlock(&k->lock);
  return used ? n : 0;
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

/* 取“谁要”列表（按文件哈希）：返回 "ip:port,..." */
size_t kad_get_wanters(void *handle, const uint8_t hash[16], char *out, size_t outlen) {
  kad_node *k = handle;
  if (!k || !out || outlen == 0) return 0;
  out[0] = 0;
  size_t used = 0, cnt = 0;
  pthread_mutex_lock(&k->lock);
  for (size_t i = 0; i < k->nwant; i++) {
    if (memcmp(k->want[i].hash, hash, 16)) continue;
    char item[32];
    const uint8_t *b4 = (const uint8_t *)&k->want[i].sa.sin_addr.s_addr;
    int len = snprintf(item, sizeof(item), "%u.%u.%u.%u:%u", b4[0], b4[1], b4[2], b4[3],
                       ntohs(k->want[i].sa.sin_port));
    if (used + (size_t)len + 2 >= outlen) break;
    if (used) out[used++] = ',';
    memcpy(out + used, item, (size_t)len);
    used += (size_t)len; out[used] = 0; cnt++;
  }
  pthread_mutex_unlock(&k->lock);
  return cnt;
}
