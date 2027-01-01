/* SHA-1（RFC3174）与 MD4（RFC1320），供 BT infohash/piece 与 eD2K 哈希使用 */
#include "okss.h"

static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

#define SHA1_F(k, b, c, d) \
  (((k) < 20) ? (((b) & (c)) | ((~(b)) & (d))) : \
   ((k) < 40) ? ((b) ^ (c) ^ (d)) : \
   ((k) < 60) ? (((b) & (c)) | ((b) & (d)) | ((c) & (d))) : ((b) ^ (c) ^ (d)))
#define SHA1_K(k) (((k) < 20) ? 0x5A827999u : ((k) < 40) ? 0x6ED9EBA1u : \
                   ((k) < 60) ? 0x8F1BBCDCu : 0xCA62C1D6u)

static void sha1_block(sha1_ctx *c, const uint8_t *p) {
  uint32_t w[80];
  for (int i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
           ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
  for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], f = c->h[4];
  for (int i = 0; i < 80; i++) {
    uint32_t t = rol32(a, 5) + SHA1_F(i, b, d, e) + f + SHA1_K(i) + w[i];
    f = e; e = d; d = rol32(b, 30); b = a; a = t;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e; c->h[4] += f;
}

void sha1_init(sha1_ctx *c) {
  c->h[0] = 0x67452301u; c->h[1] = 0xEFCDAB89u; c->h[2] = 0x98BADCFEu;
  c->h[3] = 0x10325476u; c->h[4] = 0xC3D2E1F0u;
  c->total = 0; c->blklen = 0;
}

void sha1_update(sha1_ctx *c, const void *data, size_t n) {
  const uint8_t *p = data;
  c->total += n;
  if (c->blklen) {
    size_t need = 64 - c->blklen;
    size_t take = n < need ? n : need;
    memcpy(c->blk + c->blklen, p, take);
    c->blklen += take; p += take; n -= take;
    if (c->blklen == 64) { sha1_block(c, c->blk); c->blklen = 0; }
  }
  while (n >= 64) { sha1_block(c, p); p += 64; n -= 64; }
  if (n) { memcpy(c->blk, p, n); c->blklen = n; }
}

void sha1_final(sha1_ctx *c, uint8_t out[20]) {
  uint64_t bits = c->total * 8;
  uint8_t pad = 0x80;
  sha1_update(c, &pad, 1);
  uint8_t zero = 0;
  while (c->blklen != 56) sha1_update(c, &zero, 1);
  uint8_t lenb[8];
  for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - i * 8));
  sha1_update(c, lenb, 8);
  for (int i = 0; i < 5; i++) {
    out[i * 4] = (uint8_t)(c->h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)c->h[i];
  }
}

void sha1_buf(const void *data, size_t n, uint8_t out[20]) {
  sha1_ctx c; sha1_init(&c); sha1_update(&c, data, n); sha1_final(&c, out);
}

/* ---------------- MD4 ---------------- */

static void md4_block(md4_ctx *c, const uint8_t *p) {
  uint32_t x[16];
  for (int i = 0; i < 16; i++)
    x[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
           ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
  uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3];
  static const int s1[4] = {3, 7, 11, 19};
  static const int s2[4] = {3, 5, 9, 13};
  static const int s3[4] = {3, 9, 11, 15};
#define F(x, y, z) (((x) & (y)) | ((~(x)) & (z)))
#define G(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define H(x, y, z) ((x) ^ (y) ^ (z))
  for (int i = 0; i < 16; i++) {
    int r = i % 4;
    uint32_t t = rol32(a + F(b, d, e) + x[i], s1[r]);
    a = e; e = d; d = b; b = t;
  }
  for (int i = 0; i < 16; i++) {
    int r = i % 4;
    int k = (i % 4) * 4 + (i / 4);
    uint32_t t = rol32(a + G(b, d, e) + x[k] + 0x5A827999u, s2[r]);
    a = e; e = d; d = b; b = t;
  }
  static const int ord3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
  for (int i = 0; i < 16; i++) {
    int r = i % 4;
    uint32_t t = rol32(a + H(b, d, e) + x[ord3[i]] + 0x6ED9EBA1u, s3[r]);
    a = e; e = d; d = b; b = t;
  }
#undef F
#undef G
#undef H
  c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e;
}

void md4_init(md4_ctx *c) {
  c->h[0] = 0x67452301u; c->h[1] = 0xEFCDAB89u;
  c->h[2] = 0x98BADCFEu; c->h[3] = 0x10325476u;
  c->total = 0; c->blklen = 0;
}

void md4_update(md4_ctx *c, const void *data, size_t n) {
  const uint8_t *p = data;
  c->total += n;
  if (c->blklen) {
    size_t need = 64 - c->blklen;
    size_t take = n < need ? n : need;
    memcpy(c->blk + c->blklen, p, take);
    c->blklen += take; p += take; n -= take;
    if (c->blklen == 64) { md4_block(c, c->blk); c->blklen = 0; }
  }
  while (n >= 64) { md4_block(c, p); p += 64; n -= 64; }
  if (n) { memcpy(c->blk, p, n); c->blklen = n; }
}

void md4_final(md4_ctx *c, uint8_t out[16]) {
  uint64_t bits = c->total * 8;
  uint8_t pad = 0x80;
  md4_update(c, &pad, 1);
  uint8_t zero = 0;
  while (c->blklen != 56) md4_update(c, &zero, 1);
  uint8_t lenb[8];
  for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (i * 8));
  md4_update(c, lenb, 8);
  for (int i = 0; i < 4; i++) {
    out[i * 4] = (uint8_t)c->h[i];
    out[i * 4 + 1] = (uint8_t)(c->h[i] >> 8);
    out[i * 4 + 2] = (uint8_t)(c->h[i] >> 16);
    out[i * 4 + 3] = (uint8_t)(c->h[i] >> 24);
  }
}

void md4_buf(const void *data, size_t n, uint8_t out[16]) {
  md4_ctx c; md4_init(&c); md4_update(&c, data, n); md4_final(&c, out);
}

/* ---------------- RC4（KAD 混淆） ---------------- */

void rc4_crypt(const uint8_t *key, size_t klen, uint8_t *data, size_t n) {
  uint8_t s[256];
  for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
  int j = 0;
  for (int i = 0; i < 256; i++) {
    j = (j + s[i] + key[i % klen]) & 0xff;
    uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
  }
  int i = 0; j = 0;
  for (size_t k = 0; k < n; k++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    data[k] ^= s[(s[i] + s[j]) & 0xff];
  }
}
