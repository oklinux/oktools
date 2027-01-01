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

/* ---------------- MD5（KAD 混淆密钥） ---------------- */

typedef struct {
  uint32_t h[4];
  uint64_t total;
  uint8_t blk[64];
  size_t blklen;
} md5_ctx;

static void md5_block(md5_ctx *c, const uint8_t *p) {
  static const uint32_t K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
  };
  static const int S[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
  };
  uint32_t w[16];
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t)p[i*4] | ((uint32_t)p[i*4+1] << 8) | ((uint32_t)p[i*4+2] << 16) | ((uint32_t)p[i*4+3] << 24);
  uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3];
  for (int i = 0; i < 64; i++) {
    uint32_t f; int g;
    if (i < 16) { f = (b & d) | (~b & e); g = i; }
    else if (i < 32) { f = (e & b) | (~e & d); g = (5*i + 1) % 16; }
    else if (i < 48) { f = b ^ d ^ e; g = (3*i + 5) % 16; }
    else { f = d ^ (b | ~e); g = (7*i) % 16; }
    uint32_t t = e; e = d; d = b;
    uint32_t tmp = a + f + K[i] + w[g];
    b = b + ((tmp << S[i]) | (tmp >> (32 - S[i])));
    a = t;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e;
}

static void md5_init(md5_ctx *c) {
  c->h[0] = 0x67452301u; c->h[1] = 0xefcdab89u; c->h[2] = 0x98badcfeu; c->h[3] = 0x10325476u;
  c->total = 0; c->blklen = 0;
}

static void md5_update(md5_ctx *c, const void *data, size_t n) {
  const uint8_t *p = data;
  c->total += n;
  if (c->blklen) {
    size_t need = 64 - c->blklen, take = n < need ? n : need;
    memcpy(c->blk + c->blklen, p, take);
    c->blklen += take; p += take; n -= take;
    if (c->blklen == 64) { md5_block(c, c->blk); c->blklen = 0; }
  }
  while (n >= 64) { md5_block(c, p); p += 64; n -= 64; }
  if (n) { memcpy(c->blk, p, n); c->blklen = n; }
}

static void md5_final(md5_ctx *c, uint8_t out[16]) {
  uint64_t bits = c->total * 8;
  uint8_t pad = 0x80, zero = 0;
  md5_update(c, &pad, 1);
  while (c->blklen != 56) md5_update(c, &zero, 1);
  uint8_t lenb[8];
  for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (i * 8));
  md5_update(c, lenb, 8);
  for (int i = 0; i < 4; i++) {
    out[i*4] = (uint8_t)c->h[i];
    out[i*4+1] = (uint8_t)(c->h[i] >> 8);
    out[i*4+2] = (uint8_t)(c->h[i] >> 16);
    out[i*4+3] = (uint8_t)(c->h[i] >> 24);
  }
}

void md5_buf(const void *data, size_t n, uint8_t out[16]) {
  md5_ctx c; md5_init(&c); md5_update(&c, data, n); md5_final(&c, out);
}
