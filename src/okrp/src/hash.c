/* hash.c —— 内置 SHA-256 / SHA-1 / SHA-512 / HMAC-SHA256 / HKDF-SHA256
 * 只用 libc，不依赖 OpenSSL。 */
#include <stdint.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static inline uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static inline uint64_t ror64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
static inline uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline uint64_t be64(const uint8_t *p)
{
    return (uint64_t)p[0] << 56 | (uint64_t)p[1] << 48 | (uint64_t)p[2] << 40 |
           (uint64_t)p[3] << 32 | (uint64_t)p[4] << 24 | (uint64_t)p[5] << 16 |
           (uint64_t)p[6] << 8 | p[7];
}

/* ================= SHA-256 ================= */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = be32(block + i * 4);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t A = h[0], B = h[1], C = h[2], D = h[3];
    uint32_t E = h[4], F = h[5], G = h[6], H = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(E, 6) ^ ror32(E, 11) ^ ror32(E, 25);
        uint32_t Ch = (E & F) ^ (~E & G);
        uint32_t t1 = H + S1 + Ch + K256[i] + w[i];
        uint32_t S0 = ror32(A, 2) ^ ror32(A, 13) ^ ror32(A, 22);
        uint32_t Maj = (A & B) ^ (A & C) ^ (B & C);
        uint32_t t2 = S0 + Maj;
        H = G; G = F; F = E; E = D + t1; D = C; C = B; B = A; A = t1 + t2;
    }
    h[0] += A; h[1] += B; h[2] += C; h[3] += D;
    h[4] += E; h[5] += F; h[6] += G; h[7] += H;
}

static void m_sha256(const uint8_t *in, size_t n, uint8_t out[32])
{
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha256_compress(h, in + i);
    uint8_t tail[128];
    size_t r = n - i;
    memcpy(tail, in + i, r);
    tail[r] = 0x80;
    size_t pad = (r < 56) ? 56 : 120;
    memset(tail + r + 1, 0, pad - r - 1);
    uint64_t bits = (uint64_t)n << 3;
    for (int k = 0; k < 8; k++) tail[pad + k] = (uint8_t)(bits >> (56 - k * 8));
    sha256_compress(h, tail);
    if (pad == 120) sha256_compress(h, tail + 64);
    for (int k = 0; k < 8; k++) {
        out[k * 4] = (uint8_t)(h[k] >> 24);
        out[k * 4 + 1] = (uint8_t)(h[k] >> 16);
        out[k * 4 + 2] = (uint8_t)(h[k] >> 8);
        out[k * 4 + 3] = (uint8_t)h[k];
    }
}

/* ================= SHA-1 ================= */
static void sha1_compress(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = be32(block + i * 4);
    for (int i = 16; i < 80; i++) {
        uint32_t x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (x << 1) | (x >> 31);
    }
    uint32_t A = h[0], B = h[1], C = h[2], D = h[3], E = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (B & C) | (~B & D); k = 0x5a827999; }
        else if (i < 40) { f = B ^ C ^ D; k = 0x6ed9eba1; }
        else if (i < 60) { f = (B & C) | (B & D) | (C & D); k = 0x8f1bbcdc; }
        else { f = B ^ C ^ D; k = 0xca62c1d6; }
        uint32_t t = ((A << 5) | (A >> 27)) + f + E + k + w[i];
        E = D; D = C; C = (B << 30) | (B >> 2); B = A; A = t;
    }
    h[0] += A; h[1] += B; h[2] += C; h[3] += D; h[4] += E;
}

static void m_sha1(const uint8_t *in, size_t n, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha1_compress(h, in + i);
    uint8_t tail[128];
    size_t r = n - i;
    memcpy(tail, in + i, r);
    tail[r] = 0x80;
    size_t pad = (r < 56) ? 56 : 120;
    memset(tail + r + 1, 0, pad - r - 1);
    uint64_t bits = (uint64_t)n << 3;
    for (int k = 0; k < 8; k++) tail[pad + k] = (uint8_t)(bits >> (56 - k * 8));
    sha1_compress(h, tail);
    if (pad == 120) sha1_compress(h, tail + 64);
    for (int k = 0; k < 5; k++) {
        out[k * 4] = (uint8_t)(h[k] >> 24);
        out[k * 4 + 1] = (uint8_t)(h[k] >> 16);
        out[k * 4 + 2] = (uint8_t)(h[k] >> 8);
        out[k * 4 + 3] = (uint8_t)h[k];
    }
}

/* ================= SHA-512 ================= */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void sha512_compress(uint64_t h[8], const uint8_t block[128])
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = be64(block + i * 8);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t A = h[0], B = h[1], C = h[2], D = h[3];
    uint64_t E = h[4], F = h[5], G = h[6], H = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ror64(E, 14) ^ ror64(E, 18) ^ ror64(E, 41);
        uint64_t Ch = (E & F) ^ (~E & G);
        uint64_t t1 = H + S1 + Ch + K512[i] + w[i];
        uint64_t S0 = ror64(A, 28) ^ ror64(A, 34) ^ ror64(A, 39);
        uint64_t Maj = (A & B) ^ (A & C) ^ (B & C);
        uint64_t t2 = S0 + Maj;
        H = G; G = F; F = E; E = D + t1; D = C; C = B; B = A; A = t1 + t2;
    }
    h[0] += A; h[1] += B; h[2] += C; h[3] += D;
    h[4] += E; h[5] += F; h[6] += G; h[7] += H;
}

static void m_sha512(const uint8_t *in, size_t n, uint8_t out[64])
{
    uint64_t h[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                      0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                      0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
    size_t i = 0;
    for (; i + 128 <= n; i += 128) sha512_compress(h, in + i);
    uint8_t tail[256];
    size_t r = n - i;
    memcpy(tail, in + i, r);
    tail[r] = 0x80;
    size_t pad = (r < 112) ? 112 : 240;
    memset(tail + r + 1, 0, pad - r - 1);
    uint64_t bits = (uint64_t)n << 3;
    uint64_t hi = (uint64_t)n >> 61;
    for (int k = 0; k < 8; k++) tail[pad + k] = (uint8_t)(hi >> (56 - k * 8));
    for (int k = 0; k < 8; k++) tail[pad + 8 + k] = (uint8_t)(bits >> (56 - k * 8));
    sha512_compress(h, tail);
    if (pad == 240) sha512_compress(h, tail + 128);
    for (int k = 0; k < 8; k++)
        for (int j = 0; j < 8; j++) out[k * 8 + j] = (uint8_t)(h[k] >> (56 - j * 8));
}

/* ================= HMAC / HKDF ================= */
static void m_hmac_sha256(const uint8_t *key, size_t klen,
                          const uint8_t *msg, size_t mlen, uint8_t out[32])
{
    uint8_t k[64], t[32];
    memset(k, 0, sizeof k);
    if (klen > 64) m_sha256(key, klen, k);
    else memcpy(k, key, klen);

    size_t need = 64 + (mlen > 32 ? mlen : 32);
    uint8_t *big = (uint8_t *)malloc(need);
    if (!big) { memset(out, 0, 32); return; }
    for (int i = 0; i < 64; i++) big[i] = k[i] ^ 0x36;
    if (mlen) memcpy(big + 64, msg, mlen);
    m_sha256(big, 64 + mlen, t);
    for (int i = 0; i < 64; i++) big[i] = k[i] ^ 0x5c;
    memcpy(big + 64, t, 32);
    m_sha256(big, 96, out);
    free(big);
}

static void m_hkdf(const uint8_t *ikm, size_t ikmlen,
                   const uint8_t *salt, size_t saltlen,
                   const uint8_t *info, size_t infolen,
                   uint8_t *out, size_t outlen)
{
    uint8_t prk[32], t[32];
    size_t tlen = 0, done = 0;
    if (saltlen == 0) {
        uint8_t zero[32] = { 0 };
        m_hmac_sha256(zero, 32, ikm, ikmlen, prk);
    } else {
        m_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    }
    size_t bufsz = 32 + infolen + 1;
    uint8_t *buf = (uint8_t *)malloc(bufsz);
    if (!buf) { memset(out, 0, outlen); return; }
    for (uint8_t i = 1; done < outlen; i++) {
        size_t n = 0;
        if (tlen) { memcpy(buf, t, tlen); n = tlen; }
        if (infolen) memcpy(buf + n, info, infolen);
        n += infolen;
        buf[n++] = i;
        m_hmac_sha256(prk, 32, buf, n, t);
        tlen = 32;
        size_t k = outlen - done;
        if (k > 32) k = 32;
        memcpy(out + done, t, k);
        done += k;
    }
    free(buf);
}

/* 对外入口（与 include/okrp.h 一致） */
int ok_sha256(const uint8_t *in, size_t n, uint8_t out[32]) { m_sha256(in, n, out); return 0; }
int ok_sha1(const uint8_t *in, size_t n, uint8_t out[20]) { m_sha1(in, n, out); return 0; }
int ok_sha512(const uint8_t *in, size_t n, uint8_t out[64]) { m_sha512(in, n, out); return 0; }
int ok_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32])
{ m_hmac_sha256(key, klen, msg, mlen, out); return 0; }
int ok_hkdf_sha256(const uint8_t *ikm, size_t ikmlen, const uint8_t *salt, size_t saltlen,
                   const uint8_t *info, size_t infolen, uint8_t *out, size_t outlen)
{ m_hkdf(ikm, ikmlen, salt, saltlen, info, infolen, out, outlen); return 0; }
