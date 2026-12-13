/* curve.c —— 内置 X25519（RFC 7748）与 Ed25519（RFC 8032）
 * 只用 libc，不依赖 OpenSSL。fe 用 5×51 位 limb，标量约减用逐位取模。 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../include/okrp.h"

typedef int64_t fe[5];
#define MASK 0x7ffffffffffffLL   /* 2^51-1 */

/* 由 hash.c 提供的 sha512 */
int ok_sha512(const uint8_t *in, size_t n, uint8_t out[64]);

static void fe_0(fe h) { h[0] = h[1] = h[2] = h[3] = h[4] = 0; }
static void fe_1(fe h) { h[0] = 1; h[1] = h[2] = h[3] = h[4] = 0; }
static void fe_copy(fe h, const fe f) { for (int i = 0; i < 5; i++) h[i] = f[i]; }
static void fe_add(fe h, const fe f, const fe g) { for (int i = 0; i < 5; i++) h[i] = f[i] + g[i]; }
static void fe_sub(fe h, const fe f, const fe g) { for (int i = 0; i < 5; i++) h[i] = f[i] - g[i]; }
static void fe_neg(fe h, const fe f) { fe z; fe_0(z); fe_sub(h, z, f); }

static void fe_carry(fe h)
{
    int64_t t0 = h[0], t1 = h[1], t2 = h[2], t3 = h[3], t4 = h[4];
    t1 += t0 >> 51; t0 &= MASK;
    t2 += t1 >> 51; t1 &= MASK;
    t3 += t2 >> 51; t2 &= MASK;
    t4 += t3 >> 51; t3 &= MASK;
    t0 += 19 * (t4 >> 51); t4 &= MASK;
    t1 += t0 >> 51; t0 &= MASK;
    t2 += t1 >> 51; t1 &= MASK;
    h[0] = t0; h[1] = t1; h[2] = t2; h[3] = t3; h[4] = t4;
}

static void fe_mul(fe h, const fe f, const fe g)
{
    int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    int64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    int64_t f1_19 = 19 * f1, f2_19 = 19 * f2, f3_19 = 19 * f3, f4_19 = 19 * f4;
    __int128 t0 = (__int128)f0 * g0 + (__int128)f1_19 * g4 + (__int128)f2_19 * g3 +
                  (__int128)f3_19 * g2 + (__int128)f4_19 * g1;
    __int128 t1 = (__int128)f0 * g1 + (__int128)f1 * g0 + (__int128)f2_19 * g4 +
                  (__int128)f3_19 * g3 + (__int128)f4_19 * g2;
    __int128 t2 = (__int128)f0 * g2 + (__int128)f1 * g1 + (__int128)f2 * g0 +
                  (__int128)f3_19 * g4 + (__int128)f4_19 * g3;
    __int128 t3 = (__int128)f0 * g3 + (__int128)f1 * g2 + (__int128)f2 * g1 +
                  (__int128)f3 * g0 + (__int128)f4_19 * g4;
    __int128 t4 = (__int128)f0 * g4 + (__int128)f1 * g3 + (__int128)f2 * g2 +
                  (__int128)f3 * g1 + (__int128)f4 * g0;

    int64_t r0 = (int64_t)(t0 & MASK);
    t1 += t0 >> 51; int64_t r1 = (int64_t)(t1 & MASK);
    t2 += t1 >> 51; int64_t r2 = (int64_t)(t2 & MASK);
    t3 += t2 >> 51; int64_t r3 = (int64_t)(t3 & MASK);
    t4 += t3 >> 51; int64_t r4 = (int64_t)(t4 & MASK);
    r0 += 19 * (int64_t)(t4 >> 51);
    r1 += r0 >> 51; r0 &= MASK;
    r2 += r1 >> 51; r1 &= MASK;
    r3 += r2 >> 51; r2 &= MASK;
    r4 += r3 >> 51; r3 &= MASK;
    h[0] = r0; h[1] = r1; h[2] = r2; h[3] = r3; h[4] = r4;
}

static void fe_sq(fe h, const fe f) { fe_mul(h, f, f); }

/* 把 5 个 limb 摊成 255 位字节（慢但确定） */
static void fe_tobytes_raw(uint8_t s[32], const fe f)
{
    fe t;
    fe_copy(t, f);
    fe_carry(t);
    memset(s, 0, 32);
    for (int i = 0; i < 5; i++) {
        int64_t v = t[i];
        for (int b = 0; b < 51; b++) {
            if ((v >> b) & 1) {
                int bit = 51 * i + b;
                if (bit < 256) s[bit / 8] |= (uint8_t)(1u << (bit % 8));
            }
        }
    }
}

/* p = 2^255 - 19，字节小端 */
static const uint8_t P255[32] = {
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
};

static int big_cmp(const uint8_t a[32], const uint8_t b[32])
{
    for (int i = 31; i >= 0; i--)
        if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    return 0;
}

static void big_sub(uint8_t a[32], const uint8_t b[32])
{
    int borrow = 0;
    for (int i = 0; i < 32; i++) {
        int d = (int)a[i] - (int)b[i] - borrow;
        borrow = d < 0;
        a[i] = (uint8_t)(d & 0xff);
    }
}

static void fe_tobytes(uint8_t s[32], const fe f)
{
    fe_tobytes_raw(s, f);
    if (big_cmp(s, P255) >= 0) big_sub(s, P255);
}

static void fe_frombytes(fe h, const uint8_t s[32])
{
    int64_t v[5] = { 0, 0, 0, 0, 0 };
    for (int i = 0; i < 255; i++) {
        if ((s[i / 8] >> (i % 8)) & 1) {
            /* 位 i 落在哪个 limb */
            int limb = i / 51, off = i % 51;
            v[limb] |= (int64_t)1 << off;
        }
    }
    /* 位 255 忽略 */
    for (int i = 0; i < 5; i++) h[i] = v[i];
}

static void fe_isnonzero(int *r, const fe f)
{
    uint8_t s[32];
    fe_tobytes(s, f);
    uint8_t x = 0;
    for (int i = 0; i < 32; i++) x |= s[i];
    *r = x != 0;
}

static int fe_isodd(const fe f)
{
    uint8_t s[32];
    fe_tobytes(s, f);
    return s[0] & 1;
}

static void fe_cswap(fe a, fe b, int swap)
{
    int64_t m = -(int64_t)swap;
    for (int i = 0; i < 5; i++) {
        int64_t t = m & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/* 二进制幂：base^exp（exp 是 32 字节小端）；用于 invert 与 pow22523 */
static void fe_pow(fe out, const fe base, const uint8_t exp[32])
{
    fe r, b;
    fe_1(r);
    fe_copy(b, base);
    for (int i = 0; i < 256; i++) {
        if ((exp[i / 8] >> (i % 8)) & 1) fe_mul(r, r, b);
        fe_sq(b, b);
    }
    fe_copy(out, r);
}

static void fe_invert(fe out, const fe z)
{
    /* exp = p-2 = 2^255 - 21 */
    uint8_t e[32];
    memcpy(e, P255, 32);
    e[0] = 0xeb;                 /* 0xed - 2 */
    fe_pow(out, z, e);
}

static void fe_pow22523(fe out, const fe z)
{
    /* exp = (p-5)/8 = 2^252 - 3 */
    uint8_t e[32];
    memset(e, 0xff, 32);         /* 2^252-3 = 0x0FFF...FFFD */
    e[31] = 0x0f;
    e[0] = 0xfd;
    fe_pow(out, z, e);
}

/* ---------------- X25519 ---------------- */
static void x25519_ladder(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t e[32];
    memcpy(e, scalar, 32);
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    fe x1, x2, z2, x3, z3;
    fe_frombytes(x1, point);
    fe_1(x2);
    fe_0(z2);
    fe_copy(x3, x1);
    fe_1(z3);

    int swap = 0;
    for (int i = 254; i >= 0; i--) {
        int b = (e[i / 8] >> (i & 7)) & 1;
        swap ^= b;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = b;

        fe a, aa, bb, bx, e2, c, d, da, cb, t;
        fe_add(a, x2, z2);          /* A = x2+z2 */
        fe_sq(aa, a);               /* AA */
        fe_sub(bx, x2, z2);         /* B = x2-z2 */
        fe_sq(bb, bx);              /* BB */
        fe_sub(e2, aa, bb);         /* E = AA-BB */
        fe_add(c, x3, z3);          /* C */
        fe_sub(d, x3, z3);          /* D */
        fe_mul(da, d, a);           /* DA */
        fe_mul(cb, c, bx);          /* CB */
        fe_add(t, da, cb);
        fe_sq(x3, t);               /* x3 = (DA+CB)^2 */
        fe_sub(t, da, cb);
        fe_sq(t, t);
        fe_mul(z3, x1, t);          /* z3 = x1*(DA-CB)^2 */
        fe_mul(x2, aa, bb);         /* x2 = AA*BB */
        /* z2 = E*(AA + a24*E), a24 = 121665 */
        fe m;
        fe_0(m);
        m[0] = 121665;
        fe_mul(t, e2, m);
        fe_add(t, aa, t);
        fe_mul(z2, e2, t);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);
}

int ok_x25519(const uint8_t scalar[32], const uint8_t point[32], uint8_t out[32])
{
    x25519_ladder(out, scalar, point);
    return 0;
}

static void x25519_base(uint8_t out[32], const uint8_t scalar[32])
{
    static const uint8_t base9[32] = { 9 };
    x25519_ladder(out, scalar, base9);
}

int ok_x25519_keypair(uint8_t pub[32], uint8_t priv[32])
{
    uint8_t seed[32];
    if (ok_random(seed, 32) != 0) return -1;
    memcpy(priv, seed, 32);
    priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
    x25519_base(pub, priv);
    return 0;
}

/* ---------------- Ed25519 ---------------- */
typedef struct { fe X, Y, Z, T; } ge;

static const uint8_t GY[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
};

/* L = 2^252 + 27742317777372353535851937790883648493 */
static const uint8_t L32[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2,
    0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void d_const(fe d)
{
    /* d = -121665/121666 mod p */
    static const uint8_t D[32] = {
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41,
        0x4d, 0x0a, 0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c,
        0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52
    };
    fe_frombytes(d, D);
}

static void sqrtm1_const(fe s)
{
    static const uint8_t S[32] = {
        0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad,
        0x06, 0x18, 0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b,
        0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b
    };
    fe_frombytes(s, S);
}

static void ge_add(ge *r, const ge *p, const ge *q)
{
    fe a, b, c, dd, e, f, g, h, t, d2v, d;
    fe_sub(t, p->Y, p->X);
    fe_sub(h, q->Y, q->X);
    fe_mul(a, t, h);                       /* A = (Y1-X1)(Y2-X2) */
    fe_add(t, p->Y, p->X);
    fe_add(h, q->Y, q->X);
    fe_mul(b, t, h);                       /* B = (Y1+X1)(Y2+X2) */
    d_const(d);
    fe_add(d2v, d, d);
    fe_mul(t, p->T, q->T);
    fe_mul(c, t, d2v);                     /* C = T1*2d*T2 */
    fe_mul(dd, p->Z, q->Z);
    fe_add(dd, dd, dd);                    /* D = 2Z1Z2 */
    fe_sub(e, b, a);
    fe_sub(f, dd, c);
    fe_add(g, dd, c);
    fe_add(h, b, a);
    fe_mul(r->X, e, f);
    fe_mul(r->Y, g, h);
    fe_mul(r->T, e, h);
    fe_mul(r->Z, f, g);
}

static void ge_dbl(ge *r, const ge *p)
{
    fe a, b, c, d, e, f, g, h, t;
    fe_sq(a, p->X);
    fe_sq(b, p->Y);
    fe_sq(c, p->Z);
    fe_add(c, c, c);
    fe_neg(d, a);
    fe_add(t, p->X, p->Y);
    fe_sq(e, t);
    fe_sub(e, e, a);
    fe_sub(e, e, b);
    fe_add(g, d, b);
    fe_sub(f, g, c);
    fe_sub(h, d, b);
    fe_mul(r->X, e, f);
    fe_mul(r->Y, g, h);
    fe_mul(r->T, e, h);
    fe_mul(r->Z, f, g);
}

static void ge_scalarmult(ge *r, const uint8_t scalar[32], const ge *p)
{
    ge q, tmp;
    int started = 0;
    for (int i = 255; i >= 0; i--) {
        if (started) {
            ge_dbl(&q, &q);
        }
        if ((scalar[i / 8] >> (i % 8)) & 1) {
            if (!started) {
                q = *p;
                started = 1;
            } else {
                ge_add(&q, &q, p);
            }
        }
    }
    if (!started) {
        fe_0(q.X); fe_1(q.Y); fe_1(q.Z); fe_0(q.T);   /* 无穷远点 */
    }
    *r = q;
    (void)tmp;
}

static int ge_frombytes(ge *h, const uint8_t s[32])
{
    fe u, v, t, x, vxx, d, sm1;
    int nz = 0;
    fe_frombytes(h->Y, s);
    fe_1(h->Z);
    fe_sq(u, h->Y);
    d_const(d);
    fe_mul(v, u, d);
    fe_sub(u, u, h->Z);
    fe_add(v, v, h->Z);

    {
        fe v3;
        fe_sq(v3, v);
        fe_mul(v3, v3, v);           /* v3 = v^3 */
        fe_sq(x, v3);
        fe_mul(x, x, v);             /* x = v^6 * v = v^7 */
        fe_mul(x, x, u);             /* x = u * v^7 */
        fe_pow22523(x, x);           /* x = (u*v^7)^((p-5)/8) */
        fe_mul(x, x, v3);
        fe_mul(x, x, u);
    }
    fe_sq(vxx, x);
    fe_mul(vxx, vxx, v);
    fe_sub(vxx, vxx, u);
    fe_isnonzero(&nz, vxx);
    if (nz) {
        sqrtm1_const(sm1);
        fe_mul(x, x, sm1);
        fe_sq(vxx, x);
        fe_mul(vxx, vxx, v);
        fe_sub(vxx, vxx, u);
        fe_isnonzero(&nz, vxx);
        if (nz) return -1;
    }
    if (fe_isodd(x) != ((s[31] >> 7) & 1)) fe_neg(x, x);
    fe_mul(h->T, x, h->Y);
    fe_copy(h->X, x);
    return 0;
}

static void ge_tobytes(uint8_t s[32], const ge *h)
{
    fe recip, x, y;
    fe_invert(recip, h->Z);
    fe_mul(x, h->X, recip);
    fe_mul(y, h->Y, recip);
    fe_tobytes(s, y);
    s[31] ^= (uint8_t)(fe_isodd(x) << 7);
}

static void ge_base(ge *B)
{
    uint8_t enc[32];
    memcpy(enc, GY, 32);
    ge_frombytes(B, enc);
}

/* 512 位模 L 约减 */
static void sc_mod_l(uint8_t out[32], const uint8_t in[64])
{
    uint64_t rem[4] = { 0, 0, 0, 0 };
    uint64_t L[4];
    for (int i = 0; i < 4; i++)
        L[i] = (uint64_t)L32[i * 8] | ((uint64_t)L32[i * 8 + 1] << 8) |
               ((uint64_t)L32[i * 8 + 2] << 16) | ((uint64_t)L32[i * 8 + 3] << 24) |
               ((uint64_t)L32[i * 8 + 4] << 32) | ((uint64_t)L32[i * 8 + 5] << 40) |
               ((uint64_t)L32[i * 8 + 6] << 48) | ((uint64_t)L32[i * 8 + 7] << 56);

    for (int bit = 511; bit >= 0; bit--) {
        uint64_t bitv = (in[bit / 8] >> (bit % 8)) & 1;
        /* rem = rem*2 + bitv */
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | bitv;
        /* rem 已经是 < 2*L+1，最多比 L 大一次，但要处理进位到第 5 位的情况 */
        if (rem[3] >> 63) { /* 有溢出，说明 >= 2^255 > L */
            /* 减去 L 直到回落到 < L（最多一次，因为 rem < 2L） */
            uint64_t borrow = 0;
            for (int i = 0; i < 4; i++) {
                __uint128_t sub = (__uint128_t)L[i] + borrow;
                uint64_t cur = rem[i];
                rem[i] = cur - (uint64_t)sub;
                borrow = (__uint128_t)cur < sub;
            }
            /* 清掉最高溢出位后仍需再减一次 */
            uint64_t borrow2 = 0;
            for (int i = 0; i < 4; i++) {
                __uint128_t sub = (__uint128_t)L[i] + borrow2;
                uint64_t cur = rem[i];
                rem[i] = cur - (uint64_t)sub;
                borrow2 = (__uint128_t)cur < sub;
            }
        } else {
            /* 比较 rem 与 L */
            int ge = 0;
            for (int i = 3; i >= 0; i--) {
                if (rem[i] != L[i]) { ge = rem[i] > L[i]; break; }
            }
            if (ge) {
                uint64_t borrow = 0;
                for (int i = 0; i < 4; i++) {
                    __uint128_t sub = (__uint128_t)L[i] + borrow;
                    uint64_t cur = rem[i];
                    rem[i] = cur - (uint64_t)sub;
                    borrow = (__uint128_t)cur < sub;
                }
            }
        }
    }
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(rem[i] >> (j * 8));
}

/* out = (a*b) mod L */
static void sc_mul_mod_l(uint8_t out[32], const uint8_t a[32], const uint8_t b[32])
{
    __uint128_t p[17];
    for (int i = 0; i < 17; i++) p[i] = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t ai = (uint64_t)a[i * 4] | ((uint64_t)a[i * 4 + 1] << 8) |
                      ((uint64_t)a[i * 4 + 2] << 16) | ((uint64_t)a[i * 4 + 3] << 24);
        for (int j = 0; j < 8; j++) {
            uint64_t bj = (uint64_t)b[j * 4] | ((uint64_t)b[j * 4 + 1] << 8) |
                          ((uint64_t)b[j * 4 + 2] << 16) | ((uint64_t)b[j * 4 + 3] << 24);
            p[i + j] += (__uint128_t)ai * bj;
        }
    }
    uint8_t buf64[64];
    __uint128_t carry = 0;
    for (int i = 0; i < 17; i++) {
        __uint128_t v = p[i] + carry;
        uint32_t limb = (uint32_t)(v & 0xffffffffu);
        carry = v >> 32;
        if (i < 16) {
            buf64[i * 4] = (uint8_t)limb;
            buf64[i * 4 + 1] = (uint8_t)(limb >> 8);
            buf64[i * 4 + 2] = (uint8_t)(limb >> 16);
            buf64[i * 4 + 3] = (uint8_t)(limb >> 24);
        }
    }
    sc_mod_l(out, buf64);
}

/* out = (a + b) mod L */
static void sc_add_mod_l(uint8_t out[32], const uint8_t a[32], const uint8_t b[32])
{
    uint8_t buf[64];
    memset(buf, 0, 64);
    int carry = 0;
    for (int i = 0; i < 32; i++) {
        int v = a[i] + b[i] + carry;
        buf[i] = (uint8_t)(v & 0xff);
        carry = v >> 8;
    }
    buf[32] = (uint8_t)carry;
    sc_mod_l(out, buf);
}

static void clamp(uint8_t a[32])
{
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
}

int ok_ed25519_pubkey(const uint8_t seed[32], uint8_t pub[32])
{
    uint8_t h[64], a[32];
    ge B, A;
    ok_sha512(seed, 32, h);
    memcpy(a, h, 32);
    clamp(a);
    ge_base(&B);
    ge_scalarmult(&A, a, &B);
    ge_tobytes(pub, &A);
    return 0;
}

int ok_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t n, uint8_t sig[64])
{
    uint8_t h[64], a[32], prefix[32];
    uint8_t r64[64], k64[64], r32[32], k32[32], S[32];
    uint8_t *buf;
    ge B, R;
    size_t buflen = 32 + n;

    ok_sha512(seed, 32, h);
    memcpy(a, h, 32);
    clamp(a);
    memcpy(prefix, h + 32, 32);

    /* r = SHA512(prefix || msg) mod L */
    buf = (uint8_t *)malloc(buflen);
    if (!buf) return -1;
    memcpy(buf, prefix, 32);
    if (n) memcpy(buf + 32, msg, n);
    ok_sha512(buf, buflen, r64);
    sc_mod_l(r32, r64);

    ge_base(&B);
    ge_scalarmult(&R, r32, &B);
    ge_tobytes(sig, &R);

    /* k = SHA512(R || A || msg) mod L */
    uint8_t pub[32];
    ge_scalarmult(&R, a, &B);
    ge_tobytes(pub, &R);

    free(buf);
    buflen = 64 + n;
    buf = (uint8_t *)malloc(buflen);
    if (!buf) return -1;
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pub, 32);
    if (n) memcpy(buf + 64, msg, n);
    ok_sha512(buf, buflen, k64);
    free(buf);
    sc_mod_l(k32, k64);

    uint8_t ka[32];
    sc_mul_mod_l(ka, k32, a);
    sc_add_mod_l(S, r32, ka);
    memcpy(sig + 32, S, 32);
    return 0;
}

int ok_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t n, const uint8_t sig[64])
{
    uint8_t k64[64], k32[32];
    ge A, B, SB, KA, diff;
    uint8_t *buf;
    size_t buflen = 64 + n;

    /* S 必须 < L。L 是小端 256 位常量，必须按高位到低位比较；
       用 memcmp 是字节序比较，S 的低字节小于 L 的低字节时会把 S >= L 漏掉，
       于是 S+L 这种数学等价、但不合规范的签名会被接受（已验证可复现）。 */
    {
        int lt = 0;
        for (int i = 31; i >= 0; i--) {
            if (sig[32 + i] != L32[i]) { lt = sig[32 + i] < L32[i]; break; }
        }
        if (!lt) return -1;   /* 相等也拒绝：S 必须严格小于 L */
    }

    if (ge_frombytes(&A, pub) != 0) return -1;

    buf = (uint8_t *)malloc(buflen);
    if (!buf) return -1;
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pub, 32);
    if (n) memcpy(buf + 64, msg, n);
    ok_sha512(buf, buflen, k64);
    free(buf);
    sc_mod_l(k32, k64);

    ge_base(&B);
    ge_scalarmult(&SB, sig + 32, &B);
    ge_scalarmult(&KA, k32, &A);

    /* diff = SB - KA = SB + (-KA)；-KA 即 (X,Y,Z,T) → (-X,Y,Z,-T) */
    ge negA = KA;
    fe_neg(negA.X, negA.X);
    fe_neg(negA.T, negA.T);
    ge_add(&diff, &SB, &negA);

    uint8_t got[32], want[32];
    ge_tobytes(got, &diff);
    memcpy(want, sig, 32);
    return memcmp(got, want, 32) == 0 ? 0 : -1;
}

