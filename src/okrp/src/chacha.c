/* chacha.c —— 内置 ChaCha20 流加密（RFC 7539），语义与 OpenSSL EVP_chacha20 一致 */
#include <stdint.h>
#include <string.h>

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);

static void block(uint32_t out[16], const uint32_t in[16])
{
    uint32_t x[16];
    memcpy(x, in, sizeof x);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
}

int ok_chacha20(const uint8_t key[32], const uint8_t nonce[12],
                const uint8_t *in, uint8_t *out, size_t n)
{
    uint32_t st[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    for (int i = 0; i < 8; i++)
        st[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    st[12] = 0;                                   /* counter */
    st[13] = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) |
             ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    st[14] = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) |
             ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    st[15] = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) |
             ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

    uint32_t ks[16];
    uint8_t ksb[64];
    size_t off = 0;
    while (off < n) {
        block(ks, st);
        st[12]++;
        for (int i = 0; i < 16; i++) {
            ksb[i * 4] = (uint8_t)ks[i];
            ksb[i * 4 + 1] = (uint8_t)(ks[i] >> 8);
            ksb[i * 4 + 2] = (uint8_t)(ks[i] >> 16);
            ksb[i * 4 + 3] = (uint8_t)(ks[i] >> 24);
        }
        size_t k = n - off;
        if (k > 64) k = 64;
        for (size_t i = 0; i < k; i++) out[off + i] = in[off + i] ^ ksb[i];
        off += k;
    }
    return 0;
}
