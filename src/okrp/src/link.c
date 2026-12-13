#include "okrp.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>

/* 帧：>IB 长度（含类型字节）+ 类型 + 载荷 */
int ok_frame_send(int fd, int type, const void *p, size_t n)
{
    uint8_t hdr[5];
    uint32_t ln = (uint32_t)(n + 1);
    hdr[0] = (uint8_t)(ln >> 24); hdr[1] = (uint8_t)(ln >> 16);
    hdr[2] = (uint8_t)(ln >> 8);  hdr[3] = (uint8_t)ln;
    hdr[4] = (uint8_t)(type & 0xff);
    if (write(fd, hdr, 5) != 5) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, (const uint8_t *)p + off, n - off);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

ssize_t ok_frame_recv(int fd, int *type, uint8_t *buf, size_t cap)
{
    uint8_t hdr[5];
    size_t got = 0;
    while (got < 5) {
        ssize_t r = read(fd, hdr + got, 5 - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    uint32_t ln = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                  ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (ln < 1 || ln > 4u * 1024 * 1024) { ok_log("warn", "帧长度异常 %u", ln); return -1; }
    size_t need = ln - 1;
    if (need > cap) { ok_log("warn", "载荷超缓冲 %zu > %zu", need, cap); return -1; }
    size_t off = 0;
    while (off < need) {
        ssize_t r = read(fd, buf + off, need - off);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    *type = hdr[4];
    return (ssize_t)need;
}

/* ---------------- UDP 承载：外层 UDP、内层仍是 TCP 转发 ----------------
   udpstream 的 ok_us_* 只管 UDP 层的丢包/乱序/重传，帧格式与 TCP 路径完全一样。 */
static int frame_send_udp(int type, const void *p, size_t n)
{
    uint8_t hdr[5];
    uint32_t ln = (uint32_t)(n + 1);
    hdr[0] = (uint8_t)(ln >> 24); hdr[1] = (uint8_t)(ln >> 16);
    hdr[2] = (uint8_t)(ln >> 8);  hdr[3] = (uint8_t)ln;
    hdr[4] = (uint8_t)(type & 0xff);
    if (ok_us_send(hdr, 5) != 0) return -1;
    if (n && ok_us_send((const uint8_t *)p, n) != 0) return -1;
    return 0;
}

static int ul_fill(uint8_t *dst, size_t need)
{
    size_t got = 0;
    int idle = 0;
    while (got < need) {
        ssize_t r = ok_us_recv(2000, dst + got, need - got);
        if (r < 0) return -1;
        if (r == 0) { if (++idle > 15) return -1; continue; }
        idle = 0;
        got += (size_t)r;
    }
    return 0;
}

static ssize_t frame_recv_udp(int *type, uint8_t *buf, size_t cap)
{
    uint8_t hdr[5];
    if (ul_fill(hdr, 5) != 0) return -1;
    uint32_t ln = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                  ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (ln < 1 || ln > 4u * 1024 * 1024) { ok_log("warn", "UDP 帧长度异常 %u", ln); return -1; }
    size_t need = ln - 1;
    if (need > cap) { ok_log("warn", "UDP 载荷超缓冲 %zu > %zu", need, cap); return -1; }
    if (need && ul_fill(buf, need) != 0) return -1;
    *type = hdr[4];
    return (ssize_t)need;
}

int ok_link_use_udp(ok_link_t *l)
{
    if (!l) return -1;
    l->udp = 1;
    return 0;
}

/* ---------------- 加密封装 ---------------- */
int ok_link_init(ok_link_t *l, int fd)
{
    memset(l, 0, sizeof *l);
    l->fd = fd;
    l->encrypted = 0;
    pthread_mutex_init(&l->wlock, NULL);
    return 0;
}

static int seal_frame(ok_link_t *l, int type, const uint8_t *p, size_t n, uint8_t **out, size_t *outn)
{
    size_t ilen = n + 1;
    uint8_t *inner = malloc(ilen);
    if (!inner) return -1;
    inner[0] = (uint8_t)type;
    if (n) memcpy(inner + 1, p, n);

    uint8_t seqb[8];
    uint64_t seq = l->s_seq++;
    for (int i = 0; i < 8; i++) seqb[i] = (uint8_t)(seq >> (56 - 8 * i));
    uint8_t nonce[12] = {0, 0, 0, 0};
    memcpy(nonce + 4, seqb, 8);

    uint8_t *ct = malloc(ilen);
    uint8_t *tag_in = malloc(8 + ilen);
    uint8_t mac[32];
    if (!ct || !tag_in) { free(inner); free(ct); free(tag_in); return -1; }
    ok_chacha20(l->send_key, nonce, inner, ct, ilen);
    memcpy(tag_in, seqb, 8);
    memcpy(tag_in + 8, ct, ilen);
    ok_hmac_sha256(l->send_mac, 32, tag_in, 8 + ilen, mac);

    size_t total = 8 + ilen + 16;
    uint8_t *buf = malloc(total);
    if (!buf) { free(inner); free(ct); free(tag_in); return -1; }
    memcpy(buf, seqb, 8);
    memcpy(buf + 8, ct, ilen);
    memcpy(buf + 8 + ilen, mac, 16);
    *out = buf; *outn = total;
    free(inner); free(ct); free(tag_in);
    return 0;
}

int ok_link_send(ok_link_t *l, int type, const void *p, size_t n)
{
    int rc;
    pthread_mutex_lock(&l->wlock);
    if (!l->encrypted) {
        rc = l->udp ? frame_send_udp(type, p, n) : ok_frame_send(l->fd, type, p, n);
    } else {
        uint8_t *buf = NULL; size_t blen = 0;
        if (seal_frame(l, type, (const uint8_t *)p, n, &buf, &blen) != 0) {
            pthread_mutex_unlock(&l->wlock);
            return -1;
        }
        rc = l->udp ? frame_send_udp(T_ENC, buf, blen) : ok_frame_send(l->fd, T_ENC, buf, blen);
        free(buf);
    }
    pthread_mutex_unlock(&l->wlock);
    return rc;
}

ssize_t ok_link_recv(ok_link_t *l, int *type, uint8_t *buf, size_t cap)
{
    int ft = 0;
    ssize_t n = l->udp ? frame_recv_udp(&ft, buf, cap) : ok_frame_recv(l->fd, &ft, buf, cap);
    if (n < 0) return -1;
    if (!l->encrypted) { *type = ft; return n; }
    if (ft != T_ENC) { ok_log("warn", "加密会话收到明文帧 type=%d", ft); return -2; }
    if (n < 8 + 1 + 16) return -2;
    uint8_t seqb[8];
    memcpy(seqb, buf, 8);
    size_t clen = (size_t)n - 8 - 16;
    uint8_t mac[32];
    ok_hmac_sha256(l->recv_mac, 32, buf, (size_t)n - 16, mac);
    if (memcmp(buf + (size_t)n - 16, mac, 16) != 0) {
        ok_log("warn", "加密帧校验失败");
        return -2;
    }
    uint64_t seq = 0;
    for (int i = 0; i < 8; i++) seq = (seq << 8) | seqb[i];
    if (seq != l->r_seq) { ok_log("warn", "加密帧序号异常 期望 %llu 收到 %llu",
                                  (unsigned long long)l->r_seq, (unsigned long long)seq); return -2; }
    l->r_seq++;
    uint8_t nonce[12] = {0, 0, 0, 0};
    memcpy(nonce + 4, seqb, 8);
    uint8_t *pt = malloc(clen);
    if (!pt) return -2;
    ok_chacha20(l->recv_key, nonce, buf + 8, pt, clen);
    *type = pt[0];
    memcpy(buf, pt + 1, clen - 1);
    free(pt);
    return (ssize_t)(clen - 1);
}

void ok_link_close(ok_link_t *l)
{
    if (l->udp) ok_us_close();
    if (l->fd >= 0) { close(l->fd); l->fd = -1; }
    pthread_mutex_destroy(&l->wlock);
}

/* ---------------- 客户端握手 ---------------- */
int ok_link_client_handshake(ok_link_t *l, const ok_key_t *me, const char *link_name,
                             const char *expect_fp, char *peer_fp, size_t fpcap,
                             int *out_crypto, int *out_mux)
{
    uint8_t cnonce[16], xsk[32], xpk[32];
    char cb64[32], xb64[64], pubb64[64];
    uint8_t sig[64];
    long long ts = (long long)time(NULL);
    int rc = -1;

    for (int i = 0; i < 16; i++) cnonce[i] = (uint8_t)(rand() & 0xff);
    if (ok_x25519_keypair(xpk, xsk) != 0) return -1;
    ok_b64_encode(cnonce, 16, cb64);
    ok_b64_encode(xpk, 32, xb64);
    ok_b64_encode(me->pub, 32, pubb64);

    /* 签名消息：okrp-hello | pub | nonce | ts | xpk */
    char msg[256];
    int ml = snprintf(msg, sizeof msg, "okrp-hello%s%s%lld%s",
                      pubb64, cb64, ts, xb64);
    if (ok_ed25519_sign(me->seed, (uint8_t *)msg, (size_t)ml, sig) != 0) return -1;
    char sigb64[128];
    ok_b64_encode(sig, 64, sigb64);

    char hello[640];
    snprintf(hello, sizeof hello,
             "{\"v\":2,\"dev\":\"okrpc\",\"link\":\"%s\",\"pub\":\"%s\",\"nonce\":\"%s\","
             "\"ts\":%lld,\"xpk\":\"%s\",\"crypto\":1,\"mux\":1,\"sig\":\"%s\"}",
             link_name ? link_name : "c", pubb64, cb64, ts, xb64, sigb64);
    if (ok_link_send(l, T_HELLO, hello, strlen(hello)) != 0) return -1;

    uint8_t buf[4096];
    int ft = 0;
    ssize_t n = ok_link_recv(l, &ft, buf, sizeof buf - 1);
    if (n < 0) { ok_log("warn", "握手读取失败"); return -1; }
    buf[n] = 0;
    if (ft != T_HELLO_ACK) { ok_log("warn", "服务端未应答 HELLO_ACK（type=%d）", ft); return -1; }

    char spub_b64[64] = "", sn_b64[64] = "", sx_b64[64] = "", ssig_b64[160] = "";
    char sts[32] = "", scrypto[8] = "", smux[8] = "";
    ok_jget((char *)buf, "pub", spub_b64, sizeof spub_b64);
    ok_jget((char *)buf, "nonce", sn_b64, sizeof sn_b64);
    ok_jget((char *)buf, "ts", sts, sizeof sts);
    ok_jget((char *)buf, "xpk", sx_b64, sizeof sx_b64);
    ok_jget((char *)buf, "sig", ssig_b64, sizeof ssig_b64);
    ok_jget((char *)buf, "crypto", scrypto, sizeof scrypto);
    ok_jget((char *)buf, "mux", smux, sizeof smux);

    uint8_t spub[32], snonce[32], axpk[32], asig[64];
    if (ok_b64_decode(spub_b64, strlen(spub_b64), spub) != 32) { ok_log("warn", "ack pub 无效"); return -1; }
    if (ok_b64_decode(sn_b64, strlen(sn_b64), snonce) != 16) { ok_log("warn", "ack nonce 无效"); return -1; }
    if (ok_b64_decode(ssig_b64, strlen(ssig_b64), asig) != 64) { ok_log("warn", "ack sig 无效"); return -1; }
    if (*sx_b64 && ok_b64_decode(sx_b64, strlen(sx_b64), axpk) != 32) { ok_log("warn", "ack xpk 无效"); return -1; }

    /* 验签：okrp-ack | spub | snonce | ts | xpk */
    char amsg[256];
    int al = snprintf(amsg, sizeof amsg, "okrp-ack%s%s%s%s", spub_b64, sn_b64, sts, sx_b64);
    if (ok_ed25519_verify(spub, (uint8_t *)amsg, (size_t)al, asig) != 0) {
        ok_log("warn", "服务端签名校验失败");
        return -1;
    }
    char fp[64];
    ok_fingerprint(spub, fp, sizeof fp);
    if (expect_fp && *expect_fp && strcmp(fp, expect_fp) != 0) {
        ok_log("warn", "指纹不匹配 %s != %s", fp, expect_fp);
        return -1;
    }
    if (peer_fp) snprintf(peer_fp, fpcap, "%s", fp);

    int cry = (strcmp(scrypto, "1") == 0 || strcmp(scrypto, "true") == 0);
    int mux = (strcmp(smux, "1") == 0 || strcmp(smux, "true") == 0);
    if (out_crypto) *out_crypto = cry;
    if (out_mux) *out_mux = mux;

    if (cry && *sx_b64) {
        uint8_t shared[32], okm[128];
        if (ok_x25519(xsk, axpk, shared) != 0) return -1;
        uint8_t salt[32];
        memcpy(salt, cnonce, 16);
        memcpy(salt + 16, snonce, 16);
        const char *info = "okrp-v1";
        if (ok_hkdf_sha256(shared, 32, salt, 32, (const uint8_t *)info, strlen(info), okm, 128) != 0)
            return -1;
        /* 客户端：发送 c2s，接收 s2c */
        memcpy(l->send_key, okm, 32);
        memcpy(l->send_mac, okm + 32, 32);
        memcpy(l->recv_key, okm + 64, 32);
        memcpy(l->recv_mac, okm + 96, 32);
        l->encrypted = 1;
    }
    rc = 0;
    ok_log("info", "握手完成 指纹=%s 加密=%d 多路=%d", fp, l->encrypted, mux);
    return rc;
}

/* ---------------- 接受方握手（原 server.c 的 srv_handshake） ----------------
   发起方走 ok_link_client_handshake，接受方走这里。peer_fp 返回发起方公钥指纹，
   调用方据此比对身份（例如客户端校验"是谁在连我"应是种子里的签发者）。 */
int ok_link_server_handshake(ok_link_t *l, char *peer_fp, size_t fpcap,
                             int *out_crypto, int *out_mux)
{
    const ok_key_t *me = ok_ctl_key();
    int cry = 0;
    if (out_crypto) *out_crypto = 0;
    if (out_mux) *out_mux = 0;
    if (!me) { ok_log("warn", "未加载密钥，拒绝握手"); return -1; }
    uint8_t buf[8192];
    int ft = 0;
    ssize_t n = ok_link_recv(l, &ft, buf, sizeof buf - 1);
    if (n < 0) return -1;
    buf[n] = 0;
    if (ft != T_HELLO) { ok_log("warn", "首帧不是 HELLO（type=%d）", ft); return -1; }

    char v[8] = "1", cpub[64] = "", cnonce[64] = "", cts[32] = "", cxp[64] = "", csig[160] = "";
    ok_jget((char *)buf, "v", v, sizeof v);
    ok_jget((char *)buf, "pub", cpub, sizeof cpub);
    ok_jget((char *)buf, "nonce", cnonce, sizeof cnonce);
    ok_jget((char *)buf, "ts", cts, sizeof cts);
    ok_jget((char *)buf, "xpk", cxp, sizeof cxp);
    ok_jget((char *)buf, "sig", csig, sizeof csig);

    int ver = atoi(v);
    if (ver != 1 && ver != 2) { ok_log("warn", "协议版本不支持 %d", ver); return -1; }
    uint8_t pub[32], nonce[32], xpk_c[32], sig[64];
    if (!cpub[0] || ok_b64_decode(cpub, strlen(cpub), pub) != 32) { ok_log("warn", "hello pub 无效"); return -1; }
    if (!cnonce[0] || ok_b64_decode(cnonce, strlen(cnonce), nonce) != 16) { ok_log("warn", "hello nonce 无效"); return -1; }
    if (!csig[0] || ok_b64_decode(csig, strlen(csig), sig) != 64) { ok_log("warn", "hello sig 无效"); return -1; }

    char msg[320];
    int ml = snprintf(msg, sizeof msg, "okrp-hello%s%s%s%s", cpub, cnonce, cts, cxp);
    if (ok_ed25519_verify(pub, (uint8_t *)msg, (size_t)ml, sig) != 0) {
        ok_log("warn", "发起方签名校验失败");
        return -1;
    }
    if (peer_fp && fpcap) ok_fingerprint(pub, peer_fp, fpcap);
    ok_uid_from_pub(pub, l->peer_uid, sizeof l->peer_uid);

    uint8_t snonce[16], xsk[32], xpk[32];
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { if (fread(snonce, 1, 16, f) != 16) memset(snonce, 0x3c, 16); fclose(f); }
    else memset(snonce, 0x3c, 16);
    if (ok_x25519_keypair(xpk, xsk) != 0) return -1;
    long long sts = (long long)time(NULL);

    char snb64[32], xb64[64], pubb64[64], ssig[128];
    ok_b64_encode(snonce, 16, snb64);
    ok_b64_encode(xpk, 32, xb64);
    ok_b64_encode(me->pub, 32, pubb64);
    int al = snprintf(msg, sizeof msg, "okrp-ack%s%s%lld%s", pubb64, snb64, sts, xb64);
    uint8_t asig[64];
    if (ok_ed25519_sign(me->seed, (uint8_t *)msg, (size_t)al, asig) != 0) return -1;
    ok_b64_encode(asig, 64, ssig);

    cry = (ver >= 2 && cxp[0] != 0);
    char ack[800];
    snprintf(ack, sizeof ack,
             "{\"v\":2,\"pub\":\"%s\",\"nonce\":\"%s\",\"ts\":%lld,\"xpk\":\"%s\","
             "\"crypto\":%d,\"mux\":1,\"sig\":\"%s\"}",
             pubb64, snb64, sts, xb64, cry ? 1 : 0, ssig);
    if (ok_link_send(l, T_HELLO_ACK, ack, strlen(ack)) != 0) return -1;

    if (cry) {
        if (ok_b64_decode(cxp, strlen(cxp), xpk_c) != 32) { ok_log("warn", "发起方 xpk 无效"); return -1; }
        uint8_t shared[32], okm[128], salt[32];
        if (ok_x25519(xsk, xpk_c, shared) != 0) return -1;
        memcpy(salt, nonce, 16);
        memcpy(salt + 16, snonce, 16);
        const char *info = "okrp-v1";
        if (ok_hkdf_sha256(shared, 32, salt, 32, (const uint8_t *)info, strlen(info), okm, 128) != 0)
            return -1;
        memcpy(l->send_key, okm + 64, 32);
        memcpy(l->send_mac, okm + 96, 32);
        memcpy(l->recv_key, okm, 32);
        memcpy(l->recv_mac, okm + 32, 32);
        l->encrypted = 1;
    }
    if (out_crypto) *out_crypto = l->encrypted;
    if (out_mux) *out_mux = 1;
    ok_log("info", "接受方握手完成 加密=%d", l->encrypted);
    return 0;
}
