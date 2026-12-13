/* keys.c —— openssh-ed25519 密钥读写，格式与 okrp_common.py 一一对应 */
#include "okrp.h"

#include <errno.h>
#include <sys/random.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEY_MAGIC "openssh-key-v1"

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

/* 从 blob 读一个 ssh string，返回内容起始指针，*len 为长度，返回下一个位置 */
static const uint8_t *rd_str(const uint8_t *p, const uint8_t *end, uint32_t *len)
{
    if (p + 4 > end) return NULL;
    uint32_t n = rd32(p);
    p += 4;
    if (p + n > end) return NULL;
    *len = n;
    return p;
}

static const uint8_t *skip_str(const uint8_t *p, const uint8_t *end)
{
    uint32_t n;
    const uint8_t *s = rd_str(p, end, &n);
    if (!s) return NULL;
    return s + n;
}

int ok_parse_pubkey(const char *text, size_t n, uint8_t pub[32])
{
    /* 跳过 "ssh-ed25519 " 与注释 */
    size_t i = 0;
    while (i < n && (text[i] == ' ' || text[i] == '\t')) i++;
    const char *tag = "ssh-ed25519";
    size_t tl = strlen(tag);
    if (i + tl > n || memcmp(text + i, tag, tl) != 0) return -1;
    i += tl;
    while (i < n && (text[i] == ' ' || text[i] == '\t')) i++;
    size_t b = i;
    while (i < n && text[i] != ' ' && text[i] != '\n' && text[i] != '\r' && text[i] != '\t') i++;
    uint8_t blob[128];
    ssize_t bl = ok_b64_decode(text + b, i - b, blob);
    if (bl < 19 + 32) return -1;
    const uint8_t *end = blob + bl;
    uint32_t len;
    const uint8_t *s = rd_str(blob, end, &len);
    if (!s || len != 11 || memcmp(s, "ssh-ed25519", 11) != 0) return -1;
    s = rd_str(s + len, end, &len);
    if (!s || len != 32) return -1;
    memcpy(pub, s, 32);
    return 0;
}

int ok_load_privkey(const char *path, ok_key_t *k)
{
    FILE *f = fopen(path, "rb");
    if (!f) { ok_log("ERR", "打开私钥失败 %s: %s", path, strerror(errno)); return -1; }
    char *buf = NULL;
    size_t cap = 0, len = 0;
    ssize_t r;
    do {
        if (len + 4096 > cap) { cap = cap ? cap * 2 : 8192; buf = realloc(buf, cap); }
        r = fread(buf + len, 1, cap - len, f);
        len += r;
    } while (r > 0);
    fclose(f);
    if (!buf) return -1;
    buf = realloc(buf, len + 1); buf[len] = 0;

    /* 收集 base64 主体 */
    char *p = strstr(buf, "-----BEGIN OPENSSH PRIVATE KEY-----");
    if (!p) { free(buf); return -1; }
    p += strlen("-----BEGIN OPENSSH PRIVATE KEY-----");
    char *e = strstr(p, "-----END OPENSSH PRIVATE KEY-----");
    if (!e) { free(buf); return -1; }
    char *b64 = malloc((size_t)(e - p) + 1);
    size_t o = 0;
    for (char *q = p; q < e; q++)
        if (*q != '\n' && *q != '\r' && *q != ' ') b64[o++] = *q;
    b64[o] = 0;
    uint8_t raw[2048];
    ssize_t rl = ok_b64_decode(b64, o, raw);
    free(b64);
    if (rl <= 0) { free(buf); return -1; }
    uint8_t *end = raw + rl;

    const char *magic = KEY_MAGIC;
    uint8_t *m = NULL;
    for (uint8_t *q = raw; q + strlen(magic) + 1 <= end; q++)
        if (memcmp(q, magic, strlen(magic)) == 0) { m = q + strlen(magic) + 1; break; }
    if (!m) { free(buf); return -1; }

    uint32_t len2;
    const uint8_t *s = rd_str(m, end, &len2);
    if (!s || len2 != 4 || memcmp(s, "none", 4) != 0) { free(buf); return -1; }  /* 加密私钥不支持 */
    s = rd_str(s + len2, end, &len2);               /* kdf */
    if (!s || len2 != 4 || memcmp(s, "none", 4) != 0) { free(buf); return -1; }
    s = rd_str(s + len2, end, &len2);               /* kdfopts */
    if (!s) { free(buf); return -1; }
    s += len2;
    if (s + 4 > end) { free(buf); return -1; }
    uint32_t nkeys = rd32(s);
    s += 4;
    if (nkeys < 1) { free(buf); return -1; }
    s = rd_str(s, end, &len2);                      /* 公钥 blob */
    if (!s) { free(buf); return -1; }
    s += len2;
    s = rd_str(s, end, &len2);                      /* 私钥段 */
    if (!s || len2 < 8 + 32) { free(buf); return -1; }

    const uint8_t *priv = s, *pend = s + len2;
    if (priv + 8 > pend) { free(buf); return -1; }
    priv += 8;                                      /* check1 / check2 */
    priv = skip_str(priv, pend);                    /* 密钥类型 */
    priv = skip_str(priv, pend);                    /* 公钥 */
    if (!priv || priv + 4 > pend) { free(buf); return -1; }
    uint32_t clen = rd32(priv);
    priv += 4;
    if (priv + clen > pend || clen < 64) { free(buf); return -1; }
    memcpy(k->seed, priv, 32);
    memcpy(k->pub, priv + 32, 32);
    free(buf);
    return 0;
}

size_t ok_pub_to_ssh(const uint8_t pub[32], const char *comment, char *out, size_t cap)
{
    uint8_t blob[64];
    size_t n = 0;
    wr32(blob, 11); memcpy(blob + 4, "ssh-ed25519", 11); n = 15;
    wr32(blob + n, 32); memcpy(blob + n + 4, pub, 32); n += 36;
    char b64[128];
    ok_b64_encode(blob, n, b64);
    int w = snprintf(out, cap, "ssh-ed25519 %s %s", b64, comment ? comment : "");
    return (size_t)(w > 0 ? (size_t)w : 0);
}

void ok_fingerprint(const uint8_t pub[32], char *out, size_t cap)
{
    uint8_t h[32];
    ok_sha256(pub, 32, h);
    char b64[64];
    size_t bl = ok_b64_encode(h, 32, b64);
    while (bl > 0 && b64[bl - 1] == '=') b64[--bl] = 0;
    snprintf(out, cap, "SHA256:%s", b64);
}

int ok_write_privkey(const char *path, const uint8_t *seed_in, ok_key_t *out)
{
    uint8_t seed[32];
    if (seed_in) memcpy(seed, seed_in, 32);
    else { if (ok_random(seed, 32) != 0) return -1; }
    if (ok_ed25519_pubkey(seed, out->pub) != 0) return -1;
    memcpy(out->seed, seed, 32);

    uint8_t inner[256];
    size_t i = 0;
    wr32(inner, 0x12345678); i = 4;
    wr32(inner + i, 0x12345678); i += 4;          /* check1/check2 */
    wr32(inner + i, 11); memcpy(inner + i + 4, "ssh-ed25519", 11); i += 15;
    wr32(inner + i, 32); memcpy(inner + i + 4, out->pub, 32); i += 36;
    wr32(inner + i, 64); memcpy(inner + i + 4, out->seed, 32);
    memcpy(inner + i + 4 + 32, out->pub, 32); i += 68;
    const char *cm = "okrp";
    uint32_t cl = (uint32_t)strlen(cm);
    wr32(inner + i, cl); memcpy(inner + i + 4, cm, cl); i += 4 + cl;
    size_t pad = 8 - (i % 8);
    for (size_t j = 1; j <= pad; j++) inner[i + j - 1] = (uint8_t)j;
    i += pad;

    uint8_t raw[512], pubblob[64];
    size_t pb = 0;
    wr32(pubblob, 11); memcpy(pubblob + 4, "ssh-ed25519", 11); pb = 15;
    wr32(pubblob + pb, 32); memcpy(pubblob + pb + 4, out->pub, 32); pb += 36;

    size_t r = 0;
    memcpy(raw + r, KEY_MAGIC, strlen(KEY_MAGIC) + 1); r += strlen(KEY_MAGIC) + 1;
    wr32(raw + r, 4); memcpy(raw + r + 4, "none", 4); r += 8;
    wr32(raw + r, 4); memcpy(raw + r + 4, "none", 4); r += 8;
    wr32(raw + r, 0); r += 4;
    wr32(raw + r, 1); r += 4;
    wr32(raw + r, (uint32_t)pb); memcpy(raw + r + 4, pubblob, pb); r += 4 + pb;
    wr32(raw + r, (uint32_t)i); memcpy(raw + r + 4, inner, i); r += 4 + i;

    char b64[1024];
    size_t bl = ok_b64_encode(raw, r, b64);
    char *p = strrchr(path, '/');
    if (p) {
        char dir[512];
        size_t dl = (size_t)(p - path);
        if (dl < sizeof dir) { memcpy(dir, path, dl); dir[dl] = 0; mkdir(dir, 0700); }
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    dprintf(fd, "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for (size_t k = 0; k < bl; k += 70) {
        size_t seg = bl - k < 70 ? bl - k : 70;
        write(fd, b64 + k, seg);
        write(fd, "\n", 1);
    }
    dprintf(fd, "-----END OPENSSH PRIVATE KEY-----\n");
    close(fd);

    char pubpath[600], line[256];
    snprintf(pubpath, sizeof pubpath, "%s.pub", path);
    size_t l = ok_pub_to_ssh(out->pub, "okrp", line, sizeof line);
    fd = open(pubpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { write(fd, line, l); write(fd, "\n", 1); close(fd); }
    return 0;
}

int ok_ensure_key(const char *path, ok_key_t *out)
{
    if (access(path, R_OK) == 0) {
        if (ok_load_privkey(path, out) == 0) return 0;
        ok_log("ERR", "私钥 %s 解析失败，改用新建", path);
    }
    if (ok_write_privkey(path, NULL, out) != 0) return -1;
    char fp[80];
    ok_fingerprint(out->pub, fp, sizeof fp);
    ok_log("info", "已生成 okrp 独立密钥 %s（指纹 %s）", path, fp);
    return 0;
}
