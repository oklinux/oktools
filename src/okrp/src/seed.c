/* seed.c —— okrp 配置（seed3）：按 role 分成 client / server 两类文件，严格解析。
   旧键 fport/lport/addr 一律视为错误，不做兼容。 */
#include "okrp.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static char *trim(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) e--;
    *e = 0;
    return s;
}

static void copy_field(char *dst, size_t cap, const char *val)
{
    snprintf(dst, cap, "%s", val ? val : "");
}

static int known_section(const char *c)
{
    return !strcmp(c, "seed") || !strcmp(c, "link") || !strcmp(c, "port") ||
           !strcmp(c, "template") || !strcmp(c, "server") || !strcmp(c, "proxy") ||
           !strcmp(c, "upnp");
}

/* 解析配置文本。任何未知段、未知键、旧字段都直接失败，不做兜底。 */
static int parse_cfg(const char *text, ok_seed_t *s)
{
    if (!text) return -1;
    memset(s, 0, sizeof *s);
    char *dup = strdup(text);
    if (!dup) return -1;
    char cur[64] = "";
    int port_seen = 0, rc = 0, lineno = 0;
    char *save = NULL;
    for (char *line = strtok_r(dup, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        lineno++;
        char *t = trim(line);
        if (!*t || t[0] == '#' || t[0] == ';') continue;
        if (t[0] == '[') {
            char *e = strchr(t, ']');
            if (!e) { rc = -1; break; }
            snprintf(cur, sizeof cur, "%.*s", (int)(e - t - 1), t + 1);
            if (!strcmp(cur, "port") || !strcmp(cur, "template")) port_seen++;
            if (!known_section(cur)) {
                ok_log("ERR", "第 %d 行：未知段 [%s]", lineno, cur);
                rc = -1;
                break;
            }
            continue;
        }
        char *sep = strchr(t, '=');
        if (!sep) sep = strchr(t, ':');
        if (!sep) { rc = -1; break; }
        *sep = 0;
        char *k = trim(t), *v = trim(sep + 1);
        if (!*cur) {
            ok_log("ERR", "第 %d 行：键 %s 不在任何段内", lineno, k);
            rc = -1;
            break;
        }
        int ok = 0;
        if (!strcmp(cur, "seed")) {
            if (!strcmp(k, "ver") || !strcmp(k, "version")) { copy_field(s->ver, sizeof s->ver, v); ok = 1; }
            else if (!strcmp(k, "role")) { copy_field(s->role, sizeof s->role, v); ok = 1; }
            else if (!strcmp(k, "uid")) { copy_field(s->uid, sizeof s->uid, v); ok = 1; }
            else if (!strcmp(k, "iid")) { copy_field(s->iid, sizeof s->iid, v); ok = 1; }
            else if (!strcmp(k, "server_pub")) {
                uint8_t pub[32];
                if (ok_parse_pubkey(v, strlen(v), pub) != 0) { rc = -1; break; }
                memcpy(s->server_pub, pub, 32); ok = 1;
            }
            else if (!strcmp(k, "fingerprint")) { copy_field(s->fingerprint, sizeof s->fingerprint, v); ok = 1; }
            else if (!strcmp(k, "issued")) { copy_field(s->issued, sizeof s->issued, v); ok = 1; }
            else if (!strcmp(k, "sig")) { copy_field(s->sig_b64, sizeof s->sig_b64, v); ok = 1; }
            else if (!strcmp(k, "server") || !strcmp(k, "server_wan")) {
                ok_log("ERR", "第 %d 行：[seed] %s 已删除——种子只存身份，不放任何地址", lineno, k);
                rc = -1; break;
            }
            else if (!strcmp(k, "id")) {
                ok_log("ERR", "第 %d 行：[seed] id 已改名为 uid", lineno);
                rc = -1; break;
            }
        } else if (!strcmp(cur, "link")) {
            if (!strcmp(k, "name")) { copy_field(s->link_name, sizeof s->link_name, v); ok = 1; }
            else if (!strcmp(k, "crypto")) { copy_field(s->crypto, sizeof s->crypto, v); ok = 1; }
            else if (!strcmp(k, "mux")) { copy_field(s->mux, sizeof s->mux, v); ok = 1; }
            else if (!strcmp(k, "id")) { copy_field(s->link_id, sizeof s->link_id, v); ok = 1; }
            else if (!strcmp(k, "peer")) {
                if (s->npeer >= (int)(sizeof s->peers / sizeof s->peers[0])) {
                    ok_log("ERR", "第 %d 行：[link] peer 最多 8 条", lineno);
                    rc = -1; break;
                }
                copy_field(s->peers[s->npeer], sizeof s->peers[0], v);
                s->npeer++;
                ok = 1;
            }
            else if (!strcmp(k, "server")) {
                ok_log("ERR", "第 %d 行：[link] server 已删除——地址不落盘，按 id/peer 去 tracker、DHT 解析", lineno);
                rc = -1; break;
            }
            else if (!strcmp(k, "lport")) { copy_field(s->lport, sizeof s->lport, v); ok = 1; }
            else if (!strcmp(k, "sshkey")) {
                uint8_t pub[32];
                if (ok_parse_pubkey(v, strlen(v), pub) != 0) { rc = -1; break; }
                memcpy(s->server_pub, pub, 32); ok = 1;
            }
        } else if (!strcmp(cur, "port") || !strcmp(cur, "template")) {
            int use = (port_seen == 1);
            if (!strcmp(k, "name")) { if (use) copy_field(s->name, sizeof s->name, v); ok = 1; }
            else if (!strcmp(k, "cport")) { if (use) copy_field(s->cport, sizeof s->cport, v); ok = 1; }
            else if (!strcmp(k, "sport")) { if (use) copy_field(s->sport, sizeof s->sport, v); ok = 1; }
            else if (!strcmp(k, "upnp")) { if (use) copy_field(s->port_upnp, sizeof s->port_upnp, v); ok = 1; }
            else if (!strcmp(k, "fport") || !strcmp(k, "lport")) {
                ok_log("ERR", "第 %d 行：[port] %s 已改名（fport→cport，lport→sport）", lineno, k);
                rc = -1; break;
            }
        } else if (!strcmp(cur, "server")) {
            if (!strcmp(k, "port")) { copy_field(s->server_port, sizeof s->server_port, v); ok = 1; }
            else if (!strcmp(k, "publish")) { copy_field(s->server_publish, sizeof s->server_publish, v); ok = 1; }
            else if (!strcmp(k, "upnp")) { copy_field(s->server_upnp, sizeof s->server_upnp, v); ok = 1; }
        } else if (!strcmp(cur, "proxy")) {
            if (!strcmp(k, "bind")) { copy_field(s->proxy_bind, sizeof s->proxy_bind, v); ok = 1; }
            else if (!strcmp(k, "port")) { copy_field(s->proxy_port, sizeof s->proxy_port, v); ok = 1; }
        } else if (!strcmp(cur, "upnp")) {
            if (!strcmp(k, "enabled") || !strcmp(k, "on")) { copy_field(s->upnp, sizeof s->upnp, v); ok = 1; }
            else if (!strcmp(k, "ext")) { copy_field(s->upnp_ext, sizeof s->upnp_ext, v); ok = 1; }
            else if (!strcmp(k, "ttl")) { copy_field(s->upnp_ttl, sizeof s->upnp_ttl, v); ok = 1; }
            else if (!strcmp(k, "client")) { copy_field(s->upnp_client, sizeof s->upnp_client, v); ok = 1; }
        }
        if (!ok && rc == 0) {
            ok_log("ERR", "第 %d 行：[%s] 不认识的键 %s", lineno, cur, k);
            rc = -1;
            break;
        }
    }
    free(dup);
    if (rc != 0) return -1;
    if (!s->sig_b64[0]) return -1;
    return 0;
}

/* 角色与段的一致性检查 */
int ok_seed_check(const ok_seed_t *s)
{
    if (!s->ver[0] || atoi(s->ver) != 3) {
        ok_log("ERR", "种子版本 %s 不受支持（只认 ver=3）", s->ver[0] ? s->ver : "空");
        return -1;
    }
    if (!s->role[0]) { ok_log("ERR", "缺少 role"); return -1; }
    if (strcmp(s->role, "client") && strcmp(s->role, "server")) {
        ok_log("ERR", "role 只能是 client 或 server：%s", s->role);
        return -1;
    }
    if (!s->uid[0]) { ok_log("ERR", "缺少 uid"); return -1; }
    if (!s->iid[0]) { ok_log("ERR", "缺少 iid"); return -1; }
    if (!strcmp(s->role, "client")) {
        if (!s->link_id[0]) { ok_log("ERR", "client 配置缺少 [link] id"); return -1; }
        if (strcmp(s->link_id, s->iid) != 0) {
            ok_log("ERR", "[link] id 必须等于服务端 iid（link=%s iid=%s）", s->link_id, s->iid);
            return -1;
        }
        if (!s->npeer) { ok_log("ERR", "client 配置缺少 [link] peer（服务端 uid）"); return -1; }
        if (!s->cport[0]) { ok_log("ERR", "client 配置缺少 [port] cport"); return -1; }
        if (!s->sport[0]) { ok_log("ERR", "client 配置缺少 [port] sport"); return -1; }
        if (s->server_port[0]) { ok_log("ERR", "client 配置不能有 [server] 段"); return -1; }
        /* [link] lport：客户端隧道监听口；省略或 0 = 取空闲口，实际值由进程上报 */
        if (s->lport[0]) {
            int lp = atoi(s->lport);
            if (lp < 0 || lp > 65535) { ok_log("ERR", "[link] lport 非法：%s", s->lport); return -1; }
        }
        int p = atoi(s->proxy_port);
        if (s->proxy_port[0] && (p <= 0 || p > 65535)) { ok_log("ERR", "[proxy] port 非法：%s", s->proxy_port); return -1; }
        if (p > 0 && p == atoi(s->cport)) { ok_log("ERR", "[proxy] port 与 cport 冲突"); return -1; }
    } else {
        if (s->proxy_port[0]) { ok_log("ERR", "server 配置不能有 [proxy] 段"); return -1; }
        if (s->lport[0]) { ok_log("ERR", "[link] lport 只给客户端；服务端监听口用 [server] port"); return -1; }
        /* 允许带 [port]：本机不是公网主机时由它当发起方，本地 cport → 对方 sport */
        if (s->cport[0]) {
            int cp = atoi(s->cport);
            if (cp <= 0 || cp > 65535) { ok_log("ERR", "[port] cport 非法：%s", s->cport); return -1; }
        }
        /* [server] port 可省略或写 0：表示在 50000-65000 里随机取空闲端口 */
        int p = s->server_port[0] ? atoi(s->server_port) : 0;
        if (p < 0 || p > 65535) { ok_log("ERR", "[server] port 非法：%s", s->server_port); return -1; }
    }
    return 0;
}

int ok_parse_seed(const char *text, ok_seed_t *s)
{
    if (parse_cfg(text, s) != 0) {
        ok_log("ERR", "种子解析失败");
        return -1;
    }
    return ok_seed_check(s);
}

int ok_verify_seed(const ok_seed_t *s)
{
    char fp[80];
    ok_fingerprint(s->server_pub, fp, sizeof fp);
    if (s->fingerprint[0] && strcmp(fp, s->fingerprint) != 0) {
        ok_log("ERR", "种子指纹与公钥不符：%s vs %s", s->fingerprint, fp);
        return -1;
    }
    char pub_ssh[160];
    ok_pub_to_ssh(s->server_pub, "okrp", pub_ssh, sizeof pub_ssh);
    char msg[896];
    snprintf(msg, sizeof msg, "okrp-seed3|%s|%s|%s", s->uid, pub_ssh, s->issued);

    uint8_t sig[128];
    ssize_t sl = ok_b64_decode(s->sig_b64, strlen(s->sig_b64), sig);
    if (sl != 64) { ok_log("ERR", "种子签名长度异常 %zd", sl); return -1; }
    if (ok_ed25519_verify(s->server_pub, (const uint8_t *)msg, strlen(msg), sig) != 0) {
        ok_log("ERR", "种子签名校验失败（被改过，或不是该服务端签发）");
        return -1;
    }
    return 0;
}

int ok_seed_load(const char *path, ok_seed_t *s)
{
    FILE *f = fopen(path, "rb");
    if (!f) { ok_log("ERR", "打开种子失败 %s", path); return -1; }
    char text[8192];
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    if (ok_parse_seed(text, s) != 0) { ok_log("ERR", "种子解析失败 %s", path); return -1; }
    if (ok_verify_seed(s) != 0) { ok_log("ERR", "种子验签失败 %s", path); return -1; }
    return 0;
}

/* 用本机密钥签发 seed3。内容全部取自 tpl，签名只覆盖 uid | pub_ssh | issued。 */
int ok_seed_issue(const ok_key_t *k, const ok_seed_t *tpl, char *out, size_t cap)
{
    if (!out || !cap) return -1;
    out[0] = 0;
    if (!k || !tpl || !tpl->role[0] || !tpl->uid[0]) return -1;
    char pub_ssh[160], fp[80];
    ok_pub_to_ssh(k->pub, "okrp", pub_ssh, sizeof pub_ssh);
    ok_fingerprint(k->pub, fp, sizeof fp);
    char issued[32];
    snprintf(issued, sizeof issued, "%lld", (long long)time(NULL));

    char msg[896];
    snprintf(msg, sizeof msg, "okrp-seed3|%s|%s|%s", tpl->uid, pub_ssh, issued);
    uint8_t sig[64];
    if (ok_ed25519_sign(k->seed, (const uint8_t *)msg, strlen(msg), sig) != 0) return -1;
    char sig_b64[128];
    ok_b64_encode(sig, 64, sig_b64);

    const char *crypto = tpl->crypto[0] ? tpl->crypto : "1";
    const char *mux = tpl->mux[0] ? tpl->mux : "1";
    const char *nm = tpl->name[0] ? tpl->name : "ssh";
    const char *up = tpl->port_upnp[0] ? tpl->port_upnp : "0";
    int n;
    if (!strcmp(tpl->role, "server")) {
        n = snprintf(out, cap,
            "# okrp 服务端配置（seed3 / role=server：只存身份，不存地址）\n"
            "[seed]\n"
            "ver=3\n"
            "role=server\n"
            "uid=%s\n"
            "iid=%s\n"
            "server_pub=%s\n"
            "fingerprint=%s\n"
            "issued=%s\n"
            "sig=%s\n"
            "\n[link]\n"
            "crypto=%s\n"
            "mux=%s\n",
            tpl->uid, tpl->iid, pub_ssh, fp, issued, sig_b64, crypto, mux);
        for (int i = 0; n > 0 && (size_t)n < cap && i < tpl->npeer; i++)
            n += snprintf(out + n, cap - (size_t)n, "peer=%s\n", tpl->peers[i]);
        if (n > 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n,
                "\n[server]\n"
                "port=%s\n"
                "publish=%s\n"
                "upnp=%s\n",
                tpl->server_port[0] ? tpl->server_port : "0",
                tpl->server_publish[0] ? tpl->server_publish : tpl->iid,
                tpl->server_upnp[0] ? tpl->server_upnp : "0");
        /* server 侧带 [port]：本机不是公网主机时，它按发起方跑 */
        if (n > 0 && (size_t)n < cap && tpl->cport[0])
            n += snprintf(out + n, cap - (size_t)n,
                "\n[port]\n"
                "name=%s\n"
                "cport=%s\n"
                "upnp=%s\n"
                "sport=%s\n",
                nm, tpl->cport, up, tpl->sport[0] ? tpl->sport : "22");
    } else {
        n = snprintf(out, cap,
            "# okrp 客户端配置（seed3 / role=client：身份 + 指向服务端的规则，不存地址）\n"
            "[seed]\n"
            "ver=3\n"
            "role=client\n"
            "uid=%s\n"
            "iid=%s\n"
            "server_pub=%s\n"
            "fingerprint=%s\n"
            "issued=%s\n"
            "sig=%s\n"
            "\n[link]\n"
            "id=%s\n",
            tpl->uid, tpl->iid, pub_ssh, fp, issued, sig_b64,
            tpl->link_id);
        for (int i = 0; n > 0 && (size_t)n < cap && i < tpl->npeer; i++)
            n += snprintf(out + n, cap - (size_t)n, "peer=%s\n", tpl->peers[i]);
        if (n > 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n,
                "lport=%s\n"
                "sshkey=%s\n"
                "crypto=%s\n"
                "mux=%s\n"
                "\n[port]\n"
                "name=%s\n"
                "cport=%s\n"
                "upnp=%s\n"
                "sport=%s\n",
                tpl->lport[0] ? tpl->lport : "0",
                pub_ssh, crypto, mux,
                nm, tpl->cport[0] ? tpl->cport : "10022",
                up, tpl->sport[0] ? tpl->sport : "22");
        if (n >= 0 && (size_t)n < cap && tpl->proxy_port[0]) {
            n += snprintf(out + n, cap - (size_t)n,
                "\n[proxy]\n"
                "bind=%s\n"
                "port=%s\n",
                tpl->proxy_bind[0] ? tpl->proxy_bind : "127.0.0.1",
                tpl->proxy_port);
        }
    }
    if (n < 0 || (size_t)n >= cap) { out[0] = 0; return -1; }
    return 0;
}

int ok_parse_okr(const char *path, ok_seed_t *s)
{
    FILE *f = fopen(path, "rb");
    if (!f) { ok_log("ERR", "打开配置失败 %s", path); return -1; }
    char *buf = NULL;
    size_t cap = 0, len = 0;
    ssize_t r;
    do {
        if (len + 4096 > cap) { cap = cap ? cap * 2 : 8192; buf = realloc(buf, cap); }
        r = fread(buf + len, 1, cap - len, f);
        len += (size_t)r;
    } while (r > 0);
    fclose(f);
    if (!buf) return -1;
    buf = realloc(buf, len + 1); buf[len] = 0;
    int rc = parse_cfg(buf, s);
    free(buf);
    if (rc != 0) { ok_log("ERR", "配置解析失败 %s", path); return -1; }
    if (ok_seed_check(s) != 0) { ok_log("ERR", "配置校验失败 %s", path); return -1; }
    return 0;
}

/* 第 idx 个 [port] 段：cport 是客户端本地监听，sport 是服务端侧目标端口 */
int ok_okr_port_at(const char *path, int idx, int *cport, char *sport, size_t scap, char *name, size_t ncap)
{
    if (!path || !path[0] || idx < 0) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char *buf = malloc(1 << 18);
    if (!buf) { fclose(f); return 0; }
    size_t n = fread(buf, 1, (1 << 18) - 1, f);
    buf[n] = 0;
    fclose(f);

    int in_port = 0, cur = -1, hit = 0, cc = 0;
    char cs[16] = "", cn[64] = "";
    char *save = NULL;
    for (char *t = strtok_r(buf, "\n", &save); t; t = strtok_r(NULL, "\n", &save)) {
        while (*t == ' ' || *t == '\t') t++;
        if (!*t || t[0] == '#' || t[0] == ';') continue;
        if (t[0] == '[') {
            if (in_port) { cur++; if (cur > idx) break; if (cur == idx) { hit = 1; break; } }
            in_port = !strncmp(t, "[port]", 6) || !strncmp(t, "[template]", 10);
            if (in_port) { cc = 0; cs[0] = 0; cn[0] = 0; }
            continue;
        }
        if (!in_port) continue;
        char *sep = strchr(t, '=');
        if (!sep) sep = strchr(t, ':');
        if (!sep) continue;
        *sep = 0;
        char *k = trim(t), *v = trim(sep + 1);
        if (!strcmp(k, "cport")) cc = atoi(v);
        else if (!strcmp(k, "sport")) snprintf(cs, sizeof cs, "%s", v);
        else if (!strcmp(k, "name")) snprintf(cn, sizeof cn, "%s", v);
    }
    if (in_port && !hit && cur + 1 == idx) hit = 1;
    free(buf);
    if (!hit) return 0;
    if (cport) *cport = cc;
    if (sport && scap) snprintf(sport, scap, "%s", cs);
    if (name && ncap) snprintf(name, ncap, "%s", cn);
    return 1;
}

int ok_okr_port_first(const char *path, int *cport, char *sport, size_t scap, char *name, size_t ncap)
{
    return ok_okr_port_at(path, 0, cport, sport, scap, name, ncap);
}

/* [port] 段总数，多配置建隧道时按它循环 */
int ok_okr_port_count(const char *path)
{
    if (!path || !path[0]) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int n = 0;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char *t = line;
        while (*t == ' ' || *t == '\t') t++;
        if (!strncmp(t, "[port]", 6) || !strncmp(t, "[template]", 10)) n++;
    }
    fclose(f);
    return n;
}

/* 按 cport 找该 [port] 段的 upnp 值 */
int ok_okr_port_upnp(const char *path, int cport, char *out, size_t cap)
{
    if (out && cap) out[0] = 0;
    if (!path || !out || !cap || cport <= 0) return 0;
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char *buf = NULL;
    size_t bcap = 0, len = 0;
    ssize_t r;
    do {
        if (len + 4096 > bcap) { bcap = bcap ? bcap * 2 : 8192; buf = realloc(buf, bcap); }
        r = fread(buf + len, 1, bcap - len, f);
        len += (size_t)r;
    } while (r > 0);
    fclose(f);
    if (!buf) return 0;
    buf = realloc(buf, len + 1); buf[len] = 0;

    int hit = 0, in_port = 0, cur_c = 0;
    char cur_up[16] = "";
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *t = trim(line);
        if (!*t || t[0] == '#' || t[0] == ';') continue;
        if (t[0] == '[') {
            if (in_port && cur_c == cport && cur_up[0]) { copy_field(out, cap, cur_up); hit = 1; break; }
            in_port = !strncmp(t, "[port]", 6) || !strncmp(t, "[template]", 10);
            cur_c = 0; cur_up[0] = 0;
            continue;
        }
        if (!in_port) continue;
        char *sep = strchr(t, '=');
        if (!sep) sep = strchr(t, ':');
        if (!sep) continue;
        *sep = 0;
        char *k = trim(t), *v = trim(sep + 1);
        if (!strcmp(k, "cport")) cur_c = atoi(v);
        else if (!strcmp(k, "upnp")) snprintf(cur_up, sizeof cur_up, "%s", v);
    }
    if (!hit && in_port && cur_c == cport && cur_up[0]) { copy_field(out, cap, cur_up); hit = 1; }
    free(buf);
    return hit;
}

/* 读 server 配置的 [server] 段；非 server 角色返回 -1 */
int ok_okr_server(const char *path, int *port, int *publish, char *upnp, size_t ucap)
{
    ok_seed_t s;
    if (!path || ok_parse_okr(path, &s) != 0) return -1;
    if (strcmp(s.role, "server")) return -1;
    if (port) *port = atoi(s.server_port);
    if (publish) *publish = s.server_publish[0] ? atoi(s.server_publish) : 0;
    if (upnp && ucap) snprintf(upnp, ucap, "%s", s.server_upnp);
    return 0;
}

/* 读 client 配置的 [proxy] 段；没有返回 0，有返回 1 */
int ok_okr_proxy(const char *path, char *bind, size_t bcap, int *port)
{
    ok_seed_t s;
    if (!path || ok_parse_okr(path, &s) != 0) return -1;
    if (strcmp(s.role, "client")) return -1;
    int p = atoi(s.proxy_port);
    if (p <= 0) return 0;
    if (bind && bcap) snprintf(bind, bcap, "%s", s.proxy_bind[0] ? s.proxy_bind : "127.0.0.1");
    if (port) *port = p;
    return 1;
}
