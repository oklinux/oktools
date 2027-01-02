/* okshareserver C 实现 — 公共头
 *
 * 纯 C99 + POSIX，无外部依赖；线程用 pthread。
 * 对位实现 Python 版 okshareserver 0.1.23 的全部能力：
 *   CLI: version / serve / rendezvous / gen-torrent / gen-ed2k / list / status
 *   协议: BT（TCP + μTP + DHT + LSD + tracker）、eD2K（TCP + KAD）、OKUDP（打洞 + 中继）
 */
#ifndef OKSS_H
#define OKSS_H

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>

#define OKSS_VERSION "0.1.29"

/* ---------------- 基础工具 ---------------- */

typedef struct {
  char *p;
  size_t len, cap;
} buf_t;

void buf_init(buf_t *b);
void buf_free(buf_t *b);
void buf_reserve(buf_t *b, size_t extra);
void buf_add(buf_t *b, const void *data, size_t n);
void buf_addstr(buf_t *b, const char *s);
void buf_addf(buf_t *b, const char *fmt, ...);
void buf_addc(buf_t *b, char c);
void buf_reset(buf_t *b);
/* 取出内容并 NUL 结尾（返回内部指针，不转移所有权） */
const char *buf_cstr(buf_t *b);

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

void logmsg(const char *fmt, ...);
void logerr(const char *fmt, ...);
extern int g_verbose;
#define vlog(...) do { if (g_verbose) logmsg(__VA_ARGS__); } while (0)

void hex_encode(const uint8_t *in, size_t n, char *out); /* out 需 2n+1 */
int hex_decode(const char *in, uint8_t *out, size_t outcap);

double now_mono(void);
void sleep_ms(int ms);
uint32_t rand32(void);
void rand_bytes(uint8_t *p, size_t n);
void random_id20(uint8_t out[20]);

/* 文件/目录 */
int read_file(const char *path, buf_t *out);
int write_file(const char *path, const void *data, size_t n);
int file_size(const char *path, uint64_t *out);
int is_dir(const char *path);
int is_file(const char *path);
char *path_join(const char *a, const char *b);
const char *path_base(const char *path);

/* URL 编码（quote，safe 为空集），返回新分配字符串 */
char *url_quote(const char *s);
char *url_unescape(const char *s);

/* ---------------- 哈希 ---------------- */

typedef struct {
  uint32_t h[5];
  uint64_t total;
  uint8_t blk[64];
  size_t blklen;
} sha1_ctx;

void sha1_init(sha1_ctx *c);
void sha1_update(sha1_ctx *c, const void *data, size_t n);
void sha1_final(sha1_ctx *c, uint8_t out[20]);
void sha1_buf(const void *data, size_t n, uint8_t out[20]);

typedef struct {
  uint32_t h[4];
  uint64_t total;
  uint8_t blk[64];
  size_t blklen;
} md4_ctx;

void md4_init(md4_ctx *c);
void md4_update(md4_ctx *c, const void *data, size_t n);
void md4_final(md4_ctx *c, uint8_t out[16]);
void md4_buf(const void *data, size_t n, uint8_t out[16]);

void rc4_crypt(const uint8_t *key, size_t klen, uint8_t *data, size_t n);
void md5_buf(const void *data, size_t n, uint8_t out[16]);

/* ---------------- bencode ---------------- */

typedef enum {
  B_INT = 1, B_STR, B_LIST, B_DICT
} btype;

typedef struct bval bval;
struct bval {
  btype t;
  long long i;          /* B_INT */
  buf_t s;              /* B_STR 原始字节 */
  bval **items;         /* B_LIST 元素 / B_DICT 值 */
  buf_t *keys;          /* B_DICT 键（长度与 items 对应） */
  size_t n, cap;
};
bval *bval_new(btype t);
void bval_free(bval *v);
/* 解析，成功返回根节点，*used 为消耗字节数 */
bval *bdecode(const uint8_t *data, size_t len, size_t *used, char *err, size_t errlen);
/* 编码写入 b */
void bencode(const bval *v, buf_t *b);
bval *bval_dict_get(const bval *d, const char *key);
const char *bval_str(const bval *v, size_t *len);
long long bval_int(const bval *v, int *ok);
bval *bval_dict_set(bval *d, const char *key, bval *v); /* 取其所有权 */
bval *bval_list_add(bval *l, bval *v);
bval *bval_str_new(const void *data, size_t n);
bval *bval_int_new(long long i);

/* ---------------- 种子 ---------------- */

#define BT_PIECE_LEN (256 * 1024)

typedef struct {
  char *path;      /* 绝对路径 */
  char *rel;       /* 相对共享根，'/' 分隔 */
  uint64_t size;
} share_file;

typedef struct {
  share_file *v;
  size_t n, cap;
} file_list;

void file_list_free(file_list *fl);
int collect_files(const char *root, file_list *out);

/* 返回 0 成功；meta 由调用者 bval_free */
int gen_torrent(const char *source, const char *announce, int piece_len,
                const char *out_dir, char **out_path, bval **out_meta);
char *magnet_link(const bval *meta);

/* eD2K */
int ed2k_hash_file(const char *path, char hash_hex[33], uint64_t *size);
/* 同上，另出分片 MD4 哈希（每片 9728000 字节；parts_out 由调用者 free） */
int ed2k_hash_file_parts(const char *path, uint8_t hash[16], uint64_t *size,
                         uint8_t **parts_out, size_t *nparts_out);
char *ed2k_link(const char *path);

/* ---------------- 网络小工具 ---------------- */

int set_nonblock(int fd);
int set_reuse(int fd);
int tcp_listen(const char *bind_ip, int port, int backlog);
int udp_bind(const char *bind_ip, int port);
/* 解 host:port，失败返回 -1 */
int parse_hostport(const char *s, char *host, size_t hostlen, int *port);
/* 本地绑定网卡名 → 源 IP */
char *iface_ipv4(const char *iface);


/* ---------------- 引擎接口（bt.c / ed2k.c / kad.c / okudp.c 实现） ---------------- */

typedef struct bt_seeder bt_seeder;
bt_seeder *bt_seeder_open(const char *torrent_path, const char *share_dir,
                          int port, int use_dht, int use_utp,
                          const char *announce, const char *iface,
                          const char *stun, int punch, int verbose);
int bt_seeder_start(bt_seeder *s);
void bt_seeder_reannounce(bt_seeder *s);
void bt_seeder_close(bt_seeder *s);
const char *bt_seeder_name(bt_seeder *s);
const uint8_t *bt_seeder_infohash(bt_seeder *s);
void *bt_seeder_dht(bt_seeder *s);
/* 做种文件列表（rel 为相对共享根路径），供 OKUDP 别名映射 */
typedef struct { const char *rel; const char *path; uint64_t size; } bt_disk_file;
size_t bt_seeder_file_count(bt_seeder *s);
int bt_seeder_file_at(bt_seeder *s, size_t i, bt_disk_file *out);

typedef struct ed2k_pub ed2k_pub;
/* 启动 eD2K TCP 共享服务 + KAD 发布；返回 NULL 表示未启用 */
ed2k_pub *ed2k_pub_start(const char *share_dir, int tcp_port, int kad_port,
                         int use_kad, int verbose);
void ed2k_pub_refresh(ed2k_pub *p);      /* 重新扫描共享目录 */
void ed2k_pub_republish(ed2k_pub *p);    /* 重宣告 */
void ed2k_pub_close(ed2k_pub *p);
int ed2k_pub_file_count(ed2k_pub *p);
void *ed2k_pub_kad(ed2k_pub *p);
int ed2k_pub_file_at(ed2k_pub *p, size_t i, uint8_t hash[16], uint64_t *size);

typedef struct okudp_share okudp_share;
okudp_share *okudp_share_start(const char *share_dir, int port,
                               const char *rendezvous, const char *trackers,
                               int punch, int verbose);
void okudp_share_close(okudp_share *s);
void okudp_share_refresh(okudp_share *s);
int okudp_share_tracker_peers(okudp_share *s);
int okudp_share_is_direct(okudp_share *s);
void okudp_share_add_target(okudp_share *s, unsigned ip_host, unsigned short port, int pri);

int okudp_share_file_count(okudp_share *s);
/* BT 文件走 OKUDP 的别名键：sha1("okudp-bt/1:"+infohash+0+rel)[:16] */
void okudp_share_add_bt_alias(okudp_share *s, const uint8_t infohash[20], const char *rel,
                              const char *path, uint64_t size);

typedef struct okudp_rv okudp_rv;
okudp_rv *okudp_rv_start(int port, int ttl, int verbose);
int okudp_rv_serve(okudp_rv *rv);   /* 阻塞服务，返回 0 */
void okudp_rv_close(okudp_rv *rv);


/* DHT（dht.c） */
void *dht_node_start(const uint8_t infohash[20], int port, int verbose);
void dht_seeder_announce(void *handle);
size_t dht_get_peers(void *handle, const uint8_t ih[20], char *out, size_t outlen);
size_t dht_get_wanters(void *handle, const uint8_t ih[20], char *out, size_t outlen);
void dht_node_stop(void *handle);

/* KAD（kad.c） */
void *kad_node_start(int port, int verbose);
void kad_announce_self(void *handle);
void kad_publish_all(void *handle);
void kad_add_file(void *handle, const uint8_t hash[16], uint64_t size, const char *name);
size_t kad_get_wanters(void *handle, const uint8_t hash[16], char *out, size_t outlen);
size_t kad_search_sources(void *handle, const uint8_t hash[16], uint64_t size,
                          int timeout_ms, char *out, size_t outlen);
void kad_node_stop(void *handle);

/* uTP（utp.c）：可靠字节流，BT 会话直接跑在其上 */
typedef struct utp_conn utp_conn;
typedef struct utp_server utp_server;
typedef void (*utp_conn_cb)(utp_conn *c, void *ctx);
utp_server *utp_server_start(int port, int verbose, utp_conn_cb cb, void *ctx,
                             const uint8_t infohash[20]);
void utp_server_stop(utp_server *u);
utp_conn *utp_conn_ref(utp_conn *c);
void utp_conn_unref(utp_conn *c);
/* 读至多 n 字节；timeout_ms<=0 用默认 20s。返回实际字节数，0 为超时/关闭 */
ssize_t utp_conn_read(utp_conn *c, void *buf, size_t n, int timeout_ms);
ssize_t utp_conn_write(utp_conn *c, const void *buf, size_t n);
void utp_conn_close(utp_conn *c);
int utp_conn_peer(utp_conn *c, char *ip, size_t iplen, int *port);

void rv_struct_probe(void);
#endif /* OKSS_H */
