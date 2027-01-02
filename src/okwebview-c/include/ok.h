/* okwebview/okget C 实现公共头：工具、HTTP、页面解析、下载引擎 */
#ifndef OK_H
#define OK_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define OKWEBVIEW_VERSION "0.5.1"
#define OKGET_VERSION      "0.5.1"

/* ---------------- 基础工具 ---------------- */
typedef struct { char *p; size_t len, cap; } strb;

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t m);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

void strb_init(strb *b);
void strb_free(strb *b);
void strb_add(strb *b, const void *data, size_t n);
void strb_adds(strb *b, const char *s);
void strb_addc(strb *b, char c);
void strb_printf(strb *b, const char *fmt, ...);
char *strb_take(strb *b);
const char *strb_str(strb *b);

extern int g_verbose;
void logmsg(const char *fmt, ...);
void vlog(const char *fmt, ...);

uint32_t rand32(void);
void rand_bytes(unsigned char *p, size_t n);
int set_nonblock(int fd);
int mkdir_p(const char *path);

double now_mono(void);
void sleep_ms(int ms);
char *human_size(long long n);

void sha1_buf(const void *data, size_t n, unsigned char out[20]);
void md4_buf(const void *data, size_t n, unsigned char out[16]);
void hex_encode(const unsigned char *in, size_t n, char *out);   /* out 需 2n+1 */
int hex_decode(const char *in, unsigned char *out, size_t maxn);

char *base64_encode(const void *data, size_t n);
int base64_decode(const char *in, unsigned char *out, size_t maxn);

/* ---------------- URL ---------------- */
typedef struct {
  char scheme[16];
  char host[256];
  int port;
  char path[2048];    /* 含 query */
  char user[128];
  char pass[128];
} ok_url;

int url_parse(const char *url, ok_url *out);
void url_encode_component(const char *in, strb *out);
void url_encode_binary(const char *data, size_t n, strb *out);
void url_decode_into(const char *in, strb *out);
char *url_resolve(const char *base, const char *href);
/* eD2K 文件主 hash（分片 MD4 再 MD4）；返回 0 成功 */
int ed2k_hash_path(const char *path, unsigned char out[16], uint64_t *size_out);

/* ---------------- HTTP ---------------- */
typedef struct {
  int status;
  strb headers;      /* 原始应答头 */
  strb body;
  char *cookie;      /* 应答里的 Set-Cookie 拼接（newline 分隔），可空 */
} http_resp;

typedef struct {
  const char *auth;    /* user:pass，可空 */
  int insecure;        /* 跳过证书校验 */
  const char *cookie;  /* 请求带的 Cookie 头，可空 */
  int timeout_ms;
  int follow_redirects;
} http_opts;

void http_resp_free(http_resp *r);
int http_request(const char *url, const char *method,
                 const void *body, size_t body_len, const char *content_type,
                 const http_opts *o, http_resp *out);
/* 打开一个流式连接（用于分段下载），成功返回 fd>=0，并给出状态码与内容长度 */
typedef struct {
  int fd;
  int tls;
  void *ssl_holder;      /* OpenSSL SSL*（可用时） */
  int status;
  long long length;      /* Content-Length，未知为 -1 */
  int ranges;            /* 是否支持 Range */
  char etag[128];
  int chunked;           /* Transfer-Encoding: chunked */
  long long chunk_left;  /* 当前 chunk 剩余字节 */
  int chunk_done;        /* 末块（0 长度）已到 */
  int chunk_crlf;        /* 下一轮先吞掉 chunk 数据后的 CRLF */
  strb prefix;           /* 已读出的应答体（TLS/缓冲需要） */
} http_conn;

int http_conn_open(const char *url, long long range_from, long long range_to,
                   const http_opts *o, http_conn *c);
long long http_conn_read(http_conn *c, void *buf, size_t n);
void http_conn_close(http_conn *c);

/* ---------------- 下载（okget 引擎） ---------------- */
typedef struct {
  const char *url;
  const char *output;    /* 为空则按 URL 推断 */
  const char *auth;
  int threads;
  int retries;
  int resume;
  int insecure;
  const char *bind_iface;
  const char *stun_server;
  int no_punch;
  int no_dht;
  int no_utp;
  int allow_tcp;
  int use_utp;
  int bt_pieces;
  const char *bt_peer;
  const char *ed2k_peer;
  const char *ed2k_servers;
  const char *okudp_bind;
  const char *okudp_rv;
  const char *okudp_trackers;
  const char *okudp_source;
  int no_okudp_punch;
  int via_okudp;
  int no_kad;
  int bt_seed;
  const char *ed2k_share_dir;
  int ed2k_share_port;
} dl_opts;

int dl_run(const dl_opts *o);              /* 自动分派 */
int dl_http_run(const dl_opts *o);         /* HTTP(S) 分段多线程 */

/* 各协议引擎（okget 内部，后续逐步补齐） */
int okget_ed2k(const dl_opts *o);
int okget_bt(const dl_opts *o);
int okget_okudp(const dl_opts *o);
extern int g_okufd;   /* 已打通的 okudp socket，数据面复用，保证 NAT 映射不变 */

int is_ed2k(const char *t);
int is_torrent(const char *t);
int is_okudp(const char *t);

/* ---------------- 页面解析 ---------------- */
typedef struct { char name[64]; char value[512]; char type[32]; } form_field;
typedef struct {
  char action[1024];
  char method[16];
  form_field *fields;
  size_t nfields;
} html_form;
typedef struct { char href[1024]; char text[256]; } html_link;

typedef struct {
  char *title;
  char *text;        /* 纯文本 */
  html_link *links;
  size_t nlinks;
  html_form *forms;
  size_t nforms;
} html_doc;

void html_doc_free(html_doc *d);
int html_parse(const char *html, html_doc *d);

/* ---------------- Cookie ---------------- */
typedef struct { char host[256]; char name[128]; char value[512]; } cookie_ent;
typedef struct { cookie_ent *v; size_t n, cap; } cookie_jar;

void cj_load(cookie_jar *j, const char *path);
void cj_save(const cookie_jar *j, const char *path);
const char *cj_header(cookie_jar *j, const char *url, strb *out);
void cj_update(cookie_jar *j, const char *url, const char *set_cookie);

#endif
