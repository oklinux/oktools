/* okget 各协议引擎公共声明 */
#ifndef OK_PROTO_H
#define OK_PROTO_H

#include "ok.h"

typedef struct { char ip[64]; int port; } bt_peer;

/* ---- LSD（BEP14 本地对等发现） ---- */
typedef struct lsd_sock lsd_sock;
lsd_sock *lsd_start(const unsigned char infohash[20], int port, int verbose);
void lsd_announce(lsd_sock *l);
size_t lsd_collect(lsd_sock *l, bt_peer *out, size_t max);
void lsd_stop(lsd_sock *l);

/* ---- DHT（BEP5 客户端） ---- */
typedef struct dht_cli dht_cli;
dht_cli *dht_start(const unsigned char infohash[20], int port, int verbose);
size_t dht_find_peers(dht_cli *d, bt_peer *out, size_t max, int timeout_ms);
void dht_announce_peer(dht_cli *d, int port);
void dht_stop(dht_cli *d);

/* ---- 传输抽象：TCP 或 uTP ---- */
typedef struct bts bts;
bts *bts_tcp(const char *ip, int port, int timeout_ms);
bts *bts_utp(const char *ip, int port, const unsigned char infohash[20], int timeout_ms);
int bts_write(bts *s, const void *data, size_t n);
int bts_read(bts *s, void *data, size_t n);
int bts_readable(bts *s, int timeout_ms);
void bts_close(bts *s);

/* ---- eD2K 共享服务（--ed2k-share-dir） ---- */
int okget_ed2k_share(const char *dir, int port, int verbose);

#endif
