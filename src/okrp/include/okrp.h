#ifndef OKRP_H
#define OKRP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define OKRP_VERSION "0.9.41"
#define OKRP_KEYDIR_ENV "OKRP_KEY_DIR"
#define OKRP_DEFAULT_KEY "id_ed25519"
#define OKRP_SOCK_ENV "OKRP_CTL_SOCK"
#define OKRP_DEFAULT_SOCK "/tmp/okrpc.sock"

/* 协议帧类型（与 okrp_common.py 保持一致） */
enum {
    T_HELLO = 1, T_HELLO_ACK, T_OPEN, T_OPEN_OK, T_OPEN_FAIL,
    T_DATA, T_CLOSE, T_PING, T_PONG,
    T_ENC = 10, T_STREAM = 11, T_CHALLENGE = 12, T_AUTH = 13
};

/* UDP 包类型 */
enum { U_PUNCH = 1, U_DATA = 2, U_ACK = 3, U_FIN = 4 };

/* ---------------- util ---------------- */
void ok_log_open(const char *path);
void ok_log(const char *level, const char *fmt, ...);
size_t ok_b64_encode(const uint8_t *in, size_t n, char *out);
ssize_t ok_b64_decode(const char *in, size_t n, uint8_t *out);
void ok_hex(const uint8_t *in, size_t n, char *out);

int ok_jget(const char *json, const char *key, char *out, size_t cap);

int ok_random(void *buf, size_t n);

/* ---------------- crypto ---------------- */
/* 都有 in/out 均为 32 字节的固定尺寸 */
int ok_ed25519_pubkey(const uint8_t seed[32], uint8_t pub[32]);
int ok_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t n, uint8_t sig[64]);
int ok_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t n, const uint8_t sig[64]);
int ok_x25519(const uint8_t scalar[32], const uint8_t point[32], uint8_t out[32]);
int ok_x25519_keypair(uint8_t pub[32], uint8_t priv[32]);
int ok_hkdf_sha256(const uint8_t *ikm, size_t ikmlen,
                   const uint8_t *salt, size_t saltlen,
                   const uint8_t *info, size_t infolen,
                   uint8_t *out, size_t outlen);
int ok_chacha20(const uint8_t key[32], const uint8_t nonce[12],
                const uint8_t *in, uint8_t *out, size_t n);
int ok_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
                   uint8_t out[32]);
int ok_sha256(const uint8_t *in, size_t n, uint8_t out[32]);

/* ---------------- keys ---------------- */
typedef struct {
    uint8_t seed[32];
    uint8_t pub[32];
} ok_key_t;

/* 解析 openssh-ed25519 公钥文本，输出原始 32 字节 */
int ok_parse_pubkey(const char *text, size_t n, uint8_t pub[32]);
/* 解析未加密 openssh-key-v1 私钥文本 */
int ok_load_privkey(const char *path, ok_key_t *k);
int ok_write_privkey(const char *path, const uint8_t *seed, ok_key_t *out);
int ok_ensure_key(const char *path, ok_key_t *out);
/* 输出到缓冲区，返回写入长度 */
size_t ok_pub_to_ssh(const uint8_t pub[32], const char *comment, char *out, size_t cap);
void ok_fingerprint(const uint8_t pub[32], char *out, size_t cap);

/* ---------------- seed / okr ------------- */
typedef struct {
    char ver[8];           /* 只认 3 */
    char role[8];          /* client | server */
    char uid[64];          /* 公钥派生的稳定身份 */
    char iid[64];          /* 实例随机标识，进 tracker swarm */
    uint8_t server_pub[32];
    char fingerprint[64];
    char issued[32];
    char sig_b64[128];
    /* client 首段 [port]（后续段另行扫描） */
    char name[64], cport[16], sport[16];
    char link_name[64];
    char link_id[128];     /* 对端 iid（服务端寻址名） */
    char peers[8][64];     /* [link] peer：对端 uid，可多行 */
    int npeer;
    char lport[16];        /* [link] lport：客户端侧隧道监听口（非 cport） */
    char port_upnp[16];    /* [port] upnp：on/off 或外网端口，空=0 */
    char crypto[8];
    char mux[8];
    /* server 段 */
    char server_port[16];
    char server_publish[64];
    char server_upnp[16];
    /* proxy 段（仅 client） */
    char proxy_bind[64];
    char proxy_port[16];
    /* 全局 upnp 覆盖 */
    char upnp[8];
    char upnp_ext[16];
    char upnp_ttl[16];
    char upnp_client[46];
} ok_seed_t;

int ok_parse_seed(const char *text, ok_seed_t *s);
int ok_seed_check(const ok_seed_t *s);
int ok_verify_seed(const ok_seed_t *s);
int ok_seed_load(const char *path, ok_seed_t *s);
int ok_parse_okr(const char *path, ok_seed_t *s);
int ok_seed_issue(const ok_key_t *k, const ok_seed_t *tpl, char *out, size_t cap);
int ok_okr_port_upnp(const char *path, int cport, char *out, size_t cap);
int ok_okr_port_at(const char *path, int idx, int *cport, char *sport, size_t scap, char *name, size_t ncap);
int ok_okr_port_first(const char *path, int *cport, char *sport, size_t scap, char *name, size_t ncap);
int ok_okr_port_count(const char *path);
int ok_okr_server(const char *path, int *port, int *publish, char *upnp, size_t ucap);
int ok_okr_proxy(const char *path, char *bind, size_t bcap, int *port);

/* ---------------- udp ---------------- */
int ok_udp_bind(int port);
int ok_udp_stun(int fd, const char *server, int port, char *ip, size_t cap, uint16_t *outport);
int ok_udp_punch(int fd, const char *host, int port, int timeout_ms);
int ok_udp_punch_multi(int *fdp, const char *host, int port, int timeout_ms);
int ok_udp_punch_fd(int lport, const char *host, int port, int timeout_ms);
int ok_udp_send_frame(int fd, const char *host, int port, int type, uint32_t seq,
                      const uint8_t *data, size_t n);
ssize_t ok_udp_recv_frame(int fd, int timeout_ms, int *type, uint32_t *seq,
                          uint8_t *out, size_t cap);

/* ---------------- netif / ident ---------------- */
typedef struct {
    char name[32], addr[32], mask[32], net[32];
    int mtu, p2p, gnb;
} ok_if_t;

int ok_netif_list(ok_if_t *out, int max);
int ok_netif_public_ip(char *out, size_t cap);
int ok_netif_is_public_host(void);
/* 出口网卡：物理网卡优先、有公网地址的优先，ppp 只在地址确为公网时参选；
   结果缓存，可用环境变量 OKRP_IFACE 强制指定。返回 0 表示选到了。 */
int ok_netif_egress(char *name, size_t ncap, char *ip, size_t icap);
int ok_netif_egress_public(void);
/* 把 socket 铆到出口网卡：先 SO_BINDTOIFINDEX，再 SO_BINDTODEVICE。
   返回 1/2 表示用掉的第几种手段，0 表示没铆上（调用方应退到绑源地址）。 */
int ok_net_lock_fd(int fd);
/* <key_dir>/lan.list：内网地址列表，一行一条 网卡:地址，自动行带 #auto */
void ok_lanlist_setdir(const char *dir);
int ok_lanlist_sync(void);
int ok_lanlist_lines(char out[][64], int max);
int ok_lanlist_text(char *out, size_t cap);
int ok_local_dir(char *out, size_t cap);
int ok_netif_is_gnb_ip(const char *ip, const char *extra_csv, char *hit, size_t cap);
int ok_uid(char *out, size_t cap);
/* 由任意公钥算 uid（验对端身份用；ok_uid 是拿本机密钥算） */
int ok_uid_from_pub(const uint8_t pub[32], char *out, size_t cap);
int ok_iid(char *out, size_t cap);
int ok_iid_regen(char *out, size_t cap);
int ok_ident_mac(const char *name, char *out, size_t cap);
int ok_ident_default_iface(char *out, size_t cap);
int ok_ident_primary_iface(char *out, size_t cap);
int ok_ident_mac_id(char *out, size_t cap);
/* 指定 MAC 与盐（盐=私钥种子）算 ID，13 字符小写 base32 */
int ok_ident_mac_id_ex(const char *mac, const uint8_t *salt, size_t saltlen,
                       char *out, size_t cap);

/* ---------------- upnp（IGD 端口映射，对应 okgnb 的 upnp） ---------------- */
int ok_upnp_discover(char *loc, size_t cap, int timeout_ms);
int ok_upnp_have(void);
void ok_upnp_last_err(char *out, size_t cap);
int ok_pub_ip_lookup(char *out, size_t cap);
int ok_upnp_map(int ext_port, int in_port, const char *proto, int ttl,
                const char *client_ip, char *desc, size_t cap);
int ok_upnp_unmap(int ext_port, const char *proto);
int ok_upnp_ext_ip(char *ip, size_t cap);
int ok_upnp_port(int *ext, int *in, char *proto, size_t cap);
void ok_upnp_stat(char *desc, size_t cap);

/* ---------------- tracker ---------------- */
typedef struct { char ip[46]; uint16_t port; } ok_peer_t;
int ok_tracker_announce(const char *host, int port, const uint8_t info_hash[20],
                        int my_port, int timeout_ms, ok_peer_t *out, int max,
                        const char *my_ip);
int ok_tracker_hash(const char *swarm, uint8_t out[20]);
/* 组播发现（多客户端，同一网段） */
int ok_mdisc_scan(int lport, int timeout_ms, ok_peer_t *out, int max);
/* 内置五个公共 UDP tracker（与 okrp_tracker.py 的 TRACKERS 一致） */
int ok_tracker_count(void);
const char *ok_tracker_default(int i, int *port);
int ok_tracker_any(const uint8_t info_hash[20], int my_port, int timeout_ms,
                   ok_peer_t *out, int max, char *used, size_t used_cap);
int ok_sha1(const uint8_t *in, size_t n, uint8_t out[20]);

/* ---------------- dht ---------------- */
int ok_dht_open(int port, const char *bind);
void ok_dht_close(void);
int ok_dht_active(void);
void ok_dht_stat(char *idhex, size_t idcap, char *addr, size_t acap, int *port, int *nodes, int *store_n);
int ok_dht_ping(const char *host, int port, char *out_id, size_t cap);
int ok_dht_observe(const char *host, int port, char *out_host, size_t cap, int *out_port);
int ok_dht_find_node(const char *host, int port, const char *target_hex, int *found);
int ok_dht_peers_dump(char *out, size_t cap);
int ok_dht_bootstrap(const char *host, int port, int *ok_count);
int ok_dht_publish(const char *dev, char **addrs, int naddr, int port, int ttl, int *stored, int *failed);
int ok_dht_lookup(const char *dev, char *out, size_t cap);
int ok_dht_fetch_lan(const char *dev, char out[][64], int max, int *port);
int ok_dht_signal_announce(const char *target, const char *dev, const char *host, int port, int *sent);
int ok_dht_signal_announce_peer(const char *target, const char *dev, const char *host, int port, const char *peer_host, int peer_port, int *sent);
int ok_dht_signal_fetch(const char *target, char *out, size_t cap);
int ok_dht_attach(const char *dev, const char *host, int port, const char *peer_host, int peer_port);
int ok_dht_xfer(const char *from_dev, const char *to_dev, const uint8_t *payload, size_t n, int seq, const char *peer_host, int peer_port);
int ok_dht_inbox_pop(const char *dev, uint8_t **payload, size_t *n, int *seq);
int ok_dht_save_state(void);
int ok_dht_load_state(int *loaded);

/* ---------------- server（服务端口转发） ---------------- */
int ok_srv_start(int lport, const char *bindip);
void ok_srv_stop(void);
int ok_srv_active(void);
int ok_srv_lport(void);
void ok_srv_lan_ip(char *out, size_t cap);
void ok_srv_track(const char *iid);
void ok_srv_stat(int *port, int *conns, int64_t *bytes, int *streams);

/* ---------------- client（本地端口 → T_STREAM 多流转发） ----------------
   cport = 接用户 TCP 的本地入口；tlport = 接对端隧道连接的监听口（[link] lport）。
   active = 1 时按候选主动发起隧道；=0 只监听，等对端连入（公网侧）。 */
int ok_cli_start(const char *host, int sport, const char *link_name, int cport,
                 int tlport, const char *bhost, int bport, const char *expect_fp, int active);
int ok_cli_tlport(void);
void ok_cli_stop(void);
int ok_cli_active(void);
void ok_cli_stat(int *lport, int *conns, int64_t *bytes, int *connected, int *enc, int *mux);

/* ---------------- tcpstun（仅保留 TCP STUN 公网地址发现，不含打洞） ---------------- */
int ok_tstun_discover(int lport, const char *servers_csv, int timeout_ms,
                      char *out_ip, size_t icap, int *out_port);

/* ---------------- btdht（公共 BitTorrent DHT 名字层） ---------------- */
int ok_bt_open(int port, char *outid, size_t idcap, int *outport);
void ok_bt_close(void);
int ok_bt_active(void);
void ok_bt_stat(char *out, size_t cap, int *nodes, int *peers);
int ok_bt_bootstrap(const char *seeds_csv, int *ok_nodes);
int ok_bt_getpeers(const uint8_t ih[20], int timeout_s, char *out, size_t cap, int *nfound);
int ok_bt_announce(const uint8_t ih[20], int port, int *ok_cnt);
int ok_bt_name_ih(const char *name, const char *salt, uint8_t out[20]);
int ok_bt_publish(const char *name, int port, int timeout_s, const char *seeds, int *ok_cnt, int *tok_cnt);
int ok_bt_resolve(const char *name, int timeout_s, const char *seeds, char *out, size_t cap);

/* ---------------- small（DHT 小流量通道） ---------------- */
int ok_small_open(const char *peer_dev, const char *dev, const char *bhost, int bport,
                  int mtu, int rate, int idle_s, int window);
int ok_small_attach(const char *peer_host, int peer_port);
int ok_small_send(const uint8_t *d, size_t n);
ssize_t ok_small_recv(int timeout_ms, uint8_t *out, size_t cap);
void ok_small_close(void);
int ok_small_active(void);
void ok_small_stat(int64_t *sent, int64_t *got, int *in_flight, int *seq, int *expect,
                   int *closed, char *err, size_t cap);

/* ---------------- holepunch（TCP 打洞真实链路验证） ---------------- */
int ok_hp_relay_start(int port, int probe_port);
void ok_hp_relay_stop(void);
int ok_hp_relay_stat(char *last_log, size_t cap);
int ok_hp_peer_start(const char *id, const char *rh, int rport, const char *ph, int pport, int lport);
int ok_hp_peer_state(char *out, size_t cap);

/* ---------------- symnat（用户态 NAT 打洞验证） ---------------- */
int ok_symnat_run(int rounds, const char *mode, char *out, size_t cap);

/* ---------------- httpproxy ---------------- */
int ok_proxy_start(int port, const char *bindip);
void ok_proxy_stop(void);
void ok_proxy_stat(int *port, int *conns, int64_t *bytes);

/* ---------------- vhost ---------------- */
typedef struct { char name[96]; int lport; } ok_vhost_rule;

int ok_vhost_sni(const uint8_t *head, size_t n, char *out, size_t cap);
int ok_vhost_http_host(const uint8_t *head, size_t n, char *out, size_t cap);
int ok_vhost_peek(int fd, char *host, size_t hcap, uint8_t *head, size_t headcap,
                  size_t *headlen, int timeout_ms);
int ok_vhost_parse(const char *text, int default_lport, ok_vhost_rule *out, int max);
int ok_vhost_match(const char *host, const ok_vhost_rule *r, int n);

/* ---------------- udp stream（可靠流） ---------------- */
int ok_us_open(int fd, const char *host, int port);
int ok_us_active(void);
int ok_us_send(const uint8_t *d, size_t n);
ssize_t ok_us_recv(int timeout_ms, uint8_t *out, size_t cap);
void ok_us_close(void);
void ok_us_stat(int64_t *bin, int64_t *bout, int *base, int *expect, int *closed, char *err, size_t cap);

/* ---------------- link（帧 + 加密会话） ---------------- */
#include <pthread.h>
typedef struct {
    int fd;
    int encrypted;
    int udp;             /* 1 = 帧走 udpstream 的可靠流（外层 UDP、内层 TCP 转发） */
    uint8_t send_key[32], send_mac[32], recv_key[32], recv_mac[32];
    uint64_t s_seq, r_seq;
    pthread_mutex_t wlock;
    char peer_uid[64];   /* 接受方握手时从对端公钥算出的 uid */
} ok_link_t;

int ok_frame_send(int fd, int type, const void *p, size_t n);
ssize_t ok_frame_recv(int fd, int *type, uint8_t *buf, size_t cap);
int ok_link_init(ok_link_t *l, int fd);
int ok_link_use_udp(ok_link_t *l);
int ok_link_send(ok_link_t *l, int type, const void *p, size_t n);
ssize_t ok_link_recv(ok_link_t *l, int *type, uint8_t *buf, size_t cap);
void ok_link_close(ok_link_t *l);
int ok_link_client_handshake(ok_link_t *l, const ok_key_t *me, const char *link_name,
                            const char *expect_fp, char *peer_fp, size_t fpcap,
                            int *out_crypto, int *out_mux);
/* 接受方握手（HELLO → HELLO_ACK），peer_fp 返回发起方公钥指纹，由调用方比对 uid */
int ok_link_server_handshake(ok_link_t *l, char *peer_fp, size_t fpcap,
                            int *out_crypto, int *out_mux);
const ok_key_t *ok_ctl_key(void);
const char *ok_ctl_keydir(void);

/* ---------------- mux（隧道与多路流） ---------------- */
int ok_mux_connect_udp(int fd, const char *host, int port, const char *expect_fp,
                      char *fp, size_t cap, int *crypto, int *mux);
int ok_mux_connect(const char *host, int port, const char *expect_fp,
                   char *fp, size_t cap, int *crypto, int *mux);
/* 接受方入口：服务端主动连过来时，本端在这条 fd 上做接受握手并接管为隧道 */
int ok_mux_accept_tcp(int fd, const char *peer, char *fp, size_t cap, int *crypto, int *mux);
int ok_mux_accept_udp(int fd, const char *peer, char *fp, size_t cap, int *crypto, int *mux);
/* 连接后身份认证：服务端主动连客户端时用（客户端已由 sshkey 验过服务端，不需要） */
void ok_mux_auth_ids(const char *ids_csv);
void ok_mux_auth_need(int on);
void ok_mux_expect_peers(const char *ids_csv);
int  ok_mux_auth_state(void);
int  ok_mux_auth_begin(void);
void ok_mux_disconnect(void);
void ok_mux_reap(void);
int ok_mux_tunnel_open(int lport, int timeout_ms);
int ok_mux_tunnel_send(const uint8_t *d, size_t n);
ssize_t ok_mux_tunnel_recv(int timeout_ms, uint8_t *out, size_t cap);
int ok_mux_tunnel_close(void);
int ok_mux_stream_open(int sid, int lport);
int ok_mux_stream_open_host(int sid, const char *host, int lport);
int ok_mux_stream_state(int sid);
int ok_mux_stream_send(int sid, const uint8_t *d, size_t n);
ssize_t ok_mux_stream_recv(int sid, int timeout_ms, uint8_t *out, size_t cap);
int ok_mux_stream_close(int sid);
void ok_mux_status(int *connected, int *encrypted, int *mux_ok, int *single_state, char *err, size_t cap);
int ok_mux_ping(void);
long ok_mux_last_rx(void);

/* 带配置启动时按 role=server 的配置直接起监听，返回端口；没有则 -1 */
int ok_okr_auto_server(void);

/* ---------------- control ---------------- */
/* daemon_opts_t 定义在下面，这里提前前置声明 */
struct daemon_opts;

/* ---------------- daemon ---------------- */
typedef struct daemon_opts {
    const char *key_dir;
    const char *sock;
    const char *log_file;
    const char *okr;              /* 第一个 --okr，兼容旧字段 */
    const char *okr_list[16];     /* 全部 --okr 与 --okr-dir 扫到的文件 */
    int n_okr;
    const char *okr_dir;
    const char *seed;
    int foreground;
} daemon_opts_t;

/* 主入口：守护主体与 C 版命令行前端 */
int ok_daemon_main(int argc, char **argv);
int ok_cli_main(int argc, char **argv);

/* 控制面：设置运行参数与已加载的密钥，然后进入单线程 serve 循环 */
void ok_ctl_set_opts(const daemon_opts_t *o, const ok_key_t *k);
int ok_ctl_serve(int listen_fd);   /* 每连接一次请求应答；shutdown 返回 0 */

#endif
