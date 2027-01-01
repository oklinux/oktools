/* 最小 bencode（BT/DHT 共用） */
#ifndef OK_BENCODE_H
#define OK_BENCODE_H
#include "ok.h"

typedef enum { N_INT, N_STR, N_LIST, N_DICT } ntype;
typedef struct node node;
struct node {
  ntype t;
  long long i;
  char *s;
  size_t slen;
  node **items;
  char **keys;
  size_t *klens;
  size_t n, cap;
  size_t raw_st, raw_en;
};

node *nnew(ntype t);
void nfree(node *v);
node *bdec(const char *p, const char *end, const char **out);
void benc(const node *v, strb *b);
node *ndget(const node *d, const char *key);
long long nint(const node *d, const char *key, long long def);
const char *nstr(const node *d, const char *key, size_t *len);
node *ndict_set_str(node *d, const char *key, const char *val, size_t len);
node *ndict_set_int(node *d, const char *key, long long v);
node *ndict_set(node *d, const char *key, node *child);
node *nlist_add(node *l, node *child);
#endif
