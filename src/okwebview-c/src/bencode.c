/* 最小 bencode（BT/DHT 共用） */
#include "okbencode.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>


node *nnew(ntype t) {
  node *v = xcalloc(1, sizeof(node));
  v->t = t;
  return v;
}

void nfree(node *v) {
  if (!v) return;
  for (size_t i = 0; i < v->n; i++) {
    if (v->keys) free(v->keys[i]);
    nfree(v->items[i]);
  }
  free(v->items);
  free(v->keys);
  free(v->klens);
  free(v->s);
  free(v);
}

static void npush(node *v, char *key, size_t klen, node *child) {
  if (v->n == v->cap) {
    size_t cap = v->cap ? v->cap * 2 : 8;
    v->items = xrealloc(v->items, cap * sizeof(node *));
    if (v->t == N_DICT) {
      v->keys = xrealloc(v->keys, cap * sizeof(char *));
      v->klens = xrealloc(v->klens, cap * sizeof(size_t));
    }
    v->cap = cap;
  }
  if (v->t == N_DICT) {
    v->keys[v->n] = key;
    v->klens[v->n] = klen;
  } else if (key) free(key);
  v->items[v->n++] = child;
}

node *bdec(const char *p, const char *end, const char **out) {
  if (p >= end) return NULL;
  if (*p == 'i') {
    const char *q = p + 1;
    long long v = 0;
    int neg = 0;
    if (q < end && *q == '-') { neg = 1; q++; }
    while (q < end && isdigit((unsigned char)*q)) { v = v * 10 + (*q - '0'); q++; }
    if (q >= end || *q != 'e') return NULL;
    node *n = nnew(N_INT);
    n->i = neg ? -v : v;
    n->raw_st = (size_t)(p - (end - 0));
    *out = q + 1;
    return n;
  }
  if (*p == 'l') {
    node *n = nnew(N_LIST);
    const char *q = p + 1;
    while (q < end && *q != 'e') {
      const char *nx = NULL;
      node *c = bdec(q, end, &nx);
      if (!c) { nfree(n); return NULL; }
      npush(n, NULL, 0, c);
      q = nx;
    }
    if (q >= end) { nfree(n); return NULL; }
    *out = q + 1;
    return n;
  }
  if (*p == 'd') {
    node *n = nnew(N_DICT);
    const char *q = p + 1;
    while (q < end && *q != 'e') {
      const char *nx = NULL;
      node *k = bdec(q, end, &nx);
      if (!k || k->t != N_STR) { nfree(n); nfree(k); return NULL; }
      node *v = bdec(nx, end, &q);
      if (!v) { nfree(n); nfree(k); return NULL; }
      char *kb = xmalloc(k->slen + 1);
      memcpy(kb, k->s, k->slen);
      kb[k->slen] = 0;
      size_t klen = k->slen;
      nfree(k);
      npush(n, kb, klen, v);
    }
    if (q >= end) { nfree(n); return NULL; }
    *out = q + 1;
    return n;
  }
  if (isdigit((unsigned char)*p)) {
    long long len = 0;
    const char *q = p;
    while (q < end && isdigit((unsigned char)*q)) { len = len * 10 + (*q - '0'); q++; }
    if (q >= end || *q != ':') return NULL;
    q++;
    if (len < 0 || q + len > end) return NULL;
    node *n = nnew(N_STR);
    n->s = xmalloc((size_t)len + 1);
    memcpy(n->s, q, (size_t)len);
    n->s[len] = 0;
    n->slen = (size_t)len;
    *out = q + len;
    return n;
  }
  return NULL;
}

node *ndget(const node *d, const char *key) {
  if (!d || d->t != N_DICT) return NULL;
  size_t kl = strlen(key);
  for (size_t i = 0; i < d->n; i++)
    if (d->klens[i] == kl && !memcmp(d->keys[i], key, kl)) return d->items[i];
  return NULL;
}

long long nint(const node *d, const char *key, long long def) {
  node *v = ndget(d, key);
  return (v && v->t == N_INT) ? v->i : def;
}

const char *nstr(const node *d, const char *key, size_t *len) {
  node *v = ndget(d, key);
  if (!v || v->t != N_STR) return NULL;
  if (len) *len = v->slen;
  return v->s;
}

void benc(const node *v, strb *b) {
  switch (v->t) {
    case N_INT: strb_printf(b, "i%llde", v->i); break;
    case N_STR: strb_printf(b, "%zu:", v->slen); strb_add(b, v->s, v->slen); break;
    case N_LIST:
      strb_addc(b, 'l');
      for (size_t i = 0; i < v->n; i++) benc(v->items[i], b);
      strb_addc(b, 'e');
      break;
    case N_DICT:
      strb_addc(b, 'd');
      for (size_t i = 0; i < v->n; i++) {
        strb_printf(b, "%zu:", v->klens[i]);
        strb_add(b, v->keys[i], v->klens[i]);
        benc(v->items[i], b);
      }
      strb_addc(b, 'e');
      break;
  }
}


node *ndict_set_str(node *d, const char *key, const char *val, size_t len) {
  node *v = nnew(N_STR);
  v->s = xmalloc(len + 1);
  memcpy(v->s, val, len);
  v->s[len] = 0;
  v->slen = len;
  return ndict_set(d, key, v);
}

node *ndict_set_int(node *d, const char *key, long long n) {
  node *v = nnew(N_INT);
  v->i = n;
  return ndict_set(d, key, v);
}

node *ndict_set(node *d, const char *key, node *child) {
  char *kb = xstrdup(key);
  npush(d, kb, strlen(key), child);
  return child;
}

node *nlist_add(node *l, node *child) {
  npush(l, NULL, 0, child);
  return child;
}
