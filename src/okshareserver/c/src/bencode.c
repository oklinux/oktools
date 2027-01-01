/* bencode 编解码，与 Python 版 bdecode/bencode 语义对齐（dict 保持插入序） */
#include "okss.h"

bval *bval_new(btype t) {
  bval *v = xcalloc(1, sizeof(*v));
  v->t = t;
  buf_init(&v->s);
  return v;
}

void bval_free(bval *v) {
  if (!v) return;
  if (v->t == B_STR) buf_free(&v->s);
  for (size_t i = 0; i < v->n; i++) {
    bval_free(v->items[i]);
    if (v->keys) buf_free(&v->keys[i]);
  }
  free(v->keys);
  free(v->items);
  free(v);
}

bval *bval_str_new(const void *data, size_t n) {
  bval *v = bval_new(B_STR);
  buf_add(&v->s, data, n);
  return v;
}

bval *bval_int_new(long long i) {
  bval *v = bval_new(B_INT);
  v->i = i;
  return v;
}

static void bval_grow(bval *v) {
  if (v->n < v->cap) return;
  size_t cap = v->cap ? v->cap * 2 : 4;
  v->items = xrealloc(v->items, cap * sizeof(*v->items));
  if (v->t == B_DICT) v->keys = xrealloc(v->keys, cap * sizeof(*v->keys));
  v->cap = cap;
}

bval *bval_list_add(bval *l, bval *v) {
  bval_grow(l);
  if (l->t == B_DICT) buf_init(&l->keys[l->n]);
  l->items[l->n++] = v;
  return v;
}

bval *bval_dict_set(bval *d, const char *key, bval *v) {
  bval_grow(d);
  buf_init(&d->keys[d->n]);
  buf_addstr(&d->keys[d->n], key);
  d->items[d->n++] = v;
  return v;
}

bval *bval_dict_get(const bval *d, const char *key) {
  if (!d || d->t != B_DICT) return NULL;
  for (size_t i = 0; i < d->n; i++)
    if (strcmp(buf_cstr((buf_t *)&d->keys[i]), key) == 0) return d->items[i];
  return NULL;
}

const char *bval_str(const bval *v, size_t *len) {
  if (!v || v->t != B_STR) { if (len) *len = 0; return ""; }
  if (len) *len = v->s.len;
  return buf_cstr((buf_t *)&v->s);
}

long long bval_int(const bval *v, int *ok) {
  if (ok) *ok = (v && v->t == B_INT);
  return (v && v->t == B_INT) ? v->i : 0;
}

/* ---------------- 解码 ---------------- */

typedef struct {
  const uint8_t *p;
  size_t len, off;
  char *err;
  size_t errlen;
  int failed;
} dec_t;

static void dec_fail(dec_t *d, const char *msg) {
  if (!d->failed) {
    d->failed = 1;
    if (d->err && d->errlen) snprintf(d->err, d->errlen, "%s", msg);
  }
}

static bval *dec_any(dec_t *d);

static bval *dec_str(dec_t *d) {
  size_t n = 0;
  if (d->off >= d->len || d->p[d->off] < '0' || d->p[d->off] > '9') {
    dec_fail(d, "字符串长度非法");
    return NULL;
  }
  while (d->off < d->len && d->p[d->off] >= '0' && d->p[d->off] <= '9') {
    n = n * 10 + (size_t)(d->p[d->off] - '0');
    if (n > (1u << 28)) { dec_fail(d, "字符串过长"); return NULL; }
    d->off++;
  }
  if (d->off >= d->len || d->p[d->off] != ':') { dec_fail(d, "缺少冒号"); return NULL; }
  d->off++;
  if (d->off + n > d->len) { dec_fail(d, "字符串越界"); return NULL; }
  bval *v = bval_str_new(d->p + d->off, n);
  d->off += n;
  return v;
}

static bval *dec_int(dec_t *d) {
  d->off++; /* i */
  int neg = 0;
  if (d->off < d->len && d->p[d->off] == '-') { neg = 1; d->off++; }
  long long v = 0;
  int digits = 0;
  while (d->off < d->len && d->p[d->off] >= '0' && d->p[d->off] <= '9') {
    v = v * 10 + (d->p[d->off] - '0');
    d->off++; digits++;
  }
  if (!digits) { dec_fail(d, "整数非法"); return NULL; }
  if (d->off >= d->len || d->p[d->off] != 'e') { dec_fail(d, "整数未结束"); return NULL; }
  d->off++;
  return bval_int_new(neg ? -v : v);
}

static bval *dec_list(dec_t *d) {
  d->off++; /* l */
  bval *l = bval_new(B_LIST);
  while (1) {
    if (d->off >= d->len) { dec_fail(d, "列表未结束"); bval_free(l); return NULL; }
    if (d->p[d->off] == 'e') { d->off++; return l; }
    bval *item = dec_any(d);
    if (!item) { bval_free(l); return NULL; }
    bval_list_add(l, item);
  }
}

static bval *dec_dict(dec_t *d) {
  d->off++; /* d */
  bval *m = bval_new(B_DICT);
  while (1) {
    if (d->off >= d->len) { dec_fail(d, "字典未结束"); bval_free(m); return NULL; }
    if (d->p[d->off] == 'e') { d->off++; return m; }
    if (d->p[d->off] < '0' || d->p[d->off] > '9') { dec_fail(d, "字典键非法"); bval_free(m); return NULL; }
    bval *k = dec_str(d);
    if (!k) { bval_free(m); return NULL; }
    bval *v = dec_any(d);
    if (!v) { bval_free(k); bval_free(m); return NULL; }
    bval_grow(m);
    buf_init(&m->keys[m->n]);
    buf_add(&m->keys[m->n], buf_cstr(&k->s), k->s.len);
    m->items[m->n++] = v;
    bval_free(k);
  }
}

static bval *dec_any(dec_t *d) {
  if (d->failed || d->off >= d->len) { dec_fail(d, "数据提前结束"); return NULL; }
  switch (d->p[d->off]) {
    case 'i': return dec_int(d);
    case 'l': return dec_list(d);
    case 'd': return dec_dict(d);
    default:
      if (d->p[d->off] >= '0' && d->p[d->off] <= '9') return dec_str(d);
      dec_fail(d, "未知类型标记");
      return NULL;
  }
}

bval *bdecode(const uint8_t *data, size_t len, size_t *used, char *err, size_t errlen) {
  dec_t d;
  memset(&d, 0, sizeof(d));
  d.p = data; d.len = len; d.err = err; d.errlen = errlen;
  if (err && errlen) err[0] = 0;
  bval *v = dec_any(&d);
  if (!v) return NULL;
  if (used) *used = d.off;
  return v;
}

/* ---------------- 编码 ---------------- */

static void enc_str(const uint8_t *s, size_t n, buf_t *b) {
  buf_addf(b, "%zu:", n);
  buf_add(b, s, n);
}

void bencode(const bval *v, buf_t *b) {
  if (!v) return;
  switch (v->t) {
    case B_INT: buf_addf(b, "i%llde", v->i); break;
    case B_STR: enc_str((const uint8_t *)buf_cstr((buf_t *)&v->s), v->s.len, b); break;
    case B_LIST:
      buf_addc(b, 'l');
      for (size_t i = 0; i < v->n; i++) bencode(v->items[i], b);
      buf_addc(b, 'e');
      break;
    case B_DICT: {
      buf_addc(b, 'd');
      /* 与 Python 版一致：键按字节序升序输出 */
      size_t *order = xmalloc((v->n ? v->n : 1) * sizeof(size_t));
      for (size_t i = 0; i < v->n; i++) order[i] = i;
      for (size_t i = 1; i < v->n; i++) {
        size_t key = order[i], j = i;
        while (j > 0) {
          buf_t *a = &v->keys[order[j - 1]], *b2 = &v->keys[key];
          size_t n = a->len < b2->len ? a->len : b2->len;
          int cmp = memcmp(a->p ? a->p : "", b2->p ? b2->p : "", n);
          if (!cmp) cmp = (a->len < b2->len) ? -1 : (a->len > b2->len ? 1 : 0);
          if (cmp <= 0) break;
          order[j] = order[j - 1];
          j--;
        }
        order[j] = key;
      }
      for (size_t i = 0; i < v->n; i++) {
        size_t k = order[i];
        enc_str((const uint8_t *)buf_cstr(&v->keys[k]), v->keys[k].len, b);
        bencode(v->items[k], b);
      }
      free(order);
      buf_addc(b, 'e');
      break;
    }
  }
}
