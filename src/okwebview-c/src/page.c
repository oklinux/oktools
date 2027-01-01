/* HTML 解析：标题、纯文本、链接、表单（对应 Python 版 PageParser） */
#include "ok.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void ent_decode(const char *in, size_t n, strb *out) {
  for (size_t i = 0; i < n; i++) {
    if (in[i] != '&') { strb_addc(out, in[i]); continue; }
    size_t j = i + 1;
    char ent[16];
    size_t k = 0;
    while (j < n && k < sizeof(ent) - 1 && in[j] != ';' && k < 10) ent[k++] = in[j++];
    ent[k] = 0;
    if (j >= n || in[j] != ';') { strb_addc(out, '&'); continue; }
    if (!strcasecmp(ent, "amp")) strb_addc(out, '&');
    else if (!strcasecmp(ent, "lt")) strb_addc(out, '<');
    else if (!strcasecmp(ent, "gt")) strb_addc(out, '>');
    else if (!strcasecmp(ent, "quot")) strb_addc(out, '"');
    else if (!strcasecmp(ent, "apos") || !strcasecmp(ent, "#39")) strb_addc(out, '\'');
    else if (!strcasecmp(ent, "nbsp")) strb_addc(out, ' ');
    else if (ent[0] == '#') {
      long cp = (ent[1] == 'x' || ent[1] == 'X') ? strtol(ent + 2, NULL, 16) : strtol(ent + 1, NULL, 10);
      if (cp > 0 && cp < 0x80) strb_addc(out, (char)cp);
      else if (cp >= 0x80 && cp < 0x800) {
        strb_addc(out, (char)(0xC0 | (cp >> 6)));
        strb_addc(out, (char)(0x80 | (cp & 0x3F)));
      } else if (cp >= 0x800 && cp < 0x10000) {
        strb_addc(out, (char)(0xE0 | (cp >> 12)));
        strb_addc(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
        strb_addc(out, (char)(0x80 | (cp & 0x3F)));
      }
    } else {
      strb_addc(out, '&');
      strb_add(out, ent, k);
      strb_addc(out, ';');
    }
    i = j;
  }
}

static void collapse_ws(char *s) {
  char *w = s;
  int space = 0;
  for (char *p = s; *p; p++) {
    if (*p == '\n' || *p == '\r') { *w++ = '\n'; space = 1; continue; }
    if (*p == ' ' || *p == '\t') { if (!space) { *w++ = ' '; space = 1; } continue; }
    *w++ = *p;
    space = 0;
  }
  *w = 0;
}

/* 从标签里取属性值 */
static int attr_get(const char *tag, const char *name, char *out, size_t outlen) {
  size_t nl = strlen(name);
  const char *p = tag;
  while ((p = strchr(p, ' ')) != NULL) {
    p++;
    while (*p == ' ') p++;
    if (!*p) break;
    if (!strncasecmp(p, name, nl) && (p[nl] == '=' || p[nl] == ' ' || p[nl] == '>' || p[nl] == 0)) {
      const char *v = p + nl;
      if (*v == '=') {
        v++;
        char q = 0;
        if (*v == '"' || *v == '\'') { q = *v; v++; }
        size_t i = 0;
        while (*v && (q ? *v != q : (*v != ' ' && *v != '>'))) {
          if (i + 1 < outlen) out[i++] = *v;
          v++;
        }
        out[i] = 0;
        return 1;
      }
      out[0] = 0;
      return 1;
    }
  }
  return 0;
}

static void form_push(html_doc *d, html_form *f) {
  d->forms = xrealloc(d->forms, sizeof(html_form) * (d->nforms + 1));
  d->forms[d->nforms++] = *f;
  memset(f, 0, sizeof(*f));
}

static void field_push(html_form *f, const char *name, const char *value, const char *type) {
  f->fields = xrealloc(f->fields, sizeof(form_field) * (f->nfields + 1));
  form_field *fl = &f->fields[f->nfields++];
  memset(fl, 0, sizeof(*fl));
  snprintf(fl->name, sizeof(fl->name), "%s", name ? name : "");
  snprintf(fl->value, sizeof(fl->value), "%s", value ? value : "");
  snprintf(fl->type, sizeof(fl->type), "%s", type ? type : "text");
}

void html_doc_free(html_doc *d) {
  free(d->title);
  free(d->text);
  for (size_t i = 0; i < d->nlinks; i++) { /* 定长数组，无需释放 */ }
  free(d->links);
  for (size_t i = 0; i < d->nforms; i++) free(d->forms[i].fields);
  free(d->forms);
  memset(d, 0, sizeof(*d));
}

int html_parse(const char *html, html_doc *d) {
  memset(d, 0, sizeof(*d));
  strb text;
  strb_init(&text);
  strb title;
  strb_init(&title);

  html_form cur;
  memset(&cur, 0, sizeof(cur));
  int in_form = 0;
  int select_depth = 0;
  char pending_select[64] = {0};

  const char *p = html;
  while (*p) {
    if (*p == '<') {
      const char *end = strchr(p, '>');
      if (!end) break;
      size_t tl = (size_t)(end - p - 1);
      char tag[1024];
      if (tl >= sizeof(tag)) tl = sizeof(tag) - 1;
      memcpy(tag, p + 1, tl);
      tag[tl] = 0;
      /* 标签名 */
      char name[32];
      size_t i = 0;
      while (tag[i] && (isalnum((unsigned char)tag[i]) || tag[i] == '/'))
        { if (i + 1 < sizeof(name)) name[i] = (char)tolower((unsigned char)tag[i]); i++; }
      name[i < sizeof(name) ? i : sizeof(name) - 1] = 0;
      int closing = tag[0] == '/';

      if (!strcmp(name, "title") && !closing) {
        const char *t_end = strcasestr(end + 1, "</title>");
        if (t_end) {
          strb raw; strb_init(&raw);
          strb_add(&raw, end + 1, (size_t)(t_end - end - 1));
          ent_decode(strb_str(&raw), raw.len, &title);
          strb_free(&raw);
          p = t_end + 8;
          continue;
        }
      } else if (!strcmp(name, "script") || !strcmp(name, "style")) {
        char close[32];
        snprintf(close, sizeof(close), "</%s>", name);
        const char *t_end = strcasestr(end + 1, close);
        if (t_end) { p = t_end + strlen(close); continue; }
      } else if (!strcmp(name, "a") && !closing) {
        char href[1024] = {0};
        attr_get(tag, "href", href, sizeof(href));
        if (href[0]) {
          const char *t_end = strcasestr(end + 1, "</a>");
          size_t tlen = t_end ? (size_t)(t_end - end - 1) : 0;
          d->links = xrealloc(d->links, sizeof(html_link) * (d->nlinks + 1));
          html_link *l = &d->links[d->nlinks++];
          memset(l, 0, sizeof(*l));
          snprintf(l->href, sizeof(l->href), "%s", href);
          strb lt; strb_init(&lt);
          ent_decode(end + 1, tlen, &lt);
          collapse_ws(lt.p ? lt.p : (char *)"");
          snprintf(l->text, sizeof(l->text), "%s", strb_str(&lt));
          strb_free(&lt);
          if (t_end) p = t_end + 4;
          else p = end + 1;
          continue;
        }
      } else if (!strcmp(name, "form")) {
        if (!closing) {
          char action[1024] = {0}, method[16] = {0};
          attr_get(tag, "action", action, sizeof(action));
          attr_get(tag, "method", method, sizeof(method));
          memset(&cur, 0, sizeof(cur));
          snprintf(cur.action, sizeof(cur.action), "%s", action);
          snprintf(cur.method, sizeof(cur.method), "%s", method[0] ? method : "get");
          in_form = 1;
        } else if (in_form) {
          form_push(d, &cur);
          in_form = 0;
        }
      } else if (!strcmp(name, "input") && in_form) {
        char n[64] = {0}, v[512] = {0}, t[32] = {0};
        attr_get(tag, "name", n, sizeof(n));
        attr_get(tag, "value", v, sizeof(v));
        attr_get(tag, "type", t, sizeof(t));
        if (n[0]) field_push(&cur, n, v, t[0] ? t : "text");
      } else if (!strcmp(name, "textarea") && in_form && !closing) {
        char n[64] = {0};
        attr_get(tag, "name", n, sizeof(n));
        const char *t_end = strcasestr(end + 1, "</textarea>");
        strb tv; strb_init(&tv);
        if (t_end) ent_decode(end + 1, (size_t)(t_end - end - 1), &tv);
        if (n[0]) field_push(&cur, n, strb_str(&tv), "textarea");
        strb_free(&tv);
        if (t_end) { p = t_end + 11; continue; }
      } else if (!strcmp(name, "select") && in_form) {
        if (!closing) {
          char n[64] = {0};
          attr_get(tag, "name", n, sizeof(n));
          snprintf(pending_select, sizeof(pending_select), "%s", n);
          select_depth = 1;
        } else if (select_depth) {
          select_depth = 0;
        }
      } else if (!strcmp(name, "option") && in_form && select_depth) {
        char v[512] = {0};
        attr_get(tag, "value", v, sizeof(v));
        const char *t_end = strcasestr(end + 1, "</option>");
        strb ov; strb_init(&ov);
        if (t_end) ent_decode(end + 1, (size_t)(t_end - end - 1), &ov);
        collapse_ws(ov.p ? ov.p : (char *)"");
        const char *val = v[0] ? v : strb_str(&ov);
        if (pending_select[0] && select_depth == 1) {
          field_push(&cur, pending_select, val, "select");
          select_depth = 2;   /* 只取第一个 option 作为默认值，与浏览器默认一致 */
        }
        strb_free(&ov);
        if (t_end) { p = t_end + 9; continue; }
      } else if (!strcmp(name, "br") || !strcmp(name, "p") || !strcmp(name, "div") ||
                 !strcmp(name, "li") || !strcmp(name, "tr") || !strcmp(name, "h1") ||
                 !strcmp(name, "h2") || !strcmp(name, "h3")) {
        strb_addc(&text, '\n');
      }
      p = end + 1;
      continue;
    }
    /* 文本节点 */
    const char *lt = strchr(p, '<');
    size_t n = lt ? (size_t)(lt - p) : strlen(p);
    if (n) {
      strb tmp; strb_init(&tmp);
      ent_decode(p, n, &tmp);
      strb_add(&text, strb_str(&tmp), tmp.len);
      strb_free(&tmp);
    }
    p += n;
  }
  if (in_form) form_push(d, &cur);

  collapse_ws(text.p ? text.p : (char *)"");
  d->text = strb_take(&text);
  d->title = title.len ? strb_take(&title) : xstrdup("");
  strb_free(&text);
  strb_free(&title);
  return 0;
}
