/* Cookie 罐：按 Netscape 格式读写，匹配 -c/--cookies 的用法 */
#include "ok.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

void cj_load(cookie_jar *j, const char *path) {
  if (!path) return;
  FILE *f = fopen(path, "r");
  if (!f) return;
  char line[2048];
  while (fgets(line, sizeof(line), f)) {
    if (line[0] == '#' || line[0] == '\n') continue;
    char *fld[7];
    int n = 0;
    char *p = line;
    for (; n < 7; n++) {
      fld[n] = p;
      char *tab = strchr(p, '\t');
      if (!tab) { n++; break; }
      *tab = 0;
      p = tab + 1;
    }
    if (n < 7) continue;
    if (j->n >= 4096) break;
    j->v = xrealloc(j->v, sizeof(cookie_ent) * (j->n + 1));
    cookie_ent *e = &j->v[j->n++];
    memset(e, 0, sizeof(*e));
    snprintf(e->host, sizeof(e->host), "%s", fld[0]);
    snprintf(e->name, sizeof(e->name), "%s", fld[5]);
    char *nl = strchr(fld[6], '\n');
    if (nl) *nl = 0;
    snprintf(e->value, sizeof(e->value), "%s", fld[6]);
  }
  fclose(f);
}

void cj_save(const cookie_jar *j, const char *path) {
  if (!path) return;
  FILE *f = fopen(path, "w");
  if (!f) return;
  fprintf(f, "# Netscape HTTP Cookie File\n");
  for (size_t i = 0; i < j->n; i++) {
    const cookie_ent *e = &j->v[i];
    fprintf(f, "%s\tTRUE\t/\tFALSE\t0\t%s\t%s\n", e->host, e->name, e->value);
  }
  fclose(f);
}

static int host_match(const char *domain, const char *host) {
  size_t dl = strlen(domain), hl = strlen(host);
  if (domain[0] == '.') {
    if (hl >= dl && !strcasecmp(host + hl - dl, domain)) return 1;
    if (hl + 1 == dl && !strcasecmp(host, domain + 1)) return 1;
    return 0;
  }
  return !strcasecmp(domain, host);
}

const char *cj_header(cookie_jar *j, const char *url, strb *out) {
  ok_url u;
  if (url_parse(url, &u) != 0) return "";
  int first = 1;
  for (size_t i = 0; i < j->n; i++) {
    if (!host_match(j->v[i].host, u.host)) continue;
    if (!first) strb_adds(out, "; ");
    strb_printf(out, "%s=%s", j->v[i].name, j->v[i].value);
    first = 0;
  }
  return strb_str(out);
}

void cj_update(cookie_jar *j, const char *url, const char *set_cookie) {
  if (!set_cookie) return;
  ok_url u;
  if (url_parse(url, &u) != 0) return;
  char buf[1024];
  snprintf(buf, sizeof(buf), "%s", set_cookie);
  /* 只处理第一个 name=value 段（多 cookie 用换行分隔） */
  char *nl = strchr(buf, '\n');
  if (nl) *nl = 0;
  char *sc = strchr(buf, ';');
  if (sc) *sc = 0;
  char *eq = strchr(buf, '=');
  if (!eq) return;
  *eq = 0;
  const char *name = buf;
  const char *value = eq + 1;
  for (size_t i = 0; i < j->n; i++) {
    if (host_match(j->v[i].host, u.host) && !strcmp(j->v[i].name, name)) {
      snprintf(j->v[i].value, sizeof(j->v[i].value), "%s", value);
      return;
    }
  }
  if (j->n >= 4096) return;
  j->v = xrealloc(j->v, sizeof(cookie_ent) * (j->n + 1));
  cookie_ent *e = &j->v[j->n++];
  memset(e, 0, sizeof(*e));
  if (u.host[0] == '.') snprintf(e->host, sizeof(e->host), "%s", u.host);
  else snprintf(e->host, sizeof(e->host), ".%.*s", (int)sizeof(e->host) - 2, u.host);
  snprintf(e->name, sizeof(e->name), "%.*s", (int)sizeof(e->name) - 1, name);
  snprintf(e->value, sizeof(e->value), "%s", value);
}
