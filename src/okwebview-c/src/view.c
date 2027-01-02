/* okwebview（C 版）：交互式网页工具；下载能力已拆到 okget，这里只调用其引擎 */
#include "ok.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define LINK_BATCH 10
#define TEXT_LIMIT 4000

static const char *search_base(void) {
  const char *e = getenv("OKWEBVIEW_SEARCH");
  return (e && *e) ? e : "https://cn.bing.com/search?q=%s";
}

static char *search_url(const char *kw) {
  strb enc;
  strb_init(&enc);
  url_encode_component(kw, &enc);
  strb out;
  strb_init(&out);
  strb_printf(&out, search_base(), strb_str(&enc));
  strb_free(&enc);
  char *r = strb_take(&out);
  return r;
}

/* ---------------- 后端抽象 ---------------- */
#include "backend.h"

char *v_scratch(view_t *v) { return (char *)strb_str(&v->scratch); }

static void __attribute__((unused)) scratch_reset(view_t *v) {
  strb_free(&v->scratch);
  strb_init(&v->scratch);
  strb_adds(&v->scratch, "");
}

/* ---------------- HTTP 后端 ---------------- */
static int http_open_abs(view_t *v, const char *url);
static int http_open(view_t *v, const char *url_in) {
  char *resolved = url_resolve(v->cur_url, url_in);
  int rc = http_open_abs(v, resolved);
  free(resolved);
  return rc;
}

static int http_open_abs(view_t *v, const char *url) {
  http_opts o;
  memset(&o, 0, sizeof(o));
  o.insecure = v->insecure;
  o.timeout_ms = 30000;
  o.follow_redirects = 1;
  strb ck;
  strb_init(&ck);
  const char *cookie = cj_header(&v->jar, url, &ck);
  o.cookie = cookie;
  http_resp r;
  if (http_request(url, "GET", NULL, 0, NULL, &o, &r) != 0) {
    strb_free(&ck);
    logmsg("打开失败: %s", url);
    return -1;
  }
  if (r.status >= 400) logmsg("HTTP %d: %s", r.status, url);
  if (r.cookie) cj_update(&v->jar, url, r.cookie);
  strb_free(&v->raw);
  strb_init(&v->raw);
  strb_add(&v->raw, strb_str(&r.body), r.body.len);
  html_doc_free(&v->doc);
  html_parse(strb_str(&v->raw), &v->doc);
  free(v->cur_url);
  v->cur_url = xstrdup(url);
  http_resp_free(&r);
  strb_free(&ck);
  return 0;
}

static const char *http_text(view_t *v) { return v->doc.text ? v->doc.text : ""; }
static const char *http_html(view_t *v) { return strb_str(&v->raw); }
static const char *http_title(view_t *v) { return v->doc.title ? v->doc.title : ""; }
static const char *http_url(view_t *v) { return v->cur_url ? v->cur_url : ""; }

static void http_forms(view_t *v, int show_hidden) {
  int total = 0;
  for (size_t i = 0; i < v->doc.nforms; i++) {
    html_form *f = &v->doc.forms[i];
    printf("表单%zu %s\n", i + 1, f->method[0] ? f->method : "get");
    for (size_t j = 0; j < f->nfields; j++) {
      form_field *fl = &f->fields[j];
      if (!show_hidden && !strcmp(fl->type, "hidden")) continue;
      total++;
      printf("%d %s %s\n", total, fl->type, fl->name);
    }
  }
  if (!total) printf("没有可见输入元素\n");
}

static void http_links(view_t *v, int limit) {
  size_t shown = 0;
  for (size_t i = 0; i < v->doc.nlinks && (int)shown < limit; i++, shown++)
    printf("%zu. %s -> %s\n", i, v->doc.links[i].text, v->doc.links[i].href);
  if ((int)v->doc.nlinks > limit) printf("仅显示前 %d 条\n", limit);
}

static const char *http_js(view_t *v, const char *expr) {
  (void)v; (void)expr;
  return "该后端不支持 JS（http 后端无 JS 引擎）";
}

static const char *http_shot(view_t *v, const char *path) {
  (void)v; (void)path;
  return "该后端不支持截图（http 后端无渲染）";
}

static const char *http_wait(view_t *v, int ms) {
  (void)v;
  sleep_ms(ms);
  strb_free(&v->scratch);
  strb_init(&v->scratch);
  strb_printf(&v->scratch, "已等待 %d 毫秒", ms);
  return strb_str(&v->scratch);
}

static int http_post(view_t *v, int argc, char **argv) {
  strb body;
  strb_init(&body);
  for (int i = 0; i < argc; i++) {
    if (i) strb_addc(&body, '&');
    strb_adds(&body, argv[i]);
  }
  http_opts o;
  memset(&o, 0, sizeof(o));
  o.insecure = v->insecure;
  o.timeout_ms = 30000;
  o.follow_redirects = 1;
  strb ck;
  strb_init(&ck);
  o.cookie = cj_header(&v->jar, v->cur_url, &ck);
  http_resp r;
  if (http_request(v->cur_url, "POST", strb_str(&body), body.len,
                   "application/x-www-form-urlencoded", &o, &r) != 0) {
    strb_free(&body);
    strb_free(&ck);
    printf("提交失败\n");
    return -1;
  }
  if (r.cookie) cj_update(&v->jar, v->cur_url, r.cookie);
  strb_free(&v->raw);
  strb_init(&v->raw);
  strb_add(&v->raw, strb_str(&r.body), r.body.len);
  html_doc_free(&v->doc);
  html_parse(strb_str(&v->raw), &v->doc);
  printf("已提交 %s\n", v->cur_url);
  http_resp_free(&r);
  strb_free(&body);
  strb_free(&ck);
  return 0;
}

static void http_cookies(view_t *v) {
  ok_url u;
  if (!v->cur_url || url_parse(v->cur_url, &u) != 0) return;
  for (size_t i = 0; i < v->jar.n; i++)
    printf("%s\t%s=%s\n", v->jar.v[i].host, v->jar.v[i].name, v->jar.v[i].value);
}

/* 选择器：支持 name、#id、input[name=x]、[name=x] 形式，统一按 name 匹配 */
static const char *sel_to_name(const char *sel) {
  static __thread char name[128];
  name[0] = 0;
  const char *p = sel;
  if (*p == '#') { snprintf(name, sizeof(name), "%s", p + 1); return name; }
  const char *b = strstr(p, "[name=");
  if (b) {
    b += 6;
    char q = *b;
    if (q == '"' || q == '\'') b++;
    size_t i = 0;
    while (*b && *b != ']' && *b != q && i + 1 < sizeof(name)) name[i++] = *b++;
    name[i] = 0;
    return name;
  }
  snprintf(name, sizeof(name), "%s", p);
  return name;
}

static int http_fill(view_t *v, const char *selector, const char *value) {
  const char *name = sel_to_name(selector);
  for (size_t i = 0; i < v->doc.nforms; i++)
    for (size_t j = 0; j < v->doc.forms[i].nfields; j++) {
      form_field *fl = &v->doc.forms[i].fields[j];
      if (!strcmp(fl->name, name)) {
        snprintf(fl->value, sizeof(fl->value), "%s", value);
        printf("ok\n");
        return 0;
      }
    }
  printf("not found\n");
  return -1;
}

static int http_click(view_t *v, const char *selector) {
  const char *name = sel_to_name(selector);
  /* 找到含该字段的表单并提交；找不到则按链接文字/编号处理 */
  for (size_t i = 0; i < v->doc.nforms; i++) {
    html_form *f = &v->doc.forms[i];
    int hit = 0;
    for (size_t j = 0; j < f->nfields; j++)
      if (!strcmp(f->fields[j].name, name)) hit = 1;
    if (!hit) continue;
    char base[2048];
    if (strstr(f->action, "://") || (f->action[0] == '/' )) {
      ok_url cur;
      if (url_parse(v->cur_url, &cur) == 0 && f->action[0] == '/')
        snprintf(base, sizeof(base), "%s://%s:%d%s", cur.scheme, cur.host, cur.port, f->action);
      else snprintf(base, sizeof(base), "%s", f->action);
    } else if (!f->action[0]) {
      snprintf(base, sizeof(base), "%s", v->cur_url);
    } else {
      ok_url cur;
      if (url_parse(v->cur_url, &cur) == 0)
        snprintf(base, sizeof(base), "%s://%s:%d%s", cur.scheme, cur.host, cur.port, f->action);
      else snprintf(base, sizeof(base), "%s", f->action);
    }
    if (!strcasecmp(f->method, "post")) {
      /* 走 POST */
      strb body;
      strb_init(&body);
      for (size_t j = 0; j < f->nfields; j++) {
        if (j) strb_addc(&body, '&');
        strb_adds(&body, f->fields[j].name);
        strb_addc(&body, '=');
        strb_adds(&body, f->fields[j].value);
      }
      http_opts o;
      memset(&o, 0, sizeof(o));
      o.insecure = v->insecure;
      o.timeout_ms = 30000;
      o.follow_redirects = 1;
      strb ck; strb_init(&ck);
      o.cookie = cj_header(&v->jar, base, &ck);
      http_resp r;
      if (http_request(base, "POST", strb_str(&body), body.len,
                       "application/x-www-form-urlencoded", &o, &r) != 0) {
        printf("提交失败\n");
        strb_free(&body); strb_free(&ck);
        return -1;
      }
      strb_free(&v->raw); strb_init(&v->raw);
      strb_add(&v->raw, strb_str(&r.body), r.body.len);
      html_doc_free(&v->doc);
      html_parse(strb_str(&v->raw), &v->doc);
      free(v->cur_url);
      v->cur_url = xstrdup(base);
      printf("ok\n");
      http_resp_free(&r);
      strb_free(&body); strb_free(&ck);
      return 0;
    }
    strb qs;
    strb_init(&qs);
    for (size_t j = 0; j < f->nfields; j++) {
      if (strcasecmp(f->fields[j].type, "submit")) { }
      if (qs.len) strb_addc(&qs, '&');
      strb_adds(&qs, f->fields[j].name);
      strb_addc(&qs, '=');
      strb_adds(&qs, f->fields[j].value);
    }
    strb full;
    strb_init(&full);
    strb_printf(&full, "%s%s%s", base, strchr(base, '?') ? "&" : "?", strb_str(&qs));
    int rc = http_open(v, strb_str(&full));
    printf("%s\n", rc == 0 ? "ok" : "not found");
    strb_free(&qs);
    strb_free(&full);
    return rc;
  }
  /* 退化为按链接文字匹配 */
  for (size_t i = 0; i < v->doc.nlinks; i++)
    if (!strcmp(v->doc.links[i].text, selector)) {
      int rc = http_open(v, v->doc.links[i].href);
      printf("%s\n", rc == 0 ? "ok" : "not found");
      return rc;
    }
  printf("not found\n");
  return -1;
}

static const backend_vt http_vt = {
  .name = "http",
  .open = http_open,
  .text = http_text,
  .html = http_html,
  .title = http_title,
  .url = http_url,
  .forms = http_forms,
  .links = http_links,
  .js = http_js,
  .shot = http_shot,
  .wait = http_wait,
  .post = http_post,
  .fill = http_fill,
  .click = http_click,
  .cookies = http_cookies,
};

static int backend_available(const char *name) {
  if (!strcmp(name, "http")) return 1;
  if (!strcmp(name, "qt") || !strcmp(name, "pyqt")) return ok_qt_available();
  if (!strcmp(name, "gtk")) return ok_gtk_available();
  return 0;
}

static void backend_status(void) {
  const char *order[] = {"qt", "pyqt", "gtk", "http"};
  for (int i = 0; i < 4; i++)
    printf("%-5s %s\n", order[i], backend_available(order[i]) ? "可用" : "不可用");
}

static const backend_vt *create_backend(const char *name) {
  /* auto：与 Python 版同序探测 qt → pyqt → gtk → http */
  if (!strcmp(name, "auto")) {
    if (ok_qt_available()) return &ok_qt_vt;
    if (ok_gtk_available()) return &ok_gtk_vt;
    return &http_vt;
  }
  if (!strcmp(name, "http")) return &http_vt;
  if ((!strcmp(name, "qt") || !strcmp(name, "pyqt")) && ok_qt_available()) return &ok_qt_vt;
  if (!strcmp(name, "gtk") && ok_gtk_available()) return &ok_gtk_vt;
  return NULL;
}

/* ---------------- REPL ---------------- */
static void print_help(void) {
  printf(
"命令（左边单字母即可）:\n"
" o URL   打开网页\n"
" g 关键词 搜索\n"
" j 表达式 执行 JS\n"
" t       纯文本\n"
" m       HTML\n"
" i       标题\n"
" u       地址\n"
" f       表单\n"
" l       链接列表\n"
" 数字    打开该编号链接\n"
" l 0     下一批\n"
" v 选择器 值  填值\n"
" c 选择器     点击\n"
" s 文件  截图\n"
" p k=v   POST\n"
" k       Cookie\n"
" w 毫秒  等待\n"
" d URL [文件] [线程]  下载（转 okget 引擎）\n"
" b [qt|pyqt|gtk|http]  切换后端\n"
" q       退出\n");
}

static int64_t link_count(view_t *v) { return (int64_t)v->doc.nlinks; }

static int64_t print_links(view_t *v, int64_t offset) {
  int64_t total = link_count(v);
  if (offset >= total) {
    printf("没有更多链接\n");
    return offset;
  }
  int64_t n = total - offset;
  if (n > LINK_BATCH) n = LINK_BATCH;
  for (int64_t i = 0; i < n; i++) {
    html_link *l = &v->doc.links[offset + i];
    char text[300];
    snprintf(text, sizeof(text), "%s", l->text[0] ? l->text : "(无文字)");
    printf("%lld %s\n", (long long)(offset + i + 1), text);
    printf("  %s\n", l->href);
  }
  int64_t next = offset + n;
  if (next < total) printf("共 %lld 条，输入 l 0 看下一批\n", (long long)total);
  else printf("共 %lld 条，已到末尾\n", (long long)total);
  return next;
}

/* 下载已拆成独立的 okget 程序：这里直接调它，okwebview 不再含下载代码 */
static int spawn_okget(const char *url, const char *out, int threads,
                       int insecure, int retries, int resume, const char *auth) {
  char tbuf[16], rbuf[16];
  snprintf(tbuf, sizeof(tbuf), "%d", threads);
  snprintf(rbuf, sizeof(rbuf), "%d", retries);
  const char *argv[16];
  int n = 0;
  argv[n++] = "okget";
  if (out && *out) { argv[n++] = "-o"; argv[n++] = out; }
  if (threads > 0) { argv[n++] = "-t"; argv[n++] = tbuf; }
  if (insecure) argv[n++] = "-k";
  if (auth && *auth) { argv[n++] = "-u"; argv[n++] = auth; }
  if (retries > 0) { argv[n++] = "--retries"; argv[n++] = rbuf; }
  if (!resume) argv[n++] = "--no-resume";
  argv[n++] = url;
  argv[n] = NULL;
  pid_t pid = fork();
  if (pid < 0) { perror("fork"); return -1; }
  if (pid == 0) {
    /* 先找与本程序同目录的 okget（两个包通常并排装在同一个 bin），再退到 PATH */
    char path[4200];
    char self[4096];
    ssize_t m = readlink("/proc/self/exe", self, sizeof self - 1);
    if (m > 0) {
      self[m] = 0;
      char *sl = strrchr(self, '/');
      if (sl) {
        snprintf(path, sizeof path, "%.*s/okget", (int)(sl - self), self);
        execv(path, (char *const *)argv);
      }
    }
    execvp("okget", (char *const *)argv);
    fprintf(stderr, "找不到 okget 程序（下载已拆到 okget，请先安装）\n");
    _exit(127);
  }
  int st = 0;
  if (waitpid(pid, &st, 0) < 0) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void do_download(view_t *v, char **args, int nargs) {
  if (nargs < 1) { printf("用法: d URL [文件名]\n"); return; }
  int th = (nargs >= 3 && atoi(args[2]) > 0) ? atoi(args[2]) : 4;
  int rc = spawn_okget(args[0], nargs >= 2 ? args[1] : NULL, th, v->insecure, 3, 1, NULL);
  if (rc != 0) printf("下载失败（okget 退出码 %d）\n", rc);
}

static void repl(view_t *v, const char *cookie_file, int insecure) {
  printf("okwebview（后端 %s），? 看命令，q 退出。\n", v->vt->name);
  int64_t offset = 0;
  char line[4096];
  for (;;) {
    printf("okwebview> ");
    fflush(stdout);
    if (!fgets(line, sizeof(line), stdin)) { printf("\n"); break; }
    char *nl = strchr(line, '\n');
    if (nl) *nl = 0;
    char *save = NULL;
    char *tok[64];
    int ntok = 0;
    for (char *t = strtok_r(line, " \t", &save); t && ntok < 64; t = strtok_r(NULL, " \t", &save))
      tok[ntok++] = t;
    if (!ntok) continue;
    const char *cmd = tok[0];
    char **args = tok + 1;
    int nargs = ntok - 1;

    if (isdigit((unsigned char)cmd[0])) {
      long long n = atoll(cmd);
      if (n == 0) { offset = print_links(v, offset); continue; }
      if (n >= 1 && n <= link_count(v)) {
        char href[1024];
        snprintf(href, sizeof(href), "%s", v->doc.links[n - 1].href);
        if (!href[0]) { printf("该条没有网址\n"); continue; }
        v->vt->open(v, href);
        offset = 0;
      } else printf("编号超出范围，共 %lld 条\n", (long long)link_count(v));
      continue;
    }

    /* 别名 */
    struct { const char *a, *full; } al[] = {
      {"o", "open"}, {"j", "js"}, {"t", "text"}, {"m", "html"}, {"i", "title"},
      {"u", "url"}, {"f", "forms"}, {"e", "forms"}, {"g", "search"}, {"l", "links"},
      {"v", "fill"}, {"c", "click"}, {"d", "download"}, {"s", "shot"}, {"p", "post"},
      {"k", "cookies"}, {"w", "wait"}, {"b", "backend"}, {"q", "quit"}, {"x", "quit"},
      {"h", "help"}, {"?", "help"},
    };
    const char *full = cmd;
    for (size_t i = 0; i < sizeof(al) / sizeof(al[0]); i++)
      if (!strcmp(cmd, al[i].a)) { full = al[i].full; break; }

    if (!strcmp(full, "quit") || !strcmp(full, "exit")) break;
    else if (!strcmp(full, "help")) print_help();
    else if (!strcmp(full, "open")) {
      if (!nargs) { printf("用法: o URL\n"); continue; }
      if (v->vt->open(v, args[0]) == 0) offset = 0;
    } else if (!strcmp(full, "search")) {
      if (!nargs) { printf("用法: f 关键词\n"); continue; }
      strb kw; strb_init(&kw);
      for (int i = 0; i < nargs; i++) {
        if (i) strb_addc(&kw, ' ');
        strb_adds(&kw, args[i]);
      }
      char *u = search_url(strb_str(&kw));
      v->vt->open(v, u);
      offset = 0;
      free(u);
      strb_free(&kw);
    } else if (!strcmp(full, "js")) {
      if (!nargs) { printf("用法: js 表达式\n"); continue; }
      strb e; strb_init(&e);
      for (int i = 0; i < nargs; i++) {
        if (i) strb_addc(&e, ' ');
        strb_adds(&e, args[i]);
      }
      printf("%s\n", v->vt->js(v, strb_str(&e)));
      strb_free(&e);
    } else if (!strcmp(full, "text")) {
      printf("%.*s\n", TEXT_LIMIT, v->vt->text(v));
    } else if (!strcmp(full, "html")) {
      printf("%.*s\n", TEXT_LIMIT, v->vt->html(v));
    } else if (!strcmp(full, "title")) {
      printf("%s\n", v->vt->title(v));
    } else if (!strcmp(full, "url")) {
      printf("%s\n", v->vt->url(v));
    } else if (!strcmp(full, "forms")) {
      v->vt->forms(v, 0);
    } else if (!strcmp(full, "links")) {
      if (nargs && !strcmp(args[0], "0")) offset = print_links(v, offset);
      else { offset = print_links(v, 0); }
    } else if (!strcmp(full, "fill")) {
      if (nargs < 2) { printf("用法: v 选择器 值\n"); continue; }
      strb val; strb_init(&val);
      for (int i = 1; i < nargs; i++) {
        if (i > 1) strb_addc(&val, ' ');
        strb_adds(&val, args[i]);
      }
      v->vt->fill(v, args[0], strb_str(&val));
      strb_free(&val);
    } else if (!strcmp(full, "click")) {
      if (!nargs) { printf("用法: c 选择器\n"); continue; }
      v->vt->click(v, args[0]);
    } else if (!strcmp(full, "shot")) {
      printf("%s\n", v->vt->shot(v, nargs ? args[0] : "okwebview.png"));
    } else if (!strcmp(full, "post")) {
      v->vt->post(v, nargs, args);
    } else if (!strcmp(full, "download")) {
      do_download(v, args, nargs);
    } else if (!strcmp(full, "wait")) {
      printf("%s\n", v->vt->wait(v, nargs ? atoi(args[0]) : 500));
    } else if (!strcmp(full, "cookies")) {
      v->vt->cookies(v);
    } else if (!strcmp(full, "backend") || !strcmp(full, "switch")) {
      if (!nargs) { printf("%s\n", v->vt->name); continue; }
      const backend_vt *nv = create_backend(args[0]);
      if (!nv) { printf("切换失败: 后端不可用 %s\n", args[0]); continue; }
      char old[2048];
      snprintf(old, sizeof(old), "%s", v->vt->url(v));
      v->vt = nv;
      printf("已切换到 %s\n", nv->name);
      if (old[0] && nv->open(v, old) != 0) printf("重新加载失败: %s\n", old);
    } else {
      const char *hint = NULL;
      for (size_t i = 0; i < sizeof(al) / sizeof(al[0]); i++)
        if (cmd[0] == al[i].a[0]) { hint = al[i].a; break; }
      if (hint && cmd[1]) printf("未知命令，是不是要输入 %s\n", hint);
      else printf("未知命令，? 看帮助\n");
    }
  }
  (void)cookie_file;
  (void)insecure;
}

/* ---------------- 命令行 ---------------- */
static void usage_view(void) {
  fprintf(stderr,
    "用法: okwebview [选项] [URL]\n"
    "  -V                 显示版本\n"
    "  -c 文件            Cookie 文件路径\n"
    "  -k / --insecure    跳过 HTTPS 证书校验\n"
    "  -b 后端            后端: auto|gtk|http（C 版无 qt/pyqt）\n"
    "  -g                 等价 --backend gtk\n"
    "  --wait 毫秒        加载后等待\n"
    "  --js 表达式        加载后执行 JS（需 JS 后端）\n"
    "  --shot 文件        加载后截图（需渲染后端）\n"
    "  -d URL             下载（由 okget 引擎执行）\n"
    "  -o 文件            下载保存名\n"
    "  -t N               下载线程数\n"
    "  -u 用户:密码       HTTP Basic 认证\n"
    "  -r / --no-resume   断点续传开/关\n"
    "  --retries N        失败重试次数\n"
    "  --list-backends    显示后端可用性\n"
    "  -v                 详细输出\n"
    "  remove [--purge]   卸载：删除本目录里的 okwebview（--purge 连缓存一起删）\n");
}


/* 卸载：删本目录里的 okwebview（只在目录名是 bin 时动手，免得在源码目录误删）。
 * --purge 顺带清 ~/.okwebview。卸载逻辑放在二进制里，自替换成 ELF 后照样能卸。 */
static void self_dir(char *out, size_t cap) {
  char p[4096];
  ssize_t n = readlink("/proc/self/exe", p, sizeof p - 1);
  if (n <= 0) { snprintf(out, cap, "."); return; }
  p[n] = 0;
  char *slash = strrchr(p, '/');
  if (!slash) { snprintf(out, cap, "."); return; }
  *slash = 0;
  snprintf(out, cap, "%s", p);
}

static int cmd_remove(int argc, char **argv) {
  int purge = 0;
  for (int i = 0; i < argc; i++)
    if (!strcmp(argv[i], "--purge")) purge = 1;

  char dir[4096], bin[4200];
  self_dir(dir, sizeof dir);
  const char *base = strrchr(dir, '/');
  base = base ? base + 1 : dir;
  int n = 0;
  if (!strcmp(base, "bin")) {
    snprintf(bin, sizeof bin, "%s/okwebview", dir);
    if (unlink(bin) == 0) n++;
  } else {
    fprintf(stderr, "本程序不在 bin 目录（%s），跳过删除二进制\n", dir);
  }

  if (purge) {
    const char *home = getenv("HOME");
    if (home && home[0]) {
      char p[4200];
      snprintf(p, sizeof p, "rm -rf '%s/.okwebview'", home);
      if (system(p) != 0) {}
    }
  }

  printf("已卸载：二进制 %d 个（%s）%s\n", n, dir,
         purge ? "，缓存一并删除" : "，缓存保留（--purge 可删）");
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "remove")) return cmd_remove(argc - 1, argv + 1);
  const char *url = NULL, *cookie_file = NULL, *backend = "auto";
  const char *dl_target = NULL, *dl_output = NULL, *auth = NULL;
  const char *js = NULL, *shot = NULL;
  int insecure = 0, want_wait = 0, threads = 4, retries = 3, resume = 1;
  int list_backends = 0;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
      printf("okwebview %s\n", OKWEBVIEW_VERSION);
      return 0;
    } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage_view(); return 0; }
    else if (!strcmp(a, "-v")) g_verbose = 1;
    else if (!strcmp(a, "-k") || !strcmp(a, "--insecure")) insecure = 1;
    else if (!strcmp(a, "-r")) resume = 1;
    else if (!strcmp(a, "--no-resume")) resume = 0;
    else if (!strcmp(a, "-g") || !strcmp(a, "--gtk")) backend = "gtk";
    else if (!strcmp(a, "--list-backends")) list_backends = 1;
    else if (!strcmp(a, "-c") && i + 1 < argc) cookie_file = argv[++i];
    else if (!strcmp(a, "-b") && i + 1 < argc) backend = argv[++i];
    else if (!strcmp(a, "--wait") && i + 1 < argc) want_wait = atoi(argv[++i]);
    else if (!strcmp(a, "--js") && i + 1 < argc) js = argv[++i];
    else if (!strcmp(a, "--shot") && i + 1 < argc) shot = argv[++i];
    else if (!strcmp(a, "-d") && i + 1 < argc) dl_target = argv[++i];
    else if (!strcmp(a, "-o") && i + 1 < argc) dl_output = argv[++i];
    else if (!strcmp(a, "-t") && i + 1 < argc) threads = atoi(argv[++i]);
    else if (!strcmp(a, "-u") && i + 1 < argc) auth = argv[++i];
    else if (!strcmp(a, "--retries") && i + 1 < argc) retries = atoi(argv[++i]);
    else if (a[0] == '-') { fprintf(stderr, "未知选项: %s\n", a); usage_view(); return 2; }
    else url = a;
  }

  if (list_backends) { backend_status(); return 0; }

  if (dl_target) {
    int rc = spawn_okget(dl_target, dl_output, threads, insecure, retries, resume, auth);
    return rc == 0 ? 0 : 1;
  }

  const backend_vt *vt = create_backend(backend);
  if (!vt) { printf("后端初始化失败: 不可用 %s\n", backend); return 1; }

  view_t v;
  memset(&v, 0, sizeof(v));
  v.vt = vt;
  v.insecure = insecure;
  v.cookie_file = cookie_file;
  strb_init(&v.raw);
  strb_init(&v.scratch);
  cj_load(&v.jar, cookie_file);

  printf("后端: %s\n", vt->name);
  if (url) {
    vt->open(&v, url);
    if (want_wait) vt->wait(&v, want_wait);
    if (js) { printf("%s\n", vt->js(&v, js)); cj_save(&v.jar, cookie_file); return 0; }
    if (shot) { printf("%s\n", vt->shot(&v, shot)); cj_save(&v.jar, cookie_file); return 0; }
  }
  repl(&v, cookie_file, insecure);
  cj_save(&v.jar, cookie_file);
  html_doc_free(&v.doc);
  strb_free(&v.raw);
  strb_free(&v.scratch);
  free(v.cur_url);
  return 0;
}
