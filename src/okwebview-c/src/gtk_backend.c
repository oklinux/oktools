/* GTK 后端：WebKitGTK（webkit2gtk-4.0 / 4.1），无头用 GtkOffscreenWindow。
 * 构建时有 webkit2gtk 头才编进真实实现，否则退化为“不可用”，不假装支持。
 */
#include "ok.h"
#include "backend.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef HAVE_WEBKIT

#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

typedef struct {
  GtkWidget *win;
  WebKitWebView *view;
  char title[512];
  char url[2048];
  int timeout_s;
  int quit;
} gtk_state;

static gtk_state G;

static void on_load_changed(WebKitWebView *view, WebKitLoadEvent ev, gpointer data) {
  (void)data;
  if (ev != WEBKIT_LOAD_FINISHED) return;
  const char *t = webkit_web_view_get_title(view);
  const char *u = webkit_web_view_get_uri(view);
  snprintf(G.title, sizeof(G.title), "%s", t ? t : "");
  snprintf(G.url, sizeof(G.url), "%s", u ? u : "");
  G.quit = 1;
  gtk_main_quit();
}

static gboolean on_timeout(gpointer data) {
  (void)data;
  G.quit = 1;
  gtk_main_quit();
  return FALSE;
}

static void ensure_init(void) {
  static int inited = 0;
  if (inited) return;
  inited = 1;
  gtk_init(NULL, NULL);
  G.win = gtk_offscreen_window_new();
  G.view = WEBKIT_WEB_VIEW(webkit_web_view_new());
  gtk_container_add(GTK_CONTAINER(G.win), GTK_WIDGET(G.view));
  gtk_widget_set_size_request(GTK_WIDGET(G.view), 1280, 800);
  gtk_widget_show_all(G.win);
  g_signal_connect(G.view, "load-changed", G_CALLBACK(on_load_changed), NULL);
  G.timeout_s = 20;
}

typedef struct {
  char *value;
  int done;
} js_result;

static void on_js_done(GObject *src, GAsyncResult *res, gpointer data) {
  js_result *r = data;
  GError *err = NULL;
  JSCValue *v = webkit_web_view_run_javascript_finish(WEBKIT_WEB_VIEW(src), res, &err);
  if (!v) {
    const char *m = err ? err->message : "js error";
    strb b;
    strb_init(&b);
    strb_printf(&b, "ERR %s", m);
    r->value = strb_take(&b);
    if (err) g_error_free(err);
  } else {
    char *s = jsc_value_to_string(v);
    r->value = xstrdup(s ? s : "null");
    g_free(s);
    g_object_unref(v);
  }
  r->done = 1;
  gtk_main_quit();
}

int ok_gtk_available(void) { return 1; }

static const char *gtk_js_run(const char *script) {
  static char buf[16384];
  ensure_init();
  js_result r;
  memset(&r, 0, sizeof(r));
  webkit_web_view_run_javascript(G.view, script, NULL, on_js_done, &r);
  g_timeout_add_seconds(10, on_timeout, NULL);
  while (!r.done) gtk_main();
  snprintf(buf, sizeof(buf), "%s", r.value ? r.value : "null");
  free(r.value);
  return buf;
}

static int gtkb_open(view_t *v, const char *url) {
  (void)v;
  ensure_init();
  char full[2100];
  if (strstr(url, "://")) snprintf(full, sizeof(full), "%s", url);
  else snprintf(full, sizeof(full), "http://%s", url);
  G.quit = 0;
  webkit_web_view_load_uri(G.view, full);
  g_timeout_add_seconds((guint)G.timeout_s, on_timeout, NULL);
  while (!G.quit) gtk_main();
  if (!G.url[0]) snprintf(G.url, sizeof(G.url), "%s", full);
  printf("地址: %s\n", G.url);
  printf("标题: %s\n", G.title[0] ? G.title : "(无)");
  return 0;
}

static const char *gtkb_text(view_t *v) {
  (void)v;
  return gtk_js_run("document.body.innerText");
}

static const char *gtkb_html(view_t *v) {
  (void)v;
  return gtk_js_run("document.documentElement.outerHTML");
}

static const char *gtkb_title(view_t *v) { (void)v; return G.title; }
static const char *gtkb_url(view_t *v) { (void)v; return G.url; }

static const char *gtkb_js(view_t *v, const char *expr) {
  (void)v;
  strb b;
  strb_init(&b);
  for (size_t i = 0; expr[i]; i++) if (expr[i] != '\n') strb_addc(&b, expr[i]);
  const char *r = gtk_js_run(strb_str(&b));
  strb_free(&b);
  return r;
}

static const char *gtkb_shot(view_t *v, const char *path) {
  (void)v; (void)path;
  return "GTK 后端暂不支持截图，请用 qt";
}

static const char *gtkb_wait(view_t *v, int ms) {
  static char buf[64];
  ensure_init();
  g_timeout_add((guint)(ms > 0 ? ms : 1), on_timeout, NULL);
  G.quit = 0;
  while (!G.quit) gtk_main();
  snprintf(buf, sizeof(buf), "%d", ms);
  return buf;
}

static int gtkb_post(view_t *v, int argc, char **argv) {
  (void)v; (void)argc; (void)argv;
  printf("gtk 后端不支持直接 POST，请用表单命令 c 提交\n");
  return -1;
}

static int gtkb_fill(view_t *v, const char *sel, const char *val) {
  char script[4096];
  snprintf(script, sizeof(script),
    "(function(){var e=document.querySelector('%s');if(!e)return 'not found';"
    "e.focus();e.value='%s';"
    "e.dispatchEvent(new Event('input',{bubbles:true}));"
    "e.dispatchEvent(new Event('change',{bubbles:true}));return 'ok';})()", sel, val);
  printf("%s\n", gtkb_js(v, script));
  return 0;
}

static int gtkb_click(view_t *v, const char *sel) {
  char script[4096];
  snprintf(script, sizeof(script),
    "(function(){var e=document.querySelector('%s');if(!e)return 'not found';"
    "e.click();return 'ok';})()", sel);
  printf("%s\n", gtkb_js(v, script));
  return 0;
}

static void gtkb_forms(view_t *v, int show_hidden) {
  (void)show_hidden;
  const char *r = gtkb_js(v,
    "(function(){var r=[],e=document.querySelectorAll('input,select,textarea,button');"
    "for(var i=0;i<e.length;i++)r.push((e[i].type||e[i].tagName.toLowerCase())+' '+(e[i].id||e[i].name||''));"
    "return r.join('\\n');})()");
  printf("%s\n", (r && strcmp(r, "null")) ? r : "没有可见输入元素");
}

static void gtkb_links(view_t *v, int limit) {
  char script[1024];
  snprintf(script, sizeof(script),
    "(function(){var o=[],a=document.querySelectorAll('a[href]');"
    "for(var i=0;i<a.length&&i<%d;i++)o.push((i+1)+'. '+(a[i].textContent||'').trim()+' -> '+a[i].href);"
    "return o.join('\\n');})()", limit);
  const char *r = gtkb_js(v, script);
  printf("%s\n", (r && strcmp(r, "null")) ? r : "");
}

static void gtkb_cookies(view_t *v) {
  (void)v;
  printf("（gtk 后端不暴露 Cookie 列表，Cookie 由 -c 文件维护）\n");
}

const backend_vt ok_gtk_vt = {
  .name = "gtk",
  .open = gtkb_open,
  .text = gtkb_text,
  .html = gtkb_html,
  .title = gtkb_title,
  .url = gtkb_url,
  .forms = gtkb_forms,
  .links = gtkb_links,
  .js = gtkb_js,
  .shot = gtkb_shot,
  .wait = gtkb_wait,
  .post = gtkb_post,
  .fill = gtkb_fill,
  .click = gtkb_click,
  .cookies = gtkb_cookies,
  .close = NULL,
};

#else /* 无 webkit2gtk 头：不编译真实实现 */

int ok_gtk_available(void) { return 0; }

static int nope_open(view_t *v, const char *u) { (void)v; (void)u; return -1; }
static const char *nope_str(view_t *v) { (void)v; return ""; }
static const char *nope_msg(view_t *v, const char *a) { (void)v; (void)a; return "该后端未编译（缺 webkit2gtk 头）"; }
static const char *nope_wait(view_t *v, int ms) { (void)v; (void)ms; return "该后端未编译"; }
static int nope_int(view_t *v, int a, char **b) { (void)v; (void)a; (void)b; return -1; }
static int nope_two(view_t *v, const char *a, const char *b) { (void)v; (void)a; (void)b; return -1; }
static int nope_one(view_t *v, const char *a) { (void)v; (void)a; return -1; }
static void nope_forms(view_t *v, int h) { (void)v; (void)h; }
static void nope_links(view_t *v, int l) { (void)v; (void)l; }
static void nope_cookies(view_t *v) { (void)v; }

const backend_vt ok_gtk_vt = {
  .name = "gtk",
  .open = nope_open,
  .text = nope_str,
  .html = nope_str,
  .title = nope_str,
  .url = nope_str,
  .forms = nope_forms,
  .links = nope_links,
  .js = nope_msg,
  .shot = nope_msg,
  .wait = nope_wait,
  .post = nope_int,
  .fill = nope_two,
  .click = nope_one,
  .cookies = nope_cookies,
  .close = NULL,
};

#endif
