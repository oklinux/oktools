/* Qt 后端（C 版）：与 Python 版同一套路——按需把 C++ 宿主编译出来，
 * 用 stdin/stdout 行协议驱动；QT_QPA_PLATFORM=offscreen 时可无头运行。
 */
#include "ok.h"
#include "backend.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

static const char *QT_CPP_SRC =
"#include <QApplication>\n"
"#include <QEventLoop>\n"
"#include <QJsonDocument>\n"
"#include <QPixmap>\n"
"#include <QTextStream>\n"
"#include <QTimer>\n"
"#include <QUrl>\n"
"#include <QVariant>\n"
"#include <QWebFrame>\n"
"#include <QWebPage>\n"
"#include <QWebView>\n"
"#include <iostream>\n"
"static QString esc(QString s){s.replace(\"\\\\\",\"\\\\\\\\\");s.replace(\"\\r\",\"\\\\r\");s.replace(\"\\n\",\"\\\\n\");return s;}\n"
"static void reply(const QString &tag,const QString &payload){QTextStream out(stdout);out<<tag<<\" \"<<esc(payload)<<\"\\n\";out.flush();}\n"
"int main(int argc,char *argv[]){\n"
"  QApplication app(argc,argv);\n"
"  QWebView view; view.resize(1280,800); view.show();\n"
"  QTextStream in(stdin);\n"
"  while(!in.atEnd()){\n"
"    QString line=in.readLine(); if(line.isEmpty()) continue;\n"
"    QString cmd=line.section(' ',0,0).trimmed(); QString arg=line.mid(cmd.length()).trimmed();\n"
"    if(cmd==\"quit\"){reply(\"OK\",\"bye\");break;}\n"
"    if(cmd==\"load\"){\n"
"      bool done=false,okLoad=false; QEventLoop loop;\n"
"      QObject::connect(&view,static_cast<void (QWebView::*)(bool)>(&QWebView::loadFinished),[&](bool ok){done=true;okLoad=ok;loop.quit();});\n"
"      view.load(QUrl(arg)); QTimer::singleShot(30000,&loop,&QEventLoop::quit); loop.exec();\n"
"      if(!done) reply(\"ERR\",\"load timeout\"); else if(!okLoad) reply(\"ERR\",\"load failed\"); else reply(\"OK\",view.title());\n"
"      continue;}\n"
"    if(cmd==\"js\"){QVariant r=view.page()->mainFrame()->evaluateJavaScript(arg);\n"
"      if(!r.isValid()||r.isNull()) reply(\"OK\",\"null\");\n"
"      else if(r.type()==QVariant::Map||r.type()==QVariant::List) reply(\"OK\",QJsonDocument::fromVariant(r).toJson(QJsonDocument::Compact));\n"
"      else reply(\"OK\",r.toString()); continue;}\n"
"    if(cmd==\"html\"){reply(\"OK\",view.page()->mainFrame()->toHtml());continue;}\n"
"    if(cmd==\"text\"){reply(\"OK\",view.page()->mainFrame()->evaluateJavaScript(\"document.body.innerText\").toString());continue;}\n"
"    if(cmd==\"title\"){reply(\"OK\",view.title());continue;}\n"
"    if(cmd==\"url\"){reply(\"OK\",view.url().toString());continue;}\n"
"    if(cmd==\"resize\"){QStringList p=arg.split(' '); if(p.size()<2) reply(\"ERR\",\"resize need w h\"); else {view.resize(p[0].toInt(),p[1].toInt()); reply(\"OK\",arg);} continue;}\n"
"    if(cmd==\"wait\"){QEventLoop loop; QTimer::singleShot(arg.toInt()>0?arg.toInt():1,&loop,&QEventLoop::quit); loop.exec(); reply(\"OK\",arg); continue;}\n"
"    if(cmd==\"shot\"){QPixmap pix=view.grab(); if(pix.isNull()) reply(\"ERR\",\"grab failed\"); else if(!pix.save(arg,\"PNG\")) reply(\"ERR\",\"save failed\"); else reply(\"OK\",QString(\"%1x%2\").arg(pix.width()).arg(pix.height())); continue;}\n"
"    reply(\"ERR\",\"unknown command: \"+cmd);\n"
"  }\n"
"  return 0;\n"
"}\n";

static const char *QT_PRO = "QT += webkitwidgets\nCONFIG += console\nCONFIG -= app_bundle\nTARGET = okqtweb\nSOURCES += okqtweb.cpp\n";

static char *find_qmake(void) {
  const char *cands[] = {"qmake-qt5", "/usr/lib/qt5/bin/qmake", "qmake",
                         "/usr/lib/x86_64-linux-gnu/qt5/bin/qmake",
                         "/usr/lib/loongarch64-linux-gnu/qt5/bin/qmake", NULL};
  for (int i = 0; cands[i]; i++) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s -v >/tmp/.okqmake 2>&1", cands[i]);
    if (system(cmd) != 0) continue;
    FILE *f = fopen("/tmp/.okqmake", "r");
    if (!f) continue;
    char line[512];
    int ok = 0;
    while (fgets(line, sizeof(line), f))
      if (strstr(line, "Qt version 5")) ok = 1;
    fclose(f);
    unlink("/tmp/.okqmake");
    if (ok) return xstrdup(cands[i]);
  }
  return NULL;
}

static char *qt_host_path(void) {
  static char path[1024];
  if (path[0]) return path;
  char hash[24];
  strb all;
  strb_init(&all);
  strb_adds(&all, QT_CPP_SRC);
  strb_adds(&all, QT_PRO);
  unsigned char dig[20];
  sha1_buf(strb_str(&all), all.len, dig);
  strb_free(&all);
  char hex[48];
  hex_encode(dig, 20, hex);
  snprintf(hash, sizeof(hash), "%.12s", hex);
  const char *home = getenv("HOME");
  snprintf(path, sizeof(path), "%s/.cache/okwebview/qt-%s", home ? home : "/tmp", hash);
  return path;
}

char *ok_qt_build_host(int verbose) {
  char dir[1200];
  snprintf(dir, sizeof(dir), "%s", qt_host_path());
  char exe[1300];
  snprintf(exe, sizeof(exe), "%s/okqtweb", dir);
  if (access(exe, X_OK) == 0) return xstrdup(exe);
  char *qmake = find_qmake();
  if (!qmake) return NULL;
  char cmd[2000];
  snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", dir);
  if (system(cmd) != 0) { free(qmake); return NULL; }
  char src[1300], pro[1300];
  snprintf(src, sizeof(src), "%s/okqtweb.cpp", dir);
  snprintf(pro, sizeof(pro), "%s/okqtweb.pro", dir);
  FILE *f = fopen(src, "w");
  if (!f) { free(qmake); return NULL; }
  fputs(QT_CPP_SRC, f);
  fclose(f);
  f = fopen(pro, "w");
  if (!f) { free(qmake); return NULL; }
  fputs(QT_PRO, f);
  fclose(f);
  snprintf(cmd, sizeof(cmd),
           "cd '%s' && %s okqtweb.pro >%s 2>&1 && make -j2 >>%s 2>&1",
           dir, qmake, verbose ? "/dev/stderr" : "/dev/null",
           verbose ? "/dev/stderr" : "/dev/null");
  free(qmake);
  if (system(cmd) != 0) return NULL;
  if (access(exe, X_OK) != 0) return NULL;
  return xstrdup(exe);
}

int ok_qt_available(void) {
  /* 只有 qmake(Qt5) + QtWebKitWidgets 头都在才可用 */
  char *q = find_qmake();
  if (!q) return 0;
  free(q);
  const char *hdrs[] = {
    "/usr/include/x86_64-linux-gnu/qt5/QtWebKitWidgets/qwebview.h",
    "/usr/include/loongarch64-linux-gnu/qt5/QtWebKitWidgets/qwebview.h",
    "/usr/include/qt5/QtWebKitWidgets/qwebview.h", NULL};
  for (int i = 0; hdrs[i]; i++)
    if (access(hdrs[i], R_OK) == 0) return 1;
  return 0;
}

static char *unescape(const char *s) {
  strb b;
  strb_init(&b);
  for (size_t i = 0; s[i]; i++) {
    if (s[i] == '\\' && s[i + 1]) {
      if (s[i + 1] == 'n') { strb_addc(&b, '\n'); i++; continue; }
      if (s[i + 1] == 'r') { strb_addc(&b, '\r'); i++; continue; }
      if (s[i + 1] == '\\') { strb_addc(&b, '\\'); i++; continue; }
    }
    strb_addc(&b, s[i]);
  }
  char *r = strb_take(&b);
  return r;
}

static char *escape(const char *s) {
  strb b;
  strb_init(&b);
  for (size_t i = 0; s[i]; i++) {
    if (s[i] == '\\') strb_adds(&b, "\\\\");
    else if (s[i] == '\n') strb_adds(&b, "\\n");
    else if (s[i] == '\r') strb_adds(&b, "\\r");
    else strb_addc(&b, s[i]);
  }
  char *r = strb_take(&b);
  return r;
}

typedef struct {
  int in, out;
  pid_t pid;
  char title[1024];
  char url[2048];
  int verbose;
} qt_host;

static qt_host g_qt;

static int qt_send(qt_host *h, const char *line, char *out, size_t outlen) {
  if (!h->pid) {
    char *exe = ok_qt_build_host(h->verbose);
    if (!exe) return -1;
    int pin[2], pout[2];
    if (pipe(pin) != 0 || pipe(pout) != 0) { free(exe); return -1; }
    pid_t pid = fork();
    if (pid < 0) { free(exe); return -1; }
    if (pid == 0) {
      dup2(pin[0], 0);
      dup2(pout[1], 1);
      int devnull = open("/dev/null", 1);
      if (devnull >= 0) dup2(devnull, 2);
      close(pin[1]);
      close(pout[0]);
      setenv("QT_QPA_PLATFORM", getenv("QT_QPA_PLATFORM") ? getenv("QT_QPA_PLATFORM") : "offscreen", 1);
      if (!strcmp(getenv("QT_QPA_PLATFORM"), "offscreen")) unsetenv("DISPLAY");
      execl(exe, exe, (char *)NULL);
      _exit(127);
    }
    free(exe);
    close(pin[0]);
    close(pout[1]);
    h->pid = pid;
    h->in = pin[1];
    h->out = pout[0];
    set_nonblock(h->out);
  }
  char buf[8192];
  snprintf(buf, sizeof(buf), "%s\n", line);
  size_t len = strlen(buf), sent = 0;
  while (sent < len) {
    ssize_t w = write(h->in, buf + sent, len - sent);
    if (w <= 0) return -1;
    sent += (size_t)w;
  }
  /* 读一行应答 */
  strb resp;
  strb_init(&resp);
  for (;;) {
    char c;
    ssize_t r = read(h->out, &c, 1);
    if (r <= 0) break;
    if (c == '\n') break;
    strb_addc(&resp, c);
    if (resp.len > 4 * 1024 * 1024) break;
  }
  if (!resp.len) { strb_free(&resp); return -1; }
  const char *s = strb_str(&resp);
  if (strncmp(s, "OK ", 3)) {
    snprintf(out, outlen, "%s", s + (strncmp(s, "ERR ", 4) == 0 ? 4 : 0));
    strb_free(&resp);
    return -1;
  }
  char *un = unescape(s + 3);
  snprintf(out, outlen, "%s", un);
  free(un);
  strb_free(&resp);
  return 0;
}

/* ---- 后端接口实现 ---- */
static int qtb_open(view_t *v, const char *url) {
  (void)v;
  char full[2100];
  if (strstr(url, "://")) snprintf(full, sizeof(full), "%s", url);
  else snprintf(full, sizeof(full), "http://%s", url);
  char cmd[2200], out[1024];
  snprintf(cmd, sizeof(cmd), "load %s", full);
  if (qt_send(&g_qt, cmd, out, sizeof(out)) != 0) {
    printf("打开失败: %s\n", out);
    return -1;
  }
  snprintf(g_qt.title, sizeof(g_qt.title), "%s", out);
  if (qt_send(&g_qt, "url", out, sizeof(out)) == 0)
    snprintf(g_qt.url, sizeof(g_qt.url), "%s", out);
  printf("地址: %s\n", g_qt.url);
  printf("标题: %s\n", g_qt.title[0] ? g_qt.title : "(无)");
  return 0;
}

static const char *qtb_text(view_t *v) { (void)v; qt_send(&g_qt, "text", v_scratch(v), 8000); return v_scratch(v); }
static const char *qtb_html(view_t *v) { (void)v; qt_send(&g_qt, "html", v_scratch(v), 8000); return v_scratch(v); }
static const char *qtb_title(view_t *v) { (void)v; return g_qt.title; }
static const char *qtb_url(view_t *v) { (void)v; return g_qt.url; }

static const char *qtb_js(view_t *v, const char *expr) {
  (void)v;
  char *esc = escape(expr);
  char cmd[65536];
  snprintf(cmd, sizeof(cmd), "js %s", esc);
  free(esc);
  if (qt_send(&g_qt, cmd, v_scratch(v), 8000) != 0) return v_scratch(v);
  return v_scratch(v);
}

static const char *qtb_shot(view_t *v, const char *path) {
  (void)v;
  char cmd[2200];
  snprintf(cmd, sizeof(cmd), "wait 500");
  qt_send(&g_qt, cmd, v_scratch(v), 64);
  snprintf(cmd, sizeof(cmd), "shot %s", path);
  if (qt_send(&g_qt, cmd, v_scratch(v), 128) != 0) return v_scratch(v);
  return v_scratch(v);
}

static const char *qtb_wait(view_t *v, int ms) {
  (void)v;
  char cmd[64];
  snprintf(cmd, sizeof(cmd), "wait %d", ms > 0 ? ms : 1);
  qt_send(&g_qt, cmd, v_scratch(v), 64);
  return v_scratch(v);
}

static int qtb_post(view_t *v, int argc, char **argv) {
  (void)v; (void)argc; (void)argv;
  printf("qt 后端不支持直接 POST，请用表单命令 c 提交\n");
  return -1;
}

static int qtb_fill(view_t *v, const char *sel, const char *val) {
  char script[4096];
  snprintf(script, sizeof(script),
           "(function(){var e=document.querySelector('%s');if(!e)return 'not found';"
           "e.focus();e.value=decodeURIComponent('%s');"
           "e.dispatchEvent(new Event('input',{bubbles:true}));"
           "e.dispatchEvent(new Event('change',{bubbles:true}));return 'ok';})()", sel, val);
  const char *r = qtb_js(v, script);
  printf("%s\n", r);
  return 0;
}

static int qtb_click(view_t *v, const char *sel) {
  char script[4096];
  snprintf(script, sizeof(script),
           "(function(){var e=document.querySelector('%s');if(!e)return 'not found';"
           "e.click();return 'ok';})()", sel);
  printf("%s\n", qtb_js(v, script));
  return 0;
}

static void qtb_forms(view_t *v, int show_hidden) {
  (void)show_hidden;
  const char *txt = qtb_js(v,
      "(function(){var r=[],e=document.querySelectorAll('input,select,textarea,button');"
      "for(var i=0;i<e.length;i++){r.push((e[i].type||e[i].tagName.toLowerCase())+' '+(e[i].id||e[i].name||''));}"
      "return r.join('\\n');})()");
  printf("%s\n", txt && *txt && strcmp(txt, "null") ? txt : "没有可见输入元素");
}

static void qtb_links(view_t *v, int limit) {
  char script[1024];
  snprintf(script, sizeof(script),
      "(function(){var o=[],a=document.querySelectorAll('a[href]');"
      "for(var i=0;i<a.length&&i<%d;i++)o.push((i+1)+'. '+(a[i].textContent||'').trim()+' -> '+a[i].href);"
      "return o.join('\\n');})()", limit);
  const char *txt = qtb_js(v, script);
  printf("%s\n", txt && strcmp(txt, "null") ? txt : "");
}

static void qtb_cookies(view_t *v) { (void)v; printf("（qt 后端不暴露 Cookie 列表，Cookie 由 -c 文件维护）\n"); }

const backend_vt ok_qt_vt = {
  .name = "qt",
  .open = qtb_open,
  .text = qtb_text,
  .html = qtb_html,
  .title = qtb_title,
  .url = qtb_url,
  .forms = qtb_forms,
  .links = qtb_links,
  .js = qtb_js,
  .shot = qtb_shot,
  .wait = qtb_wait,
  .post = qtb_post,
  .fill = qtb_fill,
  .click = qtb_click,
  .cookies = qtb_cookies,
  .close = NULL,
};
