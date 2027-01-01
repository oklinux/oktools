/* 后端公共定义：okwebview 主程序与 qt/gtk/http 后端共用 */
#ifndef OK_BACKEND_H
#define OK_BACKEND_H

#include "ok.h"

typedef struct view view_t;

typedef struct backend_vt {
  const char *name;
  int (*open)(view_t *, const char *url);
  const char *(*text)(view_t *);
  const char *(*html)(view_t *);
  const char *(*title)(view_t *);
  const char *(*url)(view_t *);
  void (*forms)(view_t *, int show_hidden);
  void (*links)(view_t *, int limit);
  const char *(*js)(view_t *, const char *expr);
  const char *(*shot)(view_t *, const char *path);
  const char *(*wait)(view_t *, int ms);
  int (*post)(view_t *, int argc, char **argv);
  int (*fill)(view_t *, const char *selector, const char *value);
  int (*click)(view_t *, const char *selector);
  void (*cookies)(view_t *);
  void (*close)(view_t *);
} backend_vt;

struct view {
  const backend_vt *vt;
  char *cur_url;
  strb raw;
  html_doc doc;
  cookie_jar jar;
  int insecure;
  const char *cookie_file;
  strb scratch;
};

char *v_scratch(view_t *v);

/* 各后端 */
extern const backend_vt ok_qt_vt;
extern const backend_vt ok_gtk_vt;
int ok_qt_available(void);
int ok_gtk_available(void);
char *ok_qt_build_host(int verbose);

#endif
