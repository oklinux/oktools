#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okwebview / okget 单文件安装包生成器（heredoc 明文形态）。

两个包完全独立：各自内嵌自己需要的源码、各自的 Makefile，各自现场编译、
各自用编出来的二进制替换自身。shared 源码（util/http/ok.h）在两个包里各存一份。

  python3 pack.py            生成 dist/okwebview 与 dist/okget
  python3 pack.py list       看已生成的包
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "dist")
VER = "0.5.0"
MARK = "__OK_EOF__"

HEAD = '''#!/bin/bash
# %(bin)s 单文件安装包 %(ver)s：源码内嵌，目标机现场编译，编译后用二进制替换自身
# 用法：./%(bin)s [参数...]    首次运行会先编译安装，再以同样参数运行真正的二进制
set -e

SELF=$(basename "$0")
SELF_PATH=$(readlink -f "$0" 2>/dev/null || echo "$0")
WORK="${TMPDIR:-/tmp}/${SELF}.build"
# 未显式指定 PREFIX 时：root 装 /usr/local，普通用户装 ~/.local（与 okrp 一致）
if [ -z "${PREFIX:-}" ]; then
    if [ "$(id -u)" = "0" ]; then PREFIX=/usr/local; else PREFIX="$HOME/.local"; fi
fi
BIN=%(bin)s

# 自替换没成功时会再回到脚本一次：直接走已装好的二进制，避免重复编译
if [ "${OK_TRAMPOLINE:-0}" = "1" ]; then
    exec "$PREFIX/bin/$BIN" "$@"
fi

rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"
mkdir -p src include

'''

TAIL = '''
make -j"$(nproc 2>/dev/null || echo 2)"
make install PREFIX="$PREFIX"

# 用编出来的二进制原子覆盖本文件，下次运行直接是原生二进制
REPLACED=0
if [ -w "$SELF_PATH" ]; then
    stage="${SELF_PATH}.new.$$"
    if cp -f "$BIN" "$stage" && chmod 755 "$stage" && mv -f "$stage" "$SELF_PATH"; then
        REPLACED=1
    fi
fi

[ "${KEEP:-0}" = "1" ] || rm -rf "$WORK"

if [ "$REPLACED" = "1" ]; then
    OK_TRAMPOLINE=1 exec "$SELF_PATH" "$@"
fi
exec "$PREFIX/bin/$BIN" "$@"
'''

MAKE_COMMON = '''CC      ?= gcc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter
CPPFLAGS += -Iinclude -D_GNU_SOURCE
LDFLAGS ?=
PREFIX  ?= /usr/local

HAVE_OPENSSL := $(shell printf '#include <openssl/ssl.h>\\nint main(void){return 0;}\\n' | \\
                 $(CC) -x c - -o /dev/null -lssl -lcrypto >/dev/null 2>&1 && echo 1)
ifeq ($(HAVE_OPENSSL),1)
CPPFLAGS += -DHAVE_OPENSSL
LIBS     = -lssl -lcrypto -lpthread
else
$(warning 未找到 OpenSSL 开发包，HTTPS 将不可用)
LIBS     = -lpthread
endif

'''

MAKE_VIEW = MAKE_COMMON + '''WEBKIT_CFLAGS := $(shell pkg-config --cflags webkit2gtk-4.1 2>/dev/null || pkg-config --cflags webkit2gtk-4.0 2>/dev/null)
WEBKIT_LIBS   := $(shell pkg-config --libs webkit2gtk-4.1 2>/dev/null || pkg-config --libs webkit2gtk-4.0 2>/dev/null)

OBJ = src/util.o src/http.o src/page.o src/cookies.o src/view.o src/qt_backend.o src/gtk_backend.o

all: okwebview

okwebview: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LIBS) $(WEBKIT_LIBS)

src/gtk_backend.o: src/gtk_backend.c include/ok.h include/backend.h
	$(CC) $(CFLAGS) $(CPPFLAGS) $(if $(WEBKIT_CFLAGS),$(WEBKIT_CFLAGS) -DHAVE_WEBKIT) -c -o $@ $<

src/view.o src/qt_backend.o: include/backend.h

%.o: %.c include/ok.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

install: all
	install -Dm755 okwebview $(DESTDIR)$(PREFIX)/bin/okwebview

clean:
	rm -f $(OBJ) okwebview

.PHONY: all install clean
'''

MAKE_GET = MAKE_COMMON + '''OBJ = src/util.o src/http.o src/bencode.o src/proto_okudp.o src/proto_bt.o \\
      src/proto_ed2k.o src/proto_lsd.o src/proto_dht.o src/proto_utp.o \\
      src/proto_ed2kshare.o src/get.o

all: okget

okget: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LIBS)

src/bencode.o src/proto_okudp.o src/proto_bt.o src/proto_lsd.o src/proto_dht.o src/proto_utp.o src/proto_ed2kshare.o: include/okproto.h include/okbencode.h

%.o: %.c include/ok.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

install: all
	install -Dm755 okget $(DESTDIR)$(PREFIX)/bin/okget

clean:
	rm -f $(OBJ) okget

.PHONY: all install clean
'''

PKGS = [
    {
        "bin": "okwebview",
        "makefile": MAKE_VIEW,
        "files": [
            "include/ok.h", "include/backend.h",
            "src/util.c", "src/http.c", "src/page.c", "src/cookies.c",
            "src/view.c", "src/qt_backend.c", "src/gtk_backend.c",
        ],
    },
    {
        "bin": "okget",
        "makefile": MAKE_GET,
        "files": [
            "include/ok.h", "include/okproto.h", "include/okbencode.h",
            "src/util.c", "src/http.c", "src/bencode.c",
            "src/proto_okudp.c", "src/proto_bt.c", "src/proto_ed2k.c",
            "src/proto_lsd.c", "src/proto_dht.c", "src/proto_utp.c",
            "src/proto_ed2kshare.c", "src/get.c",
        ],
    },
]


def emit(pkg):
    os.makedirs(DIST, exist_ok=True)
    out = os.path.join(DIST, pkg["bin"])
    with open(out, "w", encoding="utf-8") as f:
        f.write(HEAD % {"bin": pkg["bin"], "ver": VER})
        for rel in pkg["files"]:
            src = os.path.join(ROOT, rel)
            with open(src, encoding="utf-8") as sf:
                body = sf.read()
            f.write("tee %s <<'%s' >/dev/null\n" % (rel, MARK))
            f.write(body if body.endswith("\n") else body + "\n")
            f.write("%s\n\n" % MARK)
        f.write("tee Makefile <<'%s' >/dev/null\n" % MARK)
        f.write(pkg["makefile"])
        f.write("%s\n" % MARK)
        f.write(TAIL)
    os.chmod(out, 0o755)
    size = os.path.getsize(out)
    print("✓ %-40s %8.1f KB  (%d 个源文件)" % (out, size / 1024.0, len(pkg["files"])))
    return out


def main(argv):
    if len(argv) > 1 and argv[1] == "list":
        if not os.path.isdir(DIST):
            print("还没有包，先 python3 pack.py")
            return 0
        for name in sorted(os.listdir(DIST)):
            p = os.path.join(DIST, name)
            print("%-20s %8.1f KB" % (name, os.path.getsize(p) / 1024.0))
        return 0
    for pkg in PKGS:
        emit(pkg)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
