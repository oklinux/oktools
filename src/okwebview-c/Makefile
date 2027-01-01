# okwebview / okget（C 实现）
CC      ?= gcc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter
CPPFLAGS += -Iinclude -D_GNU_SOURCE
LDFLAGS ?=

# OpenSSL 探测：有头文件和库才启用 TLS，否则 HTTPS 退化为不可用（构建时明确提示）
HAVE_OPENSSL := $(shell printf '#include <openssl/ssl.h>\nint main(void){return 0;}\n' | \
                 $(CC) -x c - -o /dev/null -lssl -lcrypto >/dev/null 2>&1 && echo 1)
ifeq ($(HAVE_OPENSSL),1)
CPPFLAGS += -DHAVE_OPENSSL
LIBS     = -lssl -lcrypto -lpthread
else
$(warning 未找到 OpenSSL 开发包，HTTPS 将不可用)
LIBS     = -lpthread
endif

SRC_COMMON = src/util.c src/http.c src/page.c src/cookies.c
SRC_VIEW   = src/view.c src/qt_backend.c src/gtk_backend.c
SRC_GET    = src/get.c
SRC_PROTO  = src/bencode.c src/proto_okudp.c src/proto_bt.c src/proto_ed2k.c src/proto_lsd.c src/proto_dht.c src/proto_utp.c src/proto_ed2kshare.c

OBJ_COMMON = $(SRC_COMMON:.c=.o)
OBJ_PROTO  = $(SRC_PROTO:.c=.o)

BIN = okwebview okget

all: $(BIN)

okwebview: $(OBJ_COMMON) src/view.o src/qt_backend.o src/gtk_backend.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS) $(WEBKIT_LIBS)

okget: $(OBJ_COMMON) $(OBJ_PROTO) src/get.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS)

# webkit2gtk 探测（有就编真实 GTK 后端，没有就退化为不可用）
WEBKIT_CFLAGS := $(shell pkg-config --cflags webkit2gtk-4.1 2>/dev/null || pkg-config --cflags webkit2gtk-4.0 2>/dev/null)
WEBKIT_LIBS   := $(shell pkg-config --libs webkit2gtk-4.1 2>/dev/null || pkg-config --libs webkit2gtk-4.0 2>/dev/null)

src/gtk_backend.o: src/gtk_backend.c include/ok.h include/backend.h
	$(CC) $(CFLAGS) $(CPPFLAGS) $(if $(WEBKIT_CFLAGS),$(WEBKIT_CFLAGS) -DHAVE_WEBKIT) -c -o $@ $<

src/view.o src/qt_backend.o: src/view.c include/backend.h
$(OBJ_PROTO): include/okbencode.h

%.o: %.c include/ok.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJ_COMMON) $(OBJ_PROTO) src/view.o src/get.o src/qt_backend.o src/gtk_backend.o $(BIN)

PREFIX ?= /usr/local
install: all
	install -D -m 755 okwebview $(DESTDIR)$(PREFIX)/bin/okwebview
	install -D -m 755 okget $(DESTDIR)$(PREFIX)/bin/okget

.PHONY: all clean install
