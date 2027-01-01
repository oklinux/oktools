# okwebview / okget（C 实现）
CC      ?= gcc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter
CPPFLAGS += -Iinclude -D_GNU_SOURCE
LDFLAGS ?=
LIBS     = -lssl -lcrypto -lpthread

SRC_COMMON = src/util.c src/http.c src/page.c src/cookies.c
SRC_VIEW   = src/view.c
SRC_GET    = src/get.c
SRC_PROTO  = src/proto_okudp.c src/proto_bt.c src/proto_ed2k.c

OBJ_COMMON = $(SRC_COMMON:.c=.o)
OBJ_PROTO  = $(SRC_PROTO:.c=.o)

BIN = okwebview okget

all: $(BIN)

okwebview: $(OBJ_COMMON) src/view.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS)

okget: $(OBJ_COMMON) $(OBJ_PROTO) src/get.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS)

%.o: %.c include/ok.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJ_COMMON) $(OBJ_PROTO) src/view.o src/get.o $(BIN)

install: all
	install -D -m 755 okwebview $(DESTDIR)/usr/bin/okwebview
	install -D -m 755 okget $(DESTDIR)/usr/bin/okget

.PHONY: all clean install
