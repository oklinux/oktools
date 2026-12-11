CC      ?= gcc
CFLAGS  ?= -O2 -g -Wall -Wextra -std=c11 -D_GNU_SOURCE
LDFLAGS ?= -pthread
SRC     := src/util.c src/hash.c src/chacha.c src/curve.c src/keys.c src/seed.c src/udp.c src/punch.c src/link.c src/mux.c src/httpproxy.c src/dht.c src/btdht.c src/tcpstun.c src/server.c src/client.c src/cli.c src/small.c src/symnat.c src/holepunch.c src/tracker.c src/vhost.c src/netif.c src/ident.c src/udpstream.c src/upnp.c src/ctl.c src/daemon.c
OBJ     := $(SRC:.c=.o)
BIN     := okrpc

.PHONY: all clean install

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -Iinclude -o $@ $(OBJ) $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<

clean:
	rm -f $(OBJ) $(BIN)

PREFIX ?= /usr/local
install: $(BIN)
	install -D -m755 $(BIN) $(PREFIX)/bin/$(BIN)
