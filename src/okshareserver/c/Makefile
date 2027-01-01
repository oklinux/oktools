# okshareserver C 实现构建（纯 C99 + POSIX + pthread，无外部依赖）
CC      ?= cc
CFLAGS  ?= -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter -pthread -Iinclude
LDFLAGS ?= -pthread -lz

SRC := src/util.c src/crypto.c src/bencode.c src/torrent.c src/serve.c \
       src/bt.c src/dht.c src/utp.c src/ed2k.c src/kad.c src/okudp.c src/main.c
OBJ := $(SRC:.c=.o)
BIN := okshareserver

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

%.o: %.c include/okss.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(BIN)

.PHONY: all clean
