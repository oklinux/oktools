/* punch.c —— TCP 打洞：同时打开（simopen）与混合打洞，逻辑对齐 okrp_p2p.py */
#include "okrp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static int resolve(const char *host, int port, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa->sin_addr) == 1) return 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) return -1;
    sa->sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    return 0;
}

/* 同时打开：bind 固定端口后反复 connect，两端 SYN 交叉由内核完成握手 */
int ok_tcp_simopen(int port, const char *host, int timeout_ms)
{
    struct sockaddr_in peer;
    if (resolve(host, port, &peer) != 0) return -1;
    long deadline = now_ms() + timeout_ms;

    while (now_ms() < deadline) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in local;
        memset(&local, 0, sizeof local);
        local.sin_family = AF_INET;
        local.sin_port = htons((uint16_t)port);
        if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) { close(fd); usleep(200000); continue; }
        fcntl(fd, F_SETFL, O_NONBLOCK);
        int rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
        if (rc == 0) return fd;
        if (errno != EINPROGRESS) { close(fd); usleep(200000); continue; }

        fd_set wf;
        struct timeval tv = {1, 0};
        FD_ZERO(&wf); FD_SET(fd, &wf);
        int sel = select(fd + 1, NULL, &wf, NULL, &tv);
        if (sel > 0) {
            int err = 0;
            socklen_t el = sizeof err;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
            if (err == 0) {
                struct sockaddr_in got;
                socklen_t gl = sizeof got;
                if (getpeername(fd, (struct sockaddr *)&got, &gl) == 0) {
                    fcntl(fd, F_SETFL, 0);
                    return fd;
                }
            }
        }
        close(fd);
        usleep(200000);
    }
    return -1;
}

/* 混合打洞：同端口既 listen 又 connect，谁先成功用谁 */
int ok_tcp_punch(int port, const char *host, int timeout_ms)
{
    struct sockaddr_in peer;
    if (resolve(host, port, &peer) != 0) return -1;

    int lis = socket(AF_INET, SOCK_STREAM, 0);
    if (lis < 0) return -1;
    int one = 1;
    setsockopt(lis, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in local;
    memset(&local, 0, sizeof local);
    local.sin_family = AF_INET;
    local.sin_port = htons((uint16_t)port);
    if (bind(lis, (struct sockaddr *)&local, sizeof local) != 0 || listen(lis, 4) != 0) {
        close(lis);
        return -1;
    }
    fcntl(lis, F_SETFL, O_NONBLOCK);

    int out = -1;
    long deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        if (out < 0) {
            out = socket(AF_INET, SOCK_STREAM, 0);
            if (out >= 0) {
                int o2 = 1;
                setsockopt(out, SOL_SOCKET, SO_REUSEADDR, &o2, sizeof o2);
                fcntl(out, F_SETFL, O_NONBLOCK);
                if (connect(out, (struct sockaddr *)&peer, sizeof peer) != 0 && errno != EINPROGRESS) {
                    close(out); out = -1;
                }
            }
        }
        fd_set rf, wf;
        FD_ZERO(&rf); FD_ZERO(&wf);
        FD_SET(lis, &rf);
        int maxfd = lis;
        if (out >= 0) { FD_SET(out, &wf); if (out > maxfd) maxfd = out; }
        struct timeval tv = {0, 200000};
        int sel = select(maxfd + 1, &rf, &wf, NULL, &tv);
        if (sel <= 0) continue;

        if (FD_ISSET(lis, &rf)) {
            int c = accept(lis, NULL, NULL);
            if (c >= 0) {
                fcntl(c, F_SETFL, 0);
                if (out >= 0) close(out);
                close(lis);
                return c;
            }
        }
        if (out >= 0 && FD_ISSET(out, &wf)) {
            int err = 0;
            socklen_t el = sizeof err;
            getsockopt(out, SOL_SOCKET, SO_ERROR, &err, &el);
            if (err == 0) {
                struct sockaddr_in got;
                socklen_t gl = sizeof got;
                if (getpeername(out, (struct sockaddr *)&got, &gl) == 0) {
                    fcntl(out, F_SETFL, 0);
                    close(lis);
                    return out;
                }
            }
            close(out);
            out = -1;
        }
    }
    if (out >= 0) close(out);
    close(lis);
    return -1;
}
