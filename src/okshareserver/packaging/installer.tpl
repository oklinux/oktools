#!/bin/bash
# okshareserver __VERSION__ 单文件安装包：C 源码全部内嵌在下面的 heredoc 里，目标机现场编译，
# 编好后用二进制替换本文件，之后直接以原生二进制运行。
#
#   ./okshareserver-install-__VERSION__                  编译安装（root 时装配置与服务）后替换自身
#   ./okshareserver-install-__VERSION__ build [--prefix D] [--no-start]
#   ./okshareserver-install-__VERSION__ remove [--purge] 卸载（本文件被替换成二进制后不再可用）
#   ./okshareserver-install-__VERSION__ <其它参数>       先装好并替换自身，再把参数交给 okshareserver
set -e

VERSION="__VERSION__"
BIN=okshareserver
SELF_PATH=$(readlink -f "$0" 2>/dev/null || echo "$0")
SELF=$(basename "$0")
WORK="${TMPDIR:-/tmp}/${SELF}.build.$$"
PREFIX="${PREFIX:-}"
NO_START=0
PURGE=0
CMD=""
CONF=/etc/okshareserver.conf

case "${1:-}" in
    build)  CMD=build;  shift ;;
    remove) CMD=remove; shift ;;
esac

ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)   PREFIX="$2"; shift 2 ;;
        --no-start) NO_START=1; shift ;;
        --purge)    PURGE=1; shift ;;
        -h|--help)  sed -n '2,9p' "$0"; exit 0 ;;
        *)          ARGS+=("$1"); shift ;;
    esac
done

# 未显式指定 PREFIX 时：root 装 /usr/local，普通用户装 ~/.local
if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" = "0" ]; then PREFIX=/usr/local; else PREFIX="$HOME/.local"; fi
fi
BINDIR="$PREFIX/bin"
MANDIR=$([ "$(id -u)" = "0" ] && echo /usr/share/man/man1 || echo "$PREFIX/share/man/man1")

# 自替换后再回到本文件时：直接走已装好的二进制，不再编译
if [ "${OKSS_TRAMPOLINE:-0}" = "1" ]; then
    exec "$BINDIR/$BIN" "$@"
fi

install_conf() {
    if [ "$(id -u)" != "0" ]; then
        CONF="$PREFIX/etc/okshareserver.conf"
        mkdir -p "$PREFIX/etc"
    fi
    if [ -f "$CONF" ]; then
        echo "保留已有配置 $CONF"
    else
        mkdir -p "$(dirname "$CONF")"
        install -m600 "$WORK/etc/okshareserver.conf" "$CONF"
        echo "已写入默认配置 $CONF"
    fi
}

install_svc() {
    if [ "$(id -u)" != "0" ]; then
        echo "非 root：跳过开机自启，需要时用 root 再跑一次 build"
        return 0
    fi
    cmdline="$BINDIR/okshareserver serve"
    if [ -d /run/systemd/system ]; then
        unit=/etc/systemd/system/okshareserver.service
        sed "s#^ExecStart=.*#ExecStart=$cmdline#" "$WORK/etc/okshareserver.service" > "$unit"
        systemctl daemon-reload
        systemctl enable okshareserver.service
        [ "$NO_START" = "1" ] || systemctl restart okshareserver.service
    else
        init=/etc/init.d/okshareserver
        sed -e "s#^DAEMON=.*#DAEMON=$BINDIR/okshareserver#" \
            -e "s#^CONFIG=.*#CONFIG=$CONF#" \
            "$WORK/etc/okshareserver.init" > "$init"
        chmod 0755 "$init"
        for lv in 2 3 4 5; do
            [ -e "/etc/rc$lv.d/S99okshareserver" ] || ln -sf "$init" "/etc/rc$lv.d/S99okshareserver"
        done
        [ "$NO_START" = "1" ] || "$init" start
    fi
}

uninstall() {
    if [ -d /run/systemd/system ]; then
        systemctl disable --now okshareserver.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/okshareserver.service
        systemctl daemon-reload >/dev/null 2>&1 || true
    else
        if [ -x /etc/init.d/okshareserver ]; then /etc/init.d/okshareserver stop >/dev/null 2>&1 || true; fi
        rm -f /etc/init.d/okshareserver
    fi
    for lv in 2 3 4 5; do rm -f "/etc/rc$lv.d/S99okshareserver"; done
    rm -f "$BINDIR/$BIN"
    if [ "$PURGE" = "1" ]; then
        rm -f "$CONF" "$MANDIR/okshareserver.1.gz" /usr/share/man/man1/okshareserver.1.gz
        rm -rf "$PREFIX/share" 2>/dev/null || true
        rmdir "$PREFIX/etc" "$BINDIR" "$PREFIX" 2>/dev/null || true
    fi
    echo "已卸载"
}

if [ "$CMD" = "remove" ]; then
    uninstall
    exit 0
fi

# ---- 把内嵌源码铺到工作目录 ----
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"
mkdir -p src include etc

__FILES__

# ---- 现场编译 ----
if ! make -j"$(nproc 2>/dev/null || echo 2)" > build.log 2>&1; then
    echo "编译失败，日志：$WORK/build.log" >&2
    tail -20 build.log >&2
    exit 1
fi
[ -x "$BIN" ] || { echo "编译没有产出 $BIN" >&2; exit 1; }

mkdir -p "$BINDIR"
install -m755 "$BIN" "$BINDIR/$BIN"
mkdir -p "$MANDIR"
gzip -9nf -c "$WORK/etc/okshareserver.1" > "$MANDIR/okshareserver.1.gz"
install_conf
install_svc
echo "已安装：$BINDIR/$BIN（$("$BINDIR/$BIN" version 2>/dev/null || echo "$VERSION")）"

# ---- 用二进制替换本文件，之后就是原生程序 ----
if install -m755 "$WORK/$BIN" "$SELF_PATH.oknew.$$" 2>/dev/null && mv -f "$SELF_PATH.oknew.$$" "$SELF_PATH" 2>/dev/null; then
    cd /
    rm -rf "$WORK"
    OKSS_TRAMPOLINE=1 exec "$SELF_PATH" ${ARGS[@]+"${ARGS[@]}"}
fi
rm -f "$SELF_PATH.oknew.$$" 2>/dev/null || true

cd /
rm -rf "$WORK"
echo "本文件不可自替换（只读或权限不足），改用：$BINDIR/$BIN" >&2
exec "$BINDIR/$BIN" ${ARGS[@]+"${ARGS[@]}"}
