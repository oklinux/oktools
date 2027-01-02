#!/bin/bash
# okrp __VERSION__ 单文件安装包：C 源码全部内嵌在下面的 heredoc 里，目标机现场编译，
# 编好后用二进制替换本文件，之后直接以原生二进制运行。
#
#   ./okrp-install-__VERSION__                     编译安装（root 时顺便装服务）后替换自身
#   ./okrp-install-__VERSION__ build [--prefix D] [--no-start]
#   ./okrp-install-__VERSION__ remove [--purge]    卸载（转交 okrpc remove，二进制里实现）
#   ./okrp-install-__VERSION__ <其它参数>          先装好并替换自身，再把参数交给 okrpc
set -e

VERSION="__VERSION__"
BIN=okrpc
SELF_PATH=$(readlink -f "$0" 2>/dev/null || echo "$0")
SELF=$(basename "$0")
WORK="${TMPDIR:-/tmp}/${SELF}.build.$$"
PREFIX="${PREFIX:-}"
NO_START=0
PURGE=0
CMD=""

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

# 自替换后再回到本文件时：直接走已装好的二进制，不再编译
if [ "${OKRP_TRAMPOLINE:-0}" = "1" ]; then
    exec "$BINDIR/$BIN" "$@"
fi

install_svc() {
    if [ "$(id -u)" != "0" ]; then
        echo "非 root：跳过开机自启，需要时用 root 再跑一次 build"
        return 0
    fi
    cmdline="$BINDIR/okrpc -f"
    if [ -d /run/systemd/system ]; then
        unit=/etc/systemd/system/okrp.service
        cat > "$unit" <<UNIT
[Unit]
Description=okrp tunnel daemon (C)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$cmdline
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload || true
        systemctl enable okrp.service || true
        [ "$NO_START" = "1" ] || systemctl restart okrp.service || true
    else
        init=/etc/init.d/okrp
        cat > "$init" <<INIT
#!/bin/sh
case "\$1" in
  start) $cmdline >/dev/null 2>&1 & ;;
  stop) $BINDIR/okrpc stop ;;
  restart) $BINDIR/okrpc restart ;;
  status) $BINDIR/okrpc status ;;
esac
INIT
        chmod 0755 "$init"
        for lv in 2 3 4 5; do
            [ -e "/etc/rc$lv.d/S99okrp" ] || ln -sf "$init" "/etc/rc$lv.d/S99okrp"
        done
        [ "$NO_START" = "1" ] || "$init" start
    fi
}

# 卸载逻辑在 C 里（okrpc remove），脚本只负责转交：这样自替换成二进制后照样能卸
if [ "$CMD" = "remove" ]; then
    if [ -x "$BINDIR/$BIN" ]; then
        if [ "$PURGE" = "1" ]; then exec "$BINDIR/$BIN" remove --purge; fi
        exec "$BINDIR/$BIN" remove
    fi
    echo "没装：$BINDIR/$BIN 不存在，无需卸载" >&2
    exit 0
fi

# ---- 把内嵌源码铺到工作目录 ----
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"
mkdir -p src include

__FILES__

# ---- 现场编译 ----
if ! make -j"$(nproc 2>/dev/null || echo 2)" > build.log 2>&1; then
    echo "编译失败，日志：$WORK/build.log" >&2
    tail -20 build.log >&2
    exit 1
fi
[ -x okrpc ] || { echo "编译没有产出 okrpc" >&2; exit 1; }

mkdir -p "$BINDIR"
install -m755 okrpc "$BINDIR/okrpc"
if [ -f okrp ]; then install -m755 okrp "$BINDIR/okrp"; fi
install_svc
echo "已安装：$BINDIR/okrpc（$VERSION）"

# ---- 用二进制替换本文件，之后就是原生程序 ----
if install -m755 "$WORK/okrpc" "$SELF_PATH.oknew.$$" 2>/dev/null && mv -f "$SELF_PATH.oknew.$$" "$SELF_PATH" 2>/dev/null; then
    cd /
    rm -rf "$WORK"
    OKRP_TRAMPOLINE=1 exec "$SELF_PATH" ${ARGS[@]+"${ARGS[@]}"}
fi
rm -f "$SELF_PATH.oknew.$$" 2>/dev/null || true

cd /
rm -rf "$WORK"
echo "本文件不可自替换（只读或权限不足），改用：$BINDIR/$BIN" >&2
exec "$BINDIR/$BIN" ${ARGS[@]+"${ARGS[@]}"}
