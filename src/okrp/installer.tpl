#!/bin/sh
# okrp 安装包 —— 单文件自解压（POSIX sh），包内只有 C 源码，目标机现场编译。
#
#   ./okrp-install-<ver> build             编译 + 安装 + 装服务 + 启动
#   ./okrp-install-<ver> build --prefix /opt/okrp
#   ./okrp-install-<ver> build --no-start  只装不启
#   ./okrp-install-<ver> remove            停服务、删单元、删二进制（配置与密钥保留）
#   ./okrp-install-<ver> remove --purge    连配置与密钥一起删
#
set -e

VERSION="__VERSION__"
PREFIX=""
NO_START=0
PURGE=0
CMD="${1:-}"
[ $# -gt 0 ] && shift

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --no-start) NO_START=1; shift ;;
        --purge) PURGE=1; shift ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) echo "未知参数 $1" >&2; exit 2 ;;
    esac
done

self=$0
case "$self" in
    */*) ;;
    *) self="./$self" ;;
esac

if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" = 0 ]; then PREFIX=/usr/local; else PREFIX="$HOME/.local"; fi
fi
BINDIR="$PREFIX/bin"
WORK="${OKRP_WORKBASE:-${TMPDIR:-/tmp}/okrp-build-$$}"

unpack() {
    rm -rf "$WORK"
    mkdir -p "$WORK"
    line=$(awk '/^__PAYLOAD_BELOW__$/ {print NR + 1; exit}' "$self")
    tail -n +"$line" "$self" | base64 -d | tar xzf - -C "$WORK"
}

install_svc() {
    if [ "$(id -u)" != 0 ]; then
        echo "非 root：跳过开机自启，需要时用 root 再跑一次 build"
        return 0
    fi
    cmdline="$BINDIR/okrpc -f"
    if [ -d /run/systemd/system ]; then
        unit=/etc/systemd/system/okrp.service
        cat > "$unit" <<EOF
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
EOF
        systemctl daemon-reload
        systemctl enable okrp.service
        [ "$NO_START" = 1 ] || systemctl restart okrp.service
    else
        init=/etc/init.d/okrp
        cat > "$init" <<EOF
#!/bin/sh
case "\$1" in
  start) $cmdline >/dev/null 2>&1 & ;;
  stop) $BINDIR/okrpc stop ;;
  restart) $BINDIR/okrpc restart ;;
  status) $BINDIR/okrpc status ;;
esac
EOF
        chmod 0755 "$init"
        for lv in 2 3 4 5; do
            [ -e "/etc/rc$lv.d/S99okrp" ] || ln -sf "$init" "/etc/rc$lv.d/S99okrp"
        done
        [ "$NO_START" = 1 ] || "$init" start
    fi
}

case "$CMD" in
    build)
        echo "okrp $VERSION → $BINDIR"
        unpack
        ( cd "$WORK" && make -B >"$WORK/build.log" 2>&1 ) || {
            echo "编译失败，日志：$WORK/build.log" >&2
            tail -20 "$WORK/build.log" >&2
            exit 1
        }
        mkdir -p "$BINDIR"
        cp -f "$WORK/okrpc" "$BINDIR/okrpc"
        chmod 0755 "$BINDIR/okrpc"
        if [ -f "$WORK/okrp" ]; then cp -f "$WORK/okrp" "$BINDIR/okrp"; chmod 0755 "$BINDIR/okrp"; fi
        install_svc
        echo "完成：$BINDIR/okrpc"
        ;;
    remove)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now okrp.service >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/okrp.service
            systemctl daemon-reload >/dev/null 2>&1 || true
        else
            if [ -x /etc/init.d/okrp ]; then /etc/init.d/okrp stop >/dev/null 2>&1 || true; fi
            rm -f /etc/init.d/okrp
        fi
        for lv in 2 3 4 5; do rm -f "/etc/rc$lv.d/S99okrp"; done
        rm -f "$BINDIR/okrpc" "$BINDIR/okrp"
        if [ "$PURGE" = 1 ]; then rm -rf /etc/okrp "$HOME/.okrp"; fi
        echo "已卸载"
        ;;
    *)
        echo "用法：$0 build|remove [--prefix DIR] [--no-start] [--purge]" >&2
        exit 2
        ;;
esac
exit 0

__PAYLOAD_BELOW__
