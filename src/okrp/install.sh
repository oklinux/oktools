#!/bin/sh
# okrp 安装脚本 —— 纯 POSIX sh，不需要 Python
#
#   ./install.sh                  装到 /usr/local/bin
#   ./install.sh --prefix /opt/okrp
#   ./install.sh --systemd        额外装 systemd 单元并启用
#   ./install.sh --uninstall
set -e

PREFIX=/usr/local
DO_SYSTEMD=0
UNINSTALL=0
UNIT=/etc/systemd/system/okrp.service

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX=$2; shift 2 ;;
        --systemd) DO_SYSTEMD=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
        *) echo "未知参数 $1" >&2; exit 2 ;;
    esac
done

HERE=${0%/*}
[ "$HERE" = "$0" ] && HERE=.

if [ "$UNINSTALL" = 1 ]; then
    "$PREFIX/bin/okrpc" stop >/dev/null 2>&1 || true
    if [ -f "$UNIT" ]; then
        if command -v systemctl >/dev/null 2>&1; then
            systemctl disable --now okrp.service >/dev/null 2>&1 || true
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        rm -f "$UNIT"
    fi
    rm -f "$PREFIX/bin/okrpc" "$PREFIX/bin/okrp"
    echo "已卸载"
    exit 0
fi

# 架构自检：别把 aarch64 的二进制装到 x86_64 上
ARCH=$(uname -m)
if [ -x "$HERE/okrpc" ]; then
    BINARCH=$(od -An -j18 -N2 -tx1 "$HERE/okrpc" 2>/dev/null | tr -d ' \n')
    case "$ARCH" in
        x86_64)      WANT=3e00 ;;
        aarch64)     WANT=b700 ;;
        loongarch64) WANT=0201 ;;
        riscv64)     WANT=f300 ;;
        *)           WANT="" ;;
    esac
    if [ -n "$WANT" ] && [ "$BINARCH" != "$WANT" ]; then
        echo "包装的是 $BINARCH（ELF e_machine），本机 $ARCH 需要 $WANT —— 架构不符，拒绝安装" >&2
        exit 1
    fi
fi

if [ ! -w "$PREFIX/bin" ] 2>/dev/null; then
    [ -f "$PREFIX/bin" ] || mkdir -p "$PREFIX/bin" 2>/dev/null || true
fi
if [ ! -w "$PREFIX/bin" ]; then
    echo "$PREFIX/bin 不可写，用 sudo 再跑一次" >&2
    exit 1
fi

install -m 0755 "$HERE/okrpc" "$PREFIX/bin/okrpc"
install -m 0755 "$HERE/okrp"  "$PREFIX/bin/okrp"
echo "已安装 $PREFIX/bin/okrpc 与 $PREFIX/bin/okrp"

if [ "$DO_SYSTEMD" = 1 ]; then
    if [ -d /run/systemd/system ]; then
        sed "s#/usr/local/bin#$PREFIX/bin#g" "$HERE/systemd/okrp.service" > "$UNIT" 2>/dev/null || {
            printf '[Unit]\nDescription=okrp tunnel daemon (C)\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=%s/bin/okrpc startsys\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n' "$PREFIX" > "$UNIT"
        }
        systemctl daemon-reload
        systemctl enable --now okrp.service
        echo "已装 systemd 单元 $UNIT"
    else
        cat > /etc/init.d/okrp <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides: okrp
# Required-Start: \$network
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
### END INIT INFO
case "\$1" in
  start)   $PREFIX/bin/okrpc startsys >/dev/null 2>&1 & ;;
  stop)    $PREFIX/bin/okrpc stop ;;
  restart) $PREFIX/bin/okrpc restart ;;
  status)  $PREFIX/bin/okrpc status ;;
esac
EOF
        chmod 0755 /etc/init.d/okrp
        echo "无 systemd，已装 SysV /etc/init.d/okrp"
    fi
fi

echo
echo "下一步：okrpc start   然后 okrpc status"
