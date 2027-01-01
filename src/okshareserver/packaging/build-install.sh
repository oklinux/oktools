#!/bin/sh
# 生成单文件安装包 okshareserver-install-<ver>（okrp 风格）：
#   单文件 POSIX sh 自解压，包内只有 C 源码，目标机现场编译，运行零解释器依赖。
# 用法：src/okshareserver/packaging/build-install.sh [版本号]
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
PKG=src/okshareserver/packaging
CB=src/okshareserver/c

VER=${1:-$(sh -c "$CB/okshareserver version" 2>/dev/null || echo 0.1.0)}
OUT="okshareserver-install-$VER"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# 包内布局：顶层 Makefile（make 直接出 ./okshareserver）+ 配置/服务/手册
mkdir -p "$WORK/payload"
cp -a "$CB/Makefile" "$CB/include" "$CB/src" "$WORK/payload/"
rm -f "$WORK"/payload/src/*.o "$WORK/payload/okshareserver"
cp -a "$CB/README.md" "$WORK/payload/README.md"
mkdir -p "$WORK/payload/etc"
cp -a "$PKG/okshareserver.conf" "$WORK/payload/etc/okshareserver.conf"
cp -a "$PKG/okshareserver.1" "$WORK/payload/etc/okshareserver.1"
cp -a "$PKG/okshareserver.service" "$WORK/payload/etc/okshareserver.service"
cp -a "$PKG/okshareserver.init" "$WORK/payload/etc/okshareserver.init"

tar czf "$WORK/payload.tar.gz" -C "$WORK/payload" .

{
cat <<'HEADER'
#!/bin/sh
# okshareserver 安装包 —— 单文件自解压（POSIX sh），包内只有 C 源码，目标机现场编译。
#
#   ./okshareserver-install-<ver> build             编译 + 安装 + 装服务 + 启动
#   ./okshareserver-install-<ver> build --prefix /opt/okss
#   ./okshareserver-install-<ver> build --no-start  只装不启
#   ./okshareserver-install-<ver> remove            停服务、删单元、删二进制（配置保留）
#   ./okshareserver-install-<ver> remove --purge    连配置一起删
#
set -e
HEADER
cat <<EOF
VERSION="$VER"
EOF
cat <<'BODY'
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
CONF=/etc/okshareserver.conf
WORK="${OKSS_WORKBASE:-${TMPDIR:-/tmp}/okss-build-$$}"

unpack() {
    rm -rf "$WORK"
    mkdir -p "$WORK"
    line=$(awk '/^__PAYLOAD_BELOW__$/ {print NR + 1; exit}' "$self")
    tail -n +"$line" "$self" | base64 -d | tar xzf - -C "$WORK"
}

install_conf() {
    if [ "$(id -u)" != 0 ]; then
        CONF="$PREFIX/etc/okshareserver.conf"
        mkdir -p "$PREFIX/etc"
    fi
    if [ -f "$CONF" ]; then
        echo "保留已有配置 $CONF"
    else
        mkdir -p /etc
        cp -f "$WORK/etc/okshareserver.conf" "$CONF"
        chmod 0600 "$CONF"
        echo "已写入默认配置 $CONF"
    fi
}

install_svc() {
    if [ "$(id -u)" != 0 ]; then
        echo "非 root：跳过开机自启，需要时用 root 再跑一次 build"
        return 0
    fi
    cmdline="$BINDIR/okshareserver serve"
    if [ -d /run/systemd/system ]; then
        unit=/etc/systemd/system/okshareserver.service
        if [ -f "$WORK/etc/okshareserver.service" ]; then
            sed "s#^ExecStart=.*#ExecStart=$cmdline#" "$WORK/etc/okshareserver.service" > "$unit"
        else
            cat > "$unit" <<UNIT
[Unit]
Description=okshareserver BT/eD2K/KAD long-term seeding service
After=network.target

[Service]
Type=simple
EnvironmentFile=-$CONF
ExecStart=$cmdline
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
        fi
        systemctl daemon-reload
        systemctl enable okshareserver.service
        [ "$NO_START" = 1 ] || systemctl restart okshareserver.service
    else
        init=/etc/init.d/okshareserver
        if [ -f "$WORK/etc/okshareserver.init" ]; then
            sed -e "s#^DAEMON=.*#DAEMON=$BINDIR/okshareserver#" \
                -e "s#^CONFIG=.*#CONFIG=$CONF#" \
                "$WORK/etc/okshareserver.init" > "$init"
        else
            cat > "$init" <<INIT
#!/bin/sh
DAEMON=$BINDIR/okshareserver
CONFIG=$CONF
case "\$1" in
  start) setsid "\$DAEMON" serve >>/var/log/okshareserver.log 2>&1 & ;;
  stop) pkill -f "\$DAEMON serve" ;;
  restart) "\$0" stop; sleep 1; "\$0" start ;;
  status) pgrep -f "\$DAEMON serve" >/dev/null && echo running || echo stopped ;;
  *) echo "用法：\$0 {start|stop|restart|status}"; exit 2 ;;
esac
INIT
        fi
        chmod 0755 "$init"
        for lv in 2 3 4 5; do
            [ -e "/etc/rc$lv.d/S99okshareserver" ] || ln -sf "$init" "/etc/rc$lv.d/S99okshareserver"
        done
        [ "$NO_START" = 1 ] || "$init" start
    fi
}

case "$CMD" in
    build)
        echo "okshareserver $VERSION → $BINDIR"
        unpack
        ( cd "$WORK" && make -B >"$WORK/build.log" 2>&1 ) || {
            echo "编译失败，日志：$WORK/build.log" >&2
            tail -20 "$WORK/build.log" >&2
            exit 1
        }
        mkdir -p "$BINDIR"
        cp -f "$WORK/okshareserver" "$BINDIR/okshareserver"
        chmod 0755 "$BINDIR/okshareserver"
        MANDIR=/usr/share/man/man1
        [ "$(id -u)" = 0 ] || MANDIR="$PREFIX/share/man/man1"
        mkdir -p "$MANDIR"
        if [ -f "$WORK/etc/okshareserver.1" ]; then
            cp -f "$WORK/etc/okshareserver.1" "$MANDIR/okshareserver.1"
            gzip -9nf "$MANDIR/okshareserver.1" || true
        fi
        install_conf
        install_svc
        echo "完成：$BINDIR/okshareserver（$("$BINDIR/okshareserver" version)）"
        ;;
    remove)
        [ "$(id -u)" = 0 ] || CONF="$PREFIX/etc/okshareserver.conf"
        if [ -d /run/systemd/system ]; then
            systemctl disable --now okshareserver.service >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/okshareserver.service
            systemctl daemon-reload >/dev/null 2>&1 || true
        else
            if [ -x /etc/init.d/okshareserver ]; then /etc/init.d/okshareserver stop >/dev/null 2>&1 || true; fi
            rm -f /etc/init.d/okshareserver
        fi
        for lv in 2 3 4 5; do rm -f "/etc/rc$lv.d/S99okshareserver"; done
        rm -f "$BINDIR/okshareserver"
        if [ "$PURGE" = 1 ]; then
            rm -f "$CONF" "$MANDIR/okshareserver.1.gz" /usr/share/man/man1/okshareserver.1.gz
            rmdir "$PREFIX/etc" "$PREFIX/share/man/man1" "$PREFIX/share/man" "$PREFIX/share" "$BINDIR" "$PREFIX" 2>/dev/null || true
            rm -rf "$PREFIX/share" 2>/dev/null || true
        fi
        echo "已卸载"
        ;;
    *)
        echo "用法：$0 build|remove [--prefix DIR] [--no-start] [--purge]" >&2
        exit 2
        ;;
esac
exit 0

__PAYLOAD_BELOW__
BODY
base64 "$WORK/payload.tar.gz"
} > "$OUT"
chmod 0755 "$OUT"
echo "已生成 $OUT（$(wc -c < "$OUT") 字节）"
