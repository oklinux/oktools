#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okvpn/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okvpn                              "$ROOT/usr/bin/okvpn"
install -Dm644 src/okvpn/packaging/okvpn.1             "$ROOT/usr/share/man/man1/okvpn.1"
gzip -9n "$ROOT/usr/share/man/man1/okvpn.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okvpn/README.md"
install -Dm644 src/okvpn/packaging/copyright            "$ROOT/usr/share/doc/okvpn/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okvpn
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: bash, ppp, iptables, sed
Homepage: https://github.com/oklinux/oktools
Description: PPTP VPN 客户端拨号与服务器配置
 PPTP 拨号工具，支持客户端与服务器两种角色，配置写入 /etc/vpn-userscfg。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
exit 0
PRERM

cat > "$ROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi

exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
mkdir -p deb
OUT="deb/okvpn_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
