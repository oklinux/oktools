#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okddns-noip6/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okddns-noip6                              "$ROOT/usr/bin/okddns-noip6"
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.1             "$ROOT/usr/share/man/man1/okddns-noip6.1"
gzip -9n "$ROOT/usr/share/man/man1/okddns-noip6.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okddns-noip6/README.md"
install -Dm644 src/okddns-noip6/packaging/copyright            "$ROOT/usr/share/doc/okddns-noip6/copyright"
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.config "$ROOT/etc/noip.cnf"
mkdir -p "$ROOT/etc/init.d" && ln -s /usr/bin/okddns-noip6 "$ROOT/etc/init.d/okddns-noip6"
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.service "$ROOT/usr/lib/systemd/system/okddns-noip6.service"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okddns-noip6
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: bash, iproute2, wget
Homepage: https://github.com/oklinux/oktools
Description: 每步（meibu）IPv6 DDNS 与 IPv6 默认路由维护
 守护循环，维护 IPv6 默认路由，并在全局 IPv6 地址变化时向每步（meibu）上报。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    echo "提示：请先配置 /etc/noip.cnf 或 /etc/okddns-oray-*.cnf，再 systemctl enable --now okddns-noip6.service" >&2
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okddns-noip6.service || true
elif [ -x /etc/init.d/okddns-noip6 ]; then
  /etc/init.d/okddns-noip6 stop || true
fi
exit 0
PRERM

cat > "$ROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
fi

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ]; then systemctl disable okddns-noip6.service 2>/dev/null || true; fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okddns-noip6 remove >/dev/null 2>&1 || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
echo "/etc/noip.cnf" > "$ROOT/DEBIAN/conffiles"
mkdir -p deb
OUT="deb/okddns-noip6_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
