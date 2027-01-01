#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okshareserver/packaging/build-deb.sh [版本号]
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
CBIN=src/okshareserver/c/okshareserver
make -s -C src/okshareserver/c >/dev/null
VER=${1:-$($CBIN version)}
ARCH=${ARCH:-$(dpkg --print-architecture 2>/dev/null || uname -m)}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 "$CBIN" "$ROOT/usr/bin/okshareserver"
install -Dm600 src/okshareserver/packaging/okshareserver.conf "$ROOT/etc/okshareserver.conf"
install -Dm644 src/okshareserver/packaging/okshareserver.service "$ROOT/usr/lib/systemd/system/okshareserver.service"
install -Dm755 src/okshareserver/packaging/okshareserver.init "$ROOT/etc/init.d/okshareserver"
install -Dm644 src/okshareserver/packaging/okshareserver.1 "$ROOT/usr/share/man/man1/okshareserver.1"
gzip -9n "$ROOT/usr/share/man/man1/okshareserver.1"
install -Dm644 src/okshareserver/c/README.md "$ROOT/usr/share/doc/okshareserver/README.md"
install -Dm644 src/okshareserver/packaging/copyright "$ROOT/usr/share/doc/okshareserver/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okshareserver
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: libc6 (>= 2.28), zlib1g
Homepage: https://github.com/oklinux/oktools
Description: BT/eD2K/KAD long-term seeding server
  扫描共享目录，长时间做种 BT 种子，通过 DHT/LSD/UDP tracker 通告，
  并以 eD2K TCP 回传服务和 eMule KAD 发布本地文件。
  支持 systemd 与 SysV 启动方式，可生成 BT 种子和电驴链接。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  mkdir -p /Home/upload
  chmod 755 /Home/upload
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable okshareserver.service || true
  elif command -v update-rc.d >/dev/null 2>&1; then
    update-rc.d okshareserver defaults >/dev/null || true
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okshareserver.service || true
elif [ -x /etc/init.d/okshareserver ]; then
  /etc/init.d/okshareserver stop || true
fi
exit 0
PRERM

cat > "$ROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable okshareserver.service 2>/dev/null || true
  fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okshareserver remove >/dev/null 2>&1 || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
echo "/etc/okshareserver.conf" > "$ROOT/DEBIAN/conffiles"

mkdir -p deb
OUT="deb/okshareserver_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
