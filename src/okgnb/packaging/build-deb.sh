#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okgnb/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-1.5.0.c}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okgnb                              "$ROOT/usr/bin/okgnb"
install -Dm644 src/okgnb/packaging/okgnb.1             "$ROOT/usr/share/man/man1/okgnb.1"
gzip -9n "$ROOT/usr/share/man/man1/okgnb.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okgnb/README.md"
install -Dm644 src/okgnb/packaging/copyright            "$ROOT/usr/share/doc/okgnb/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okgnb
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3, iproute2
Recommends: gcc, make
Homepage: https://github.com/oklinux/oktools
Description: GNB 1.5.0.c 组网工具（源码内嵌）
 GNB 1.5.0.c 组网工具，源码内嵌在脚本里，可现场编译，双守护（okgnb-attend / okgnb-keeper）管理节点。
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
OUT="deb/okgnb_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
