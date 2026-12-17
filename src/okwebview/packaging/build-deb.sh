#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okwebview/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okwebview                              "$ROOT/usr/bin/okwebview"
install -Dm644 src/okwebview/packaging/okwebview.1             "$ROOT/usr/share/man/man1/okwebview.1"
gzip -9n "$ROOT/usr/share/man/man1/okwebview.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okwebview/README.md"
install -Dm644 src/okwebview/packaging/copyright            "$ROOT/usr/share/doc/okwebview/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okwebview
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3
Recommends: python3-pyqt5, python3-pyqt5.qtwebkit, python3-gi, gir1.2-webkit2-4.0, qtbase5-dev, libqt5webkit5-dev, build-essential
Homepage: https://github.com/oklinux/oktools
Description: SSH 下使用的轻量交互式网页/下载工具
 轻量交互式网页工具，qt / pyqt / gtk / http 四后端自动选择；另支持 HTTP/FTP/file/BitTorrent/eD2K 下载与截图。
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
OUT="deb/okwebview_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
