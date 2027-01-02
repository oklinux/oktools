#!/bin/sh
# 用 dpkg-deb 组包：包内只有两个单文件安装器 + man + 文档，没有机器码，所以是 all。
# 用法：src/okwebview-c/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKWEBVIEW_VERSION "\([0-9.]*\)".*/\1/p' src/okwebview-c/include/ok.h)}
ARCH=all
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

# 先重新生成两个互相独立的单文件安装器
python3 src/okwebview-c/pack.py

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 src/okwebview-c/dist/okwebview        "$ROOT/usr/bin/okwebview"
install -Dm755 src/okwebview-c/dist/okget            "$ROOT/usr/bin/okget"
install -Dm644 src/okwebview-c/packaging/okwebview.1 "$ROOT/usr/share/man/man1/okwebview.1"
install -Dm644 src/okwebview-c/packaging/okget.1     "$ROOT/usr/share/man/man1/okget.1"
gzip -9n "$ROOT/usr/share/man/man1/okwebview.1" "$ROOT/usr/share/man/man1/okget.1"
install -Dm644 src/okwebview-c/PARITY.md              "$ROOT/usr/share/doc/okwebview/PARITY.md"
install -Dm644 src/okwebview-c/packaging/copyright    "$ROOT/usr/share/doc/okwebview/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okwebview
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: web
Priority: optional
Depends: bash, gcc | cc, make, libc6-dev
Recommends: libssl-dev, pkg-config, libwebkit2gtk-4.1-dev
Homepage: https://github.com/oklinux/oktools
Description: WebKit/Qt/HTTP 浏览与下载工具（C 实现，单文件安装器）
 /usr/bin/okwebview 与 /usr/bin/okget 是两个互相独立的单文件安装器，各自内嵌
 自己那份 C 源码；首次运行在目标机现场编译，编好后用二进制替换自身，之后直接以
 原生二进制运行。包内没有任何机器码，因此是 all。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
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
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

mkdir -p "$REPO/deb"
OUT="$REPO/deb/okwebview_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "$OUT"
