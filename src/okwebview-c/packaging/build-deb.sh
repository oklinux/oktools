#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okwebview-c/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKWEBVIEW_VERSION "\([0-9.]*\)".*/\1/p' src/okwebview-c/include/ok.h)}
# 架构/二进制来源：包里的 ELF 必须是目标机的架构，所以默认取本机 dpkg 架构，
# 在龙芯上直接 make 出 loong64 包；也可用 BINDIR 指向在目标机编好的二进制。
ARCH=${ARCH:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}
BINDIR=${BINDIR:-}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }
if [ -n "$BINDIR" ]; then
  for f in okwebview okget; do
    [ -x "$BINDIR/$f" ] || { echo "缺少 $BINDIR/$f" >&2; exit 1; }
  done
else
  make -C src/okwebview-c -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
  BINDIR=src/okwebview-c
fi

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 "$BINDIR/okwebview"                    "$ROOT/usr/bin/okwebview"
install -Dm755 "$BINDIR/okget"                        "$ROOT/usr/bin/okget"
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
Depends: libc6, libssl3 | libssl1.1
Recommends: qttools5-dev-tools, libwebkit2gtk-4.1-0
Homepage: https://github.com/oklinux/oktools
Description: WebKit/Qt/HTTP 浏览与下载工具（C 实现）
 okwebview 是 C 重写的浏览与交互工具，后端可选 qt/gtk/http；下载能力已拆分为独立
 可执行文件 okget（HTTP(S)/BT(含 DHT/LSD/uTP)/eD2K/OKUDP，含 eD2K 共享服务）。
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
