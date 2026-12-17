#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okrp/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.8.2}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okrp                              "$ROOT/usr/bin/okrp"
install -Dm644 src/okrp/packaging/okrp.1             "$ROOT/usr/share/man/man1/okrp.1"
gzip -9n "$ROOT/usr/share/man/man1/okrp.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okrp/README.md"
install -Dm644 src/okrp/packaging/copyright            "$ROOT/usr/share/doc/okrp/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okrp
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3
Recommends: gcc, make, libc6-dev
Homepage: https://github.com/oklinux/oktools
Description: 隧道与反向代理安装包（源码内嵌，现场编译）
 okrp 单文件自解压安装包：包内只有 C 源码，目标机现场 make；装完后 okrpc 是 C 单二进制，okrp 是 POSIX sh 壳。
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
OUT="deb/okrp_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
