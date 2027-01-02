#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okrp/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKRP_VERSION "\([0-9.]*\)".*/\1/p' src/okrp/include/okrp.h)}
ARCH=all
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

# 先生成单文件安装器（内嵌 heredoc 明文源码、现场编译、自替换自身）
python3 src/okrp/pack.py native
INSTALLER=src/okrp/dist/okrp-install-$VER
[ -x "$INSTALLER" ] || { echo "缺少 $INSTALLER" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 "$INSTALLER"                      "$ROOT/usr/bin/okrp"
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
Depends: bash, gcc | cc, make, libc6-dev
Homepage: https://github.com/oklinux/oktools
Description: 隧道与反向代理工具（C 实现，单文件安装器）
 /usr/bin/okrp 是单文件安装器，内嵌全部 C 源码；首次运行在目标机现场编译，
 编好后用二进制替换自身，之后直接以原生二进制运行。包内没有机器码，因此是 all。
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
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi

exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
mkdir -p deb
OUT="deb/okrp_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
