#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okshareserver/packaging/build-deb.sh [版本号]
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKSS_VERSION "\([0-9.]*\)".*/\1/p' src/okshareserver/c/include/okss.h)}
ARCH=all
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

# 先生成单文件安装器（内嵌 heredoc 明文源码、现场编译、自替换自身）
python3 src/okshareserver/packaging/pack.py
INSTALLER=src/okshareserver/dist/okshareserver-install-$VER
[ -x "$INSTALLER" ] || { echo "缺少 $INSTALLER" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 "$INSTALLER" "$ROOT/usr/bin/okshareserver"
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
Depends: bash, gcc | cc, make, libc6-dev, zlib1g-dev
Homepage: https://github.com/oklinux/oktools
Description: BT/eD2K/KAD long-term seeding server (C, single-file installer)
 /usr/bin/okshareserver 是单文件安装器，内嵌全部 C 源码；首次运行时在目标机现场
 编译，装好配置、手册与启动脚本，编好后用二进制替换自身，之后直接以原生二进制
 运行。包内没有任何机器码，因此是 all。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  mkdir -p /Home/upload
  chmod 755 /Home/upload
  echo "首次运行 /usr/bin/okshareserver build 现场编译并装服务，或直接运行以自替换"
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okshareserver.service 2>/dev/null || true
elif [ -x /etc/init.d/okshareserver ]; then
  /etc/init.d/okshareserver stop 2>/dev/null || true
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

mkdir -p deb
OUT="deb/okshareserver_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
