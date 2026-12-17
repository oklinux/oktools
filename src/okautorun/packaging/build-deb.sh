#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okautorun/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okautorun                              "$ROOT/usr/bin/okautorun"
install -Dm644 src/okautorun/packaging/okautorun.1             "$ROOT/usr/share/man/man1/okautorun.1"
gzip -9n "$ROOT/usr/share/man/man1/okautorun.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okautorun/README.md"
install -Dm644 src/okautorun/packaging/copyright            "$ROOT/usr/share/doc/okautorun/copyright"
install -Dm644 src/okautorun/packaging/okautorun.config "$ROOT/etc/okautorun"
mkdir -p "$ROOT/etc/init.d" && ln -s /usr/bin/okautorun "$ROOT/etc/init.d/okautorun"
install -Dm644 src/okautorun/packaging/okautorun.service "$ROOT/usr/lib/systemd/system/okautorun.service"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okautorun
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: bash
Homepage: https://github.com/oklinux/oktools
Description: 开机自启框架（执行 /etc/okautorun）
 通用开机自启框架，开机时执行 /etc/okautorun 中的命令。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable okautorun.service || true
    systemctl restart okautorun.service || true
  elif command -v update-rc.d >/dev/null 2>&1 && [ -x /etc/init.d/okautorun ]; then
    update-rc.d okautorun defaults >/dev/null || true
    /etc/init.d/okautorun restart || true
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okautorun.service || true
elif [ -x /etc/init.d/okautorun ]; then
  /etc/init.d/okautorun stop || true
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
  if [ -d /run/systemd/system ]; then systemctl disable okautorun.service 2>/dev/null || true; fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okautorun remove >/dev/null 2>&1 || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
echo "/etc/okautorun" > "$ROOT/DEBIAN/conffiles"
mkdir -p deb
OUT="deb/okautorun_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
