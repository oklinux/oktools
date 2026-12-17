#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okwebip/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okwebip.py                              "$ROOT/usr/bin/okwebip"
install -Dm644 src/okwebip/packaging/okwebip.1             "$ROOT/usr/share/man/man1/okwebip.1"
gzip -9n "$ROOT/usr/share/man/man1/okwebip.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okwebip/README.md"
install -Dm644 src/okwebip/packaging/copyright            "$ROOT/usr/share/doc/okwebip/copyright"
install -Dm755 src/okwebip/packaging/okwebip.init "$ROOT/etc/init.d/okwebip"
install -Dm644 src/okwebip/packaging/okwebip.service "$ROOT/usr/lib/systemd/system/okwebip.service"
install -Dm644 src/okwebip/packaging/okwebip.config "$ROOT/etc/okwebip.conf"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okwebip
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3
Homepage: https://github.com/oklinux/oktools
Description: 按账号记录客户机最新 IP 的 Web 服务
 按账号记录最新访问 IP 的轻量 Web 服务（默认端口 3099，可环境变量 IPR_PORT/IPR_ADMIN_PATH 覆盖），并可生成客户机上报脚本。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
if ! getent passwd okwebip >/dev/null 2>&1; then
  if command -v adduser >/dev/null 2>&1; then
    adduser --system --group --no-create-home --home /nonexistent --shell /usr/sbin/nologin okwebip >/dev/null 2>&1 || true
  else
    useradd --system --no-create-home --shell /usr/sbin/nologin okwebip >/dev/null 2>&1 || true
  fi
fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable okwebip.service || true
    systemctl restart okwebip.service || true
  elif command -v update-rc.d >/dev/null 2>&1 && [ -x /etc/init.d/okwebip ]; then
    update-rc.d okwebip defaults >/dev/null || true
    /etc/init.d/okwebip restart || true
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okwebip.service || true
elif [ -x /etc/init.d/okwebip ]; then
  /etc/init.d/okwebip stop || true
fi
exit 0
PRERM

cat > "$ROOT/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
  if id okwebip >/dev/null 2>&1; then
    if command -v deluser >/dev/null 2>&1; then deluser --system okwebip >/dev/null 2>&1 || true; else userdel okwebip >/dev/null 2>&1 || true; fi
  fi
fi

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ]; then systemctl disable okwebip.service 2>/dev/null || true; fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okwebip remove >/dev/null 2>&1 || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
echo "/etc/okwebip.conf" > "$ROOT/DEBIAN/conffiles"
mkdir -p deb
OUT="deb/okwebip_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
