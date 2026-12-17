#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/mousekey/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.3}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 mousekey.py                                    "$ROOT/usr/bin/mousekey"
install -Dm644 src/mousekey/packaging/mousekey.1              "$ROOT/usr/share/man/man1/mousekey.1"
gzip -9n "$ROOT/usr/share/man/man1/mousekey.1"
install -Dm644 README.md                                      "$ROOT/usr/share/doc/mousekey/README.md"
install -Dm644 src/mousekey/packaging/copyright               "$ROOT/usr/share/doc/mousekey/copyright"
install -Dm644 src/mousekey/packaging/LICENSE                 "$ROOT/usr/share/doc/mousekey/LICENSE"
install -Dm644 src/mousekey/packaging/mouseremote.service     "$ROOT/usr/lib/systemd/system/mouseremote.service"
install -Dm755 src/mousekey/packaging/mousekey.init           "$ROOT/etc/init.d/mouseremote"
mkdir -p "$ROOT/usr/share/ok-mousekey"
chmod 755 "$ROOT/usr/share/ok-mousekey"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: mousekey
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: utils
Priority: optional
Depends: python3
Recommends: python3-pynput, python3-evdev
Homepage: https://github.com/oklinux/oktools
Description: 键盘模拟鼠标与手机浏览器远程控制
 单文件 Python 3 工具：本机用数字小键盘或笔记本主键区控制鼠标，另内置 Web 服务供手机浏览器远程控制鼠标和键盘。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
  fi
  echo "提示：请先执行 mousekey passwd 设置访问密码，再 systemctl enable --now mouseremote.service（SysV: /etc/init.d/mouseremote start）" >&2
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop mouseremote.service || true
elif [ -x /etc/init.d/mouseremote ]; then
  /etc/init.d/mouseremote stop || true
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
  if [ -d /run/systemd/system ]; then systemctl disable mouseremote.service 2>/dev/null || true; fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d mouseremote remove >/dev/null 2>&1 || true
  rm -f /usr/share/ok-mousekey/secret
  rmdir /usr/share/ok-mousekey 2>/dev/null || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
mkdir -p deb
OUT="deb/mousekey_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
