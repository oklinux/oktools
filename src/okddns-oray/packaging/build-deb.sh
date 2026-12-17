#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okddns-oray/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okddns-oray                              "$ROOT/usr/bin/okddns-oray"
install -Dm644 src/okddns-oray/packaging/okddns-oray.1             "$ROOT/usr/share/man/man1/okddns-oray.1"
gzip -9n "$ROOT/usr/share/man/man1/okddns-oray.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okddns-oray/README.md"
install -Dm644 src/okddns-oray/packaging/copyright            "$ROOT/usr/share/doc/okddns-oray/copyright"
install -Dm644 src/okddns-oray/packaging/okddns-oray.conf.example "$ROOT/usr/share/doc/okddns-oray/okddns-oray.conf.example"
mkdir -p "$ROOT/etc/init.d" && ln -s /usr/bin/okddns-oray "$ROOT/etc/init.d/okddns-oray"
install -Dm644 src/okddns-oray/packaging/okddns-oray.service "$ROOT/usr/lib/systemd/system/okddns-oray.service"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okddns-oray
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: bash, netcat, wget
Homepage: https://github.com/oklinux/oktools
Description: 贝锐（花生壳）DDNS 更新
 贝锐（花生壳）DDNS。先用 nc 探测目标地址 22 端口判断当前 IP 是否已生效，未生效才调用更新接口。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    echo "提示：请先配置 /etc/noip.cnf 或 /etc/okddns-oray-*.cnf，再 systemctl enable --now okddns-oray.service" >&2
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okddns-oray.service || true
elif [ -x /etc/init.d/okddns-oray ]; then
  /etc/init.d/okddns-oray stop || true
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
  if [ -d /run/systemd/system ]; then systemctl disable okddns-oray.service 2>/dev/null || true; fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okddns-oray remove >/dev/null 2>&1 || true
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
mkdir -p deb
OUT="deb/okddns-oray_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
