#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：src/okssh/packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okssh                              "$ROOT/usr/bin/okssh"
install -Dm644 src/okssh/packaging/okssh.1             "$ROOT/usr/share/man/man1/okssh.1"
gzip -9n "$ROOT/usr/share/man/man1/okssh.1"
install -Dm644 README.md                                 "$ROOT/usr/share/doc/okssh/README.md"
install -Dm644 src/okssh/packaging/copyright            "$ROOT/usr/share/doc/okssh/copyright"

mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okssh
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3, openssh-client
Homepage: https://github.com/oklinux/oktools
Description: 加密保管 SSH 账号密码的命令行登录工具
 凭据存入加密库 ~/.okssh/vault.json，用 SSH_ASKPASS 传密码，纯终端可用，零第三方 Python 依赖。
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
OUT="deb/okssh_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
