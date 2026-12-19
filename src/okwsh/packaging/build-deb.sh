#!/bin/sh
# 用 dpkg-deb 直接组包，不依赖 debhelper。
# 用法：packaging/build-deb.sh [版本号]   产物落在仓库根 deb/
set -e
cd "$(dirname "$0")/.."
VER=${1:-$(./okwsh version | awk '{print $2}')}
ARCH=${ARCH:-all}
command -v dpkg-deb >/dev/null || { echo "缺少 dpkg-deb" >&2; exit 1; }

ROOT=$(mktemp -d)
chmod 755 "$ROOT"
trap 'rm -rf "$ROOT"' EXIT

install -Dm755 okwsh                              "$ROOT/usr/bin/okwsh"
install -Dm600 packaging/okwsh.config.json        "$ROOT/etc/okwsh/config.json"
install -Dm644 packaging/okwsh.service            "$ROOT/usr/lib/systemd/system/okwsh.service"
install -Dm755 packaging/okwsh.init               "$ROOT/etc/init.d/okwsh"
install -Dm644 packaging/okwsh.1                  "$ROOT/usr/share/man/man1/okwsh.1"
gzip -9n "$ROOT/usr/share/man/man1/okwsh.1"
install -Dm644 README.md                          "$ROOT/usr/share/doc/okwsh/README.md"
install -Dm644 packaging/copyright                "$ROOT/usr/share/doc/okwsh/copyright"
mkdir -p "$ROOT/DEBIAN"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: okwsh
Version: $VER
Architecture: $ARCH
Maintainer: oklinux <oklinux@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Section: admin
Priority: optional
Depends: python3 (>= 3.6), libpam0g
Recommends: tigervnc-standalone-server
Homepage: https://github.com/oklinux/oktools
Description: browser-based local WebShell (terminal, file manager, virtual display)
 okwsh 是单文件本机 WebShell（界面对标 Xshell），不是远程 SSH 客户端：
 用本机系统账号密码（PAM）登录，直接进入本机 shell 和本机文件面板，权限按登录用户。
 前端资源（xterm.js、noVNC）内嵌在单文件里，零第三方 Python 依赖（仅标准库）。
 每个终端会话附带独立虚拟 X11 显示器（Xvnc，优先本地 Unix socket，老版本回退 localhost TCP），分辨率由浏览器决定，
 画面经 noVNC 推送，鼠标/触摸/键盘输入回传；没有 Xvnc 时自动降级为纯终端。
 支持 systemd 与 SysV（/etc/init.d/okwsh）两种启动方式。
CONTROL

cat > "$ROOT/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  mkdir -p /var/log/okwsh
  chmod 755 /var/log/okwsh
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable okwsh.service || true
    systemctl restart okwsh.service || true
  elif command -v update-rc.d >/dev/null 2>&1; then
    update-rc.d okwsh defaults >/dev/null || true
    /etc/init.d/okwsh restart || true
  fi
fi
exit 0
POSTINST

cat > "$ROOT/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop okwsh.service || true
elif [ -x /etc/init.d/okwsh ]; then
  /etc/init.d/okwsh stop || true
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
    systemctl disable okwsh.service 2>/dev/null || true
  fi
  command -v update-rc.d >/dev/null 2>&1 && update-rc.d okwsh remove >/dev/null 2>&1 || true
  rm -rf /var/log/okwsh
fi
exit 0
POSTRM

chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"
echo "/etc/okwsh/config.json" > "$ROOT/DEBIAN/conffiles"

mkdir -p ../../deb
OUT="../../deb/okwsh_${VER}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "已生成 $OUT"
dpkg-deb -c "$OUT" | awk '{print $1, $6}' | sed '/^$/d'
