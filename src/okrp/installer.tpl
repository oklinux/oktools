#!/bin/sh
# -*- coding: utf-8 -*-
"exec" "python3" "$0" "$@"
"""okrp 安装包 —— 单文件自解压（形态对齐 okgnb 1.5.0.c）

包内只有 C 源码，不带预编译二进制：目标机现场 make，所以同一个包在任何
CPU 架构上都能用。装完之后 okrpc 是 C 单二进制，okrp 是纯 POSIX sh 壳，
运行时不需要 Python。

  ./okrp-install-<ver> build               解源码并编译安装（要 gcc/make，只需 libc）
  ./okrp-install-<ver> build --prefix /opt/okrp
  ./okrp-install-<ver> start|startsys|stop|restart|status
  ./okrp-install-<ver> mksysd|remove
  ./okrp-install-<ver> arch                打印本机架构
  ./okrp-install-<ver> <其他>              原样转给 okrpc
"""
import base64
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import time

VERSION = "__VERSION__"
PREFIX_DEFAULT = "/usr/local"


def _workbase():
    env = os.environ.get("OKRP_WORKBASE")
    if env:
        return env
    if os.access("/var", os.W_OK):
        return "/var/okrp"
    return os.path.expanduser("~/.okrp/build")


WORKBASE = _workbase()

SRC = """__SRC__"""


# ---------------------------------------------------------------- 小工具
def die(msg, code=1):
    sys.stderr.write("[x] %s\n" % msg)
    sys.exit(code)


def info(msg):
    print("[*] %s" % msg)


def ok(msg):
    print("[+] %s" % msg)


def need(t):
    return shutil.which(t) is not None


OKRP_SH = """#!/bin/sh
# okrp — 纯 POSIX sh 转发壳（全部功能在 okrpc 里）
ROOT=${0%/*}
[ "$ROOT" = "$0" ] && ROOT=.
BIN=${OKRPC_BIN:-$ROOT/okrpc}
[ ! -x "$BIN" ] && BIN=$(command -v okrpc 2>/dev/null)
[ -x "$BIN" ] || { echo "找不到 okrpc" >&2; exit 1; }
case "$1" in
  ""|-h|--help|help) exec "$BIN" help ;;
esac
exec "$BIN" "$@"
"""


# ---------------------------------------------------------------- 安装
def resolve_prefix(argv):
    for i, a in enumerate(argv):
        if a == "--prefix" and i + 1 < len(argv):
            return argv[i + 1]
    return PREFIX_DEFAULT


def do_build():
    miss = [t for t in ("make", "gcc") if not need(t)]
    if miss:
        die("缺 %s，先装 build-essential（Slackware 装 gcc/make）" % " ".join(miss), 3)
    if not SRC.strip():
        die("这个包里没带源码", 4)
    src = WORKBASE
    if os.path.isdir(src):
        bak = src + ".bak-" + time.strftime("%Y%m%d%H%M%S")
        os.rename(src, bak)
        info("旧源码目录移到 %s" % bak)
    os.makedirs(src, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(SRC))) as t:
        t.extractall(src)
    info("源码已解出到 %s（%s）" % (src, os.uname().machine))
    r = subprocess.run(["make", "-B"], cwd=src)
    if r.returncode != 0:
        die("编译失败，退出码 %d" % r.returncode, 5)
    binpath = os.path.join(src, "okrpc")
    if not os.path.exists(binpath):
        die("没编出 okrpc", 5)
    return binpath


def put_in_place(binpath, prefix):
    binf = os.path.join(prefix, "bin")
    try:
        os.makedirs(binf, exist_ok=True)
    except OSError:
        die("建不了 %s（要 root：用 sudo 再跑一次）" % binf)
    if not os.access(binf, os.W_OK):
        die("%s 不可写，用 sudo 再跑一次" % binf)
    dst = os.path.join(binf, "okrpc")
    shutil.copy2(binpath, dst)
    os.chmod(dst, 0o755)
    with open(os.path.join(binf, "okrp"), "w") as f:
        f.write(OKRP_SH)
    os.chmod(os.path.join(binf, "okrp"), 0o755)
    for f in ("okrpc", "okrp"):
        p = os.path.join(binf, f)
        with open(p, "rb") as fh:
            h = hashlib.sha256(fh.read()).hexdigest()[:16]
        info("%s  sha256:%s" % (p, h))
    ok("安装完成 %s/okrpc 与 %s/okrp（版本 %s，%s）"
       % (binf, binf, VERSION, os.uname().machine))


# ---------------------------------------------------------------- 服务
UNIT = "/etc/systemd/system/okrp.service"
INITD = "/etc/init.d/okrp"


def find_okrpc():
    for p in ("/usr/local/bin/okrpc", "/usr/bin/okrpc", "/opt/okrp/bin/okrpc"):
        if os.access(p, os.X_OK):
            return p
    w = shutil.which("okrpc")
    if w:
        return w
    die("找不到已安装的 okrpc，先跑 build", 6)


def mksysd():
    b = find_okrpc()
    if os.path.isdir("/run/systemd/system"):
        with open(UNIT, "w") as f:
            f.write("[Unit]\nDescription=okrp tunnel daemon (C)\n"
                    "After=network-online.target\nWants=network-online.target\n\n"
                    "[Service]\nType=simple\nExecStart=%s startsys\n"
                    "Restart=always\nRestartSec=3\nLimitNOFILE=65535\n\n"
                    "[Install]\nWantedBy=multi-user.target\n" % b)
        subprocess.run(["systemctl", "daemon-reload"])
        subprocess.run(["systemctl", "enable", "--now", "okrp.service"])
        ok("已装 systemd 单元 %s" % UNIT)
        return
    text = """#!/bin/sh
### BEGIN INIT INFO
# Provides:          okrp
# Required-Start:    $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
### END INIT INFO
case "$1" in
  start)   %s startsys >/dev/null 2>&1 & ;;
  stop)    %s stop ;;
  restart) %s restart ;;
  status)  %s status ;;
esac
""" % ((b,) * 4)
    with open(INITD, "w") as f:
        f.write(text)
    os.chmod(INITD, 0o755)
    for lv in ("2", "3", "4", "5"):
        p = "/etc/rc%s.d/S99okrp" % lv
        if not os.path.exists(p):
            try:
                os.symlink(INITD, p)
            except OSError:
                pass
    ok("无 systemd，已装 SysV %s" % INITD)


def remove():
    for p in ("/usr/local/bin/okrpc", "/usr/bin/okrpc"):
        if os.access(p, os.X_OK):
            subprocess.run([p, "stop"], capture_output=True)
            break
    for p in (UNIT, INITD):
        if os.path.exists(p):
            os.remove(p)
    if os.path.isdir("/run/systemd/system"):
        subprocess.run(["systemctl", "disable", "--now", "okrp.service"], capture_output=True)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    for lv in ("2", "3", "4", "5"):
        p = "/etc/rc%s.d/S99okrp" % lv
        if os.path.islink(p):
            os.remove(p)
    for p in ("/usr/local/bin/okrpc", "/usr/local/bin/okrp"):
        if os.path.exists(p):
            os.remove(p)
    ok("已卸载（%s 里的源码保留，可手动删）" % WORKBASE)


def main():
    if len(sys.argv) < 2:
        print(__doc__ or "")
        return 2
    cmd = sys.argv[1]
    rest = sys.argv[2:]
    prefix = resolve_prefix(rest)

    if cmd == "build":
        put_in_place(do_build(), prefix)
        return 0
    if cmd == "arch":
        print("本机架构 %s" % os.uname().machine)
        return 0
    if cmd == "mksysd":
        mksysd()
        return 0
    if cmd == "remove":
        remove()
        return 0
    return subprocess.call([find_okrpc(), cmd] + rest)


if __name__ == "__main__":
    sys.exit(main())
