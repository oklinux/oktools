#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 跨 CPU 架构安装包 —— Python 只用在这里：编译编排与打单文件安装包。

产物形态和 okgnb 一样：一个可执行的单文件安装包
    dist/okrp-install-<ver>-<arch>
里面内嵌 C 源码（tar.gz → base64）与对应架构的预编译 okrpc，目标机
    ./okrp-install-0.6-x86_64 build      现场编译安装
    ./okrp-install-0.6-x86_64 install    直接用预编译二进制安装
运行时不依赖 Python：okrpc 是 C 单二进制，okrp 是纯 POSIX sh。

用法：
    python3 pack.py native               本机构建 + 打本机架构包
    python3 pack.py remote g3            把源码送过去编译，二进制拉回来打入包
    python3 pack.py all                  本机 + 所有已配置的远端
    python3 pack.py list                 看已产出的包
"""

import argparse
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import io
import json
import tarfile
import tempfile
import textwrap

ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "dist")
VERSION = "0.9.11"
SRC_ITEMS = ["src", "include", "Makefile"]

# 远端主机表放本地 hosts.json（不进仓库），格式见 hosts.example.json
HOSTS_FILE = os.environ.get("OKRP_HOSTS") or os.path.join(ROOT, "hosts.json")


def load_remotes():
    if not os.path.isfile(HOSTS_FILE):
        return {}
    with open(HOSTS_FILE, encoding="utf-8") as f:
        return json.load(f)


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), check=True,
                          capture_output=True, text=True, **kw)


def build_local():
    sh(["make", "-B"], cwd=ROOT)
    binpath = os.path.join(ROOT, "okrpc")
    if not os.path.isfile(binpath):
        raise SystemExit("编译没有产出 okrpc")
    return binpath


def build_remote(name):
    cfg = load_remotes().get(name)
    if not cfg:
        raise SystemExit("未知远端 %s（可选：%s）" % (name, ", ".join(load_remotes()) or "hosts.json 里还没配置"))
    target = "%s@%s" % (cfg["user"], cfg["ssh"])
    workdir = "/tmp/okrp-build-%d" % os.getpid()

    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tarpath = tf.name
    with tarfile.open(tarpath, "w") as t:
        for item in SRC_ITEMS:
            t.add(os.path.join(ROOT, item), arcname=item,
                  filter=lambda ti: None if ti.name.endswith(".o") else ti)
        t.add(os.path.join(ROOT, "okrp"), arcname="okrp")
    print("→ 上传源码到 %s:%s" % (target, workdir))
    sh(["ssh", "-o", "StrictHostKeyChecking=no", target, "mkdir -p %s" % workdir])
    sh(["scp", "-q", tarpath, "%s:%s/src.tar" % (target, workdir)])
    os.unlink(tarpath)

    print("→ 远端编译（%s）" % target)
    out = sh(["ssh", target,
              "cd %s && tar xf src.tar && make -B >/tmp/okrp-build.log 2>&1 && "
              "uname -m && ls -l okrpc" % workdir])
    lines = out.stdout.strip().splitlines()
    arch = cfg["arch"] or (lines[0].strip() if lines else "")
    print("  远端架构 %s" % arch)

    local = os.path.join(tempfile.gettempdir(), "okrpc-%s-%d" % (arch, os.getpid()))
    sh(["scp", "-q", "%s:%s/okrpc" % (target, workdir), local])
    size = os.path.getsize(local)
    print("  拉回 okrpc %d 字节" % size)
    sh(["ssh", target, "rm -rf %s" % workdir])
    return local, arch


def _b64(data):
    return "\n".join(textwrap.wrap(base64.b64encode(data).decode(), 76))


def _src_tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for item in SRC_ITEMS:
            t.add(os.path.join(ROOT, item), arcname=item,
                  filter=lambda ti: None if ti.name.endswith(".o") else ti)
    return buf.getvalue()


def make_single(note=""):
    os.makedirs(DIST, exist_ok=True)
    with open(os.path.join(ROOT, "installer.tpl")) as f:
        tpl = f.read()
    tpl = (tpl.replace("__VERSION__", VERSION)
              .replace("__SRC__", _b64(_src_tar())))
    out = os.path.join(DIST, "okrp-install-%s" % VERSION)
    with open(out, "w") as f:
        f.write(tpl)
    os.chmod(out, 0o755)

    h = hashlib.sha256()
    with open(out, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    sha = h.hexdigest()
    with open(out + ".sha256", "w") as f:
        f.write("%s  %s\n" % (sha, os.path.basename(out)))
    size = os.path.getsize(out)
    print("✓ %s  %.1f KB  %s%s" % (out, size / 1024.0, sha[:16], ("  " + note) if note else ""))
    return out


def cmd_native(_a):
    build_local()                 # 先在本机编一遍，编不过就不打包
    make_single("(本机预编校验通过)")


def cmd_remote(a):
    build_remote(a.name)          # 远端编一遍验证，产出仍是一个源码包
    make_single("(远端 %s 预编校验通过)" % a.name)


def cmd_all(_a):
    build_local()
    make_single("(本机预编校验通过)")
    for n in load_remotes():
        try:
            build_remote(n)
            print("  ✓ 远端 %s 预编通过" % n)
        except subprocess.CalledProcessError as e:
            print("× 远端 %s 失败：%s" % (n, (e.stderr or "").strip()[:120]))


def cmd_list(_a):
    if not os.path.isdir(DIST):
        print("还没有包，先 python3 pack.py native")
        return
    for f in sorted(os.listdir(DIST)):
        if f.startswith("okrp-install-") and not f.endswith(".sha256"):
            p = os.path.join(DIST, f)
            print("%-44s %8.1f KB  %s" % (f, os.path.getsize(p) / 1024.0,
                                          "可执行" if os.access(p, os.X_OK) else ""))


def main():
    ap = argparse.ArgumentParser(prog="pack.py")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("native").set_defaults(fn=cmd_native)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    sub.add_parser("all").set_defaults(fn=cmd_all)
    r = sub.add_parser("remote")
    r.add_argument("name", help="远端名（%s）" % (", ".join(load_remotes()) or "见 hosts.json"))
    r.set_defaults(fn=cmd_remote)
    a = ap.parse_args()
    if not getattr(a, "fn", None):
        ap.print_help()
        return 1
    a.fn(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
