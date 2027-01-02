#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okshareserver 单文件安装包生成器（Python 只用在这里：拼装单文件）。

产物 dist/okshareserver-install-<ver> 是一个可执行的 bash 单文件：
    - C 源码与头文件逐文件用 tee heredoc 明文内嵌，不压缩、不 base64，不依赖 tar
    - 首次运行在目标机现场 make，装到 $PREFIX/bin
    - 编好后用二进制替换本文件，之后直接以原生二进制运行

用法：
    python3 packaging/pack.py            生成 + 本机预编校验
    python3 packaging/pack.py list       看已产出的包
"""

import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # src/okshareserver
CB = os.path.join(ROOT, "c")
PKG = os.path.join(ROOT, "packaging")
DIST = os.path.join(ROOT, "dist")


def version():
    with open(os.path.join(CB, "include", "okss.h"), encoding="utf-8") as f:
        for line in f:
            if "OKSS_VERSION" in line:
                return line.split('"')[1]
    raise SystemExit("okss.h 里找不到 OKSS_VERSION")


def collect():
    out = [("Makefile", os.path.join(CB, "Makefile"))]
    for sub in ("include", "src"):
        d = os.path.join(CB, sub)
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if os.path.isfile(p) and not name.endswith(".o"):
                out.append((sub + "/" + name, p))
    for name in ("okshareserver.conf", "okshareserver.service",
                 "okshareserver.init", "okshareserver.1"):
        out.append(("etc/" + name, os.path.join(PKG, name)))
    return out


def files_block():
    parts = []
    for rel, path in collect():
        with open(path, encoding="utf-8") as f:
            data = f.read()
        if not data.endswith("\n"):
            data += "\n"
        mark = "OKSS_SRC_" + rel.replace("/", "_").replace(".", "_").upper()
        parts.append("tee %s <<'%s' >/dev/null\n%s%s\n" % (rel, mark, data, mark))
    return "\n".join(parts)


def build_check():
    """本机先编一遍：编不过就不出包。"""
    r = subprocess.run(["make", "-B", "-j4"], cwd=CB, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr[-1500:])
        raise SystemExit("本机预编失败，未出包")
    if not os.path.isfile(os.path.join(CB, "okshareserver")):
        raise SystemExit("编译没有产出 okshareserver")


def main():
    ver = version()
    build_check()
    with open(os.path.join(PKG, "installer.tpl"), encoding="utf-8") as f:
        tpl = f.read()
    files = collect()
    tpl = tpl.replace("__VERSION__", ver).replace("__FILES__", files_block())

    os.makedirs(DIST, exist_ok=True)
    out = os.path.join(DIST, "okshareserver-install-%s" % ver)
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
    print("✓ %s  %.1f KB  %d 个源文件  %s" % (out, os.path.getsize(out) / 1024.0,
                                             len(files), sha[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
