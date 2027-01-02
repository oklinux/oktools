#!/bin/sh
# 生成单文件安装包 okshareserver-install-<ver>（与 okrp、okwebview 同一形态）：
# bash 单文件，内嵌 heredoc 明文源码，目标机现场编译，编好后用二进制替换自身。
# 用法：src/okshareserver/packaging/build-install.sh
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
python3 src/okshareserver/packaging/pack.py
