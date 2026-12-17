#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okqn/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okqn-$VER/src/okqn"
cp -a okqn README.md "$TOP/STAGE/okqn-$VER/"
cp -a src/okqn/packaging "$TOP/STAGE/okqn-$VER/src/okqn/"
tar czf "$TOP/SOURCES/okqn-$VER.tar.gz" -C "$TOP/STAGE" "okqn-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okqn/packaging/okqn.spec > "$TOP/SPECS/okqn.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okqn.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okqn-*.rpm
