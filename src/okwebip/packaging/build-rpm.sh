#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okwebip/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okwebip-$VER/src/okwebip"
cp -a okwebip.py README.md "$TOP/STAGE/okwebip-$VER/"
cp -a src/okwebip/packaging "$TOP/STAGE/okwebip-$VER/src/okwebip/"
tar czf "$TOP/SOURCES/okwebip-$VER.tar.gz" -C "$TOP/STAGE" "okwebip-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okwebip/packaging/okwebip.spec > "$TOP/SPECS/okwebip.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okwebip.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okwebip-*.rpm
