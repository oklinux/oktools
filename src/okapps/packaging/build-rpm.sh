#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okapps/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okapps-$VER/src/okapps"
cp -a okapps README.md "$TOP/STAGE/okapps-$VER/"
cp -a src/okapps/packaging "$TOP/STAGE/okapps-$VER/src/okapps/"
tar czf "$TOP/SOURCES/okapps-$VER.tar.gz" -C "$TOP/STAGE" "okapps-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okapps/packaging/okapps.spec > "$TOP/SPECS/okapps.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okapps.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okapps-*.rpm
