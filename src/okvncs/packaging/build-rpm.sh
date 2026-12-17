#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okvncs/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okvncs-$VER/src/okvncs"
cp -a okvncs README.md "$TOP/STAGE/okvncs-$VER/"
cp -a src/okvncs/packaging "$TOP/STAGE/okvncs-$VER/src/okvncs/"
tar czf "$TOP/SOURCES/okvncs-$VER.tar.gz" -C "$TOP/STAGE" "okvncs-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okvncs/packaging/okvncs.spec > "$TOP/SPECS/okvncs.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okvncs.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okvncs-*.rpm
