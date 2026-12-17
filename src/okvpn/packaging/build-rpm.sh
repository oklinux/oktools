#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okvpn/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okvpn-$VER/src/okvpn"
cp -a okvpn README.md "$TOP/STAGE/okvpn-$VER/"
cp -a src/okvpn/packaging "$TOP/STAGE/okvpn-$VER/src/okvpn/"
tar czf "$TOP/SOURCES/okvpn-$VER.tar.gz" -C "$TOP/STAGE" "okvpn-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okvpn/packaging/okvpn.spec > "$TOP/SPECS/okvpn.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okvpn.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okvpn-*.rpm
