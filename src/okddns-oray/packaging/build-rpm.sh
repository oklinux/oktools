#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okddns-oray/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okddns-oray-$VER/src/okddns-oray"
cp -a okddns-oray README.md "$TOP/STAGE/okddns-oray-$VER/"
cp -a src/okddns-oray/packaging "$TOP/STAGE/okddns-oray-$VER/src/okddns-oray/"
tar czf "$TOP/SOURCES/okddns-oray-$VER.tar.gz" -C "$TOP/STAGE" "okddns-oray-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okddns-oray/packaging/okddns-oray.spec > "$TOP/SPECS/okddns-oray.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okddns-oray.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okddns-oray-*.rpm
