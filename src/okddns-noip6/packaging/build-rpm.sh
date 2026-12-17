#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okddns-noip6/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okddns-noip6-$VER/src/okddns-noip6"
cp -a okddns-noip6 README.md "$TOP/STAGE/okddns-noip6-$VER/"
cp -a src/okddns-noip6/packaging "$TOP/STAGE/okddns-noip6-$VER/src/okddns-noip6/"
tar czf "$TOP/SOURCES/okddns-noip6-$VER.tar.gz" -C "$TOP/STAGE" "okddns-noip6-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okddns-noip6/packaging/okddns-noip6.spec > "$TOP/SPECS/okddns-noip6.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okddns-noip6.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okddns-noip6-*.rpm
