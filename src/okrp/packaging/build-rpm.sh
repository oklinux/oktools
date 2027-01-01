#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okrp/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKRP_VERSION "\([0-9.]*\)".*/\1/p' src/okrp/include/okrp.h)}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okrp-$VER/src/okrp"
cp -a okrp README.md "$TOP/STAGE/okrp-$VER/"
cp -a src/okrp/packaging "$TOP/STAGE/okrp-$VER/src/okrp/"
tar czf "$TOP/SOURCES/okrp-$VER.tar.gz" -C "$TOP/STAGE" "okrp-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okrp/packaging/okrp.spec > "$TOP/SPECS/okrp.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okrp.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okrp-*.rpm
