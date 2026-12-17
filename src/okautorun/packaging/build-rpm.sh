#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okautorun/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okautorun-$VER/src/okautorun"
cp -a okautorun README.md "$TOP/STAGE/okautorun-$VER/"
cp -a src/okautorun/packaging "$TOP/STAGE/okautorun-$VER/src/okautorun/"
tar czf "$TOP/SOURCES/okautorun-$VER.tar.gz" -C "$TOP/STAGE" "okautorun-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okautorun/packaging/okautorun.spec > "$TOP/SPECS/okautorun.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okautorun.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okautorun-*.rpm
