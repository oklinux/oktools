#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okwebview/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.4.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okwebview-$VER/src/okwebview"
cp -a okwebview README.md "$TOP/STAGE/okwebview-$VER/"
cp -a src/okwebview/packaging "$TOP/STAGE/okwebview-$VER/src/okwebview/"
tar czf "$TOP/SOURCES/okwebview-$VER.tar.gz" -C "$TOP/STAGE" "okwebview-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okwebview/packaging/okwebview.spec > "$TOP/SPECS/okwebview.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okwebview.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okwebview-*.rpm
