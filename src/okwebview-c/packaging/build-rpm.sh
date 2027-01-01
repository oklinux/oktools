#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okwebview-c/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-$(sed -n 's/.*OKWEBVIEW_VERSION "\([0-9.]*\)".*/\1/p' src/okwebview-c/include/ok.h)}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okwebview-$VER"
cp -a src/okwebview-c "$TOP/STAGE/okwebview-$VER/"
rm -f "$TOP/STAGE/okwebview-$VER/okwebview-c"/okwebview \
      "$TOP/STAGE/okwebview-$VER/okwebview-c"/okget "$TOP/STAGE/okwebview-$VER/okwebview-c"/src/*.o
tar czf "$TOP/SOURCES/okwebview-$VER.tar.gz" -C "$TOP/STAGE" "okwebview-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okwebview-c/packaging/okwebview.spec > "$TOP/SPECS/okwebview.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okwebview.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okwebview-*.rpm 2>/dev/null || ls -lh rpm/
