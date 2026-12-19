#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okpkg/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.1}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okpkg-$VER/src/okpkg"
cp -a okpkg README.md "$TOP/STAGE/okpkg-$VER/"
cp -a src/okpkg/packaging "$TOP/STAGE/okpkg-$VER/src/okpkg/"
tar czf "$TOP/SOURCES/okpkg-$VER.tar.gz" -C "$TOP/STAGE" "okpkg-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okpkg/packaging/okpkg.spec > "$TOP/SPECS/okpkg.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okpkg.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okpkg-*.rpm
