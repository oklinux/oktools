#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okgit/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okgit-$VER/src/okgit"
cp -a okgit README.md "$TOP/STAGE/okgit-$VER/"
cp -a src/okgit/packaging "$TOP/STAGE/okgit-$VER/src/okgit/"
tar czf "$TOP/SOURCES/okgit-$VER.tar.gz" -C "$TOP/STAGE" "okgit-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okgit/packaging/okgit.spec > "$TOP/SPECS/okgit.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okgit.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okgit-*.rpm
