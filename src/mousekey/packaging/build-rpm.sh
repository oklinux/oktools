#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/mousekey/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.3}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/mousekey-$VER/src/mousekey"
cp -a mousekey.py README.md "$TOP/STAGE/mousekey-$VER/"
cp -a src/mousekey/packaging "$TOP/STAGE/mousekey-$VER/src/mousekey/"
tar czf "$TOP/SOURCES/mousekey-$VER.tar.gz" -C "$TOP/STAGE" "mousekey-$VER"
sed "s/^Version:.*/Version:        $VER/" src/mousekey/packaging/mousekey.spec > "$TOP/SPECS/mousekey.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/mousekey.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/mousekey-*.rpm
