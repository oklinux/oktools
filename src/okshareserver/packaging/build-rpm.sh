#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okshareserver/packaging/build-rpm.sh [版本号]
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.3}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okshareserver-$VER/src/okshareserver"
cp -a okshareserver README.md "$TOP/STAGE/okshareserver-$VER/"
cp -a src/okshareserver/packaging "$TOP/STAGE/okshareserver-$VER/src/okshareserver/"
tar czf "$TOP/SOURCES/okshareserver-$VER.tar.gz" -C "$TOP/STAGE" "okshareserver-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okshareserver/packaging/okshareserver.spec > "$TOP/SPECS/okshareserver.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okshareserver.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okshareserver-*.rpm
