#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okgnb/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-1.5.0.c}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okgnb-$VER/src/okgnb"
cp -a okgnb README.md "$TOP/STAGE/okgnb-$VER/"
cp -a src/okgnb/packaging "$TOP/STAGE/okgnb-$VER/src/okgnb/"
tar czf "$TOP/SOURCES/okgnb-$VER.tar.gz" -C "$TOP/STAGE" "okgnb-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okgnb/packaging/okgnb.spec > "$TOP/SPECS/okgnb.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okgnb.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okgnb-*.rpm
