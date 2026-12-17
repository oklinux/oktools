#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：src/okssh/packaging/build-rpm.sh [版本号]   产物落在仓库根 rpm/
set -e
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$REPO"
VER=${1:-0.1.0}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$TOP/STAGE/okssh-$VER/src/okssh"
cp -a okssh README.md "$TOP/STAGE/okssh-$VER/"
cp -a src/okssh/packaging "$TOP/STAGE/okssh-$VER/src/okssh/"
tar czf "$TOP/SOURCES/okssh-$VER.tar.gz" -C "$TOP/STAGE" "okssh-$VER"
sed "s/^Version:.*/Version:        $VER/" src/okssh/packaging/okssh.spec > "$TOP/SPECS/okssh.spec"
mkdir -p rpm
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okssh.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} rpm/ \;
ls -lh rpm/okssh-*.rpm
