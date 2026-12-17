#!/bin/sh
# 需要 rpmbuild（dnf install rpm-build / yum install rpm-build）。
# 用法：packaging/build-rpm.sh [版本号]   产物落在 dist/
set -e
cd "$(dirname "$0")/.."
VER=${1:-$(./okwsh version | awk '{print $2}')}
command -v rpmbuild >/dev/null || { echo "没装 rpmbuild（dnf install rpm-build）" >&2; exit 1; }

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
tar czf "$TOP/SOURCES/okwsh-$VER.tar.gz" \
    --exclude=dist --exclude=.git --exclude=__pycache__ --exclude=static \
    --transform "s,^\.,okwsh-$VER," .
sed "s/^Version:.*/Version:        $VER/" packaging/okwsh.spec > "$TOP/SPECS/okwsh.spec"

mkdir -p dist
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/okwsh.spec"
find "$TOP/RPMS" -name '*.rpm' -exec cp {} dist/ \;
ls -lh dist/*.rpm
