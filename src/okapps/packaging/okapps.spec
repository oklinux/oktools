# rpmbuild -ba src/okapps/packaging/okapps.spec
Name:           okapps
Version:        0.1.0
Release:        1%{?dist}
Summary:        apt 本地镜像、私有仓库构建与 deb 包改造工具
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires:       gpg
Requires:       dpkg-dev
# 推荐依赖：apt-mirror, alien, openssh-client

%description
apt 本地镜像、私有仓库构建和 deb 包改造综合工具。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okapps %{buildroot}%{{_bindir}}/okapps
install -Dm644 src/okapps/packaging/okapps.1 %{buildroot}%{{_mandir}}/man1/okapps.1
gzip -9n %{buildroot}%{_mandir}/man1/okapps.1


%files
%{_bindir}/okapps
%{_mandir}/man1/okapps.1*
%doc README.md
