# rpmbuild -ba src/okpkg/packaging/okpkg.spec
Name:           okpkg
Version:        0.1.0
Release:        1%{?dist}
Summary:        在 Slackware 上转换安装 deb 包
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3

%description
解析并拆开 deb，按 Slackware 布局重打成 txz，再交给 installpkg/upgradepkg，同时提供仓库索引、下载与安全检查。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okpkg %{buildroot}%{{_bindir}}/okpkg
install -Dm644 src/okpkg/packaging/okpkg.1 %{buildroot}%{{_mandir}}/man1/okpkg.1
gzip -9n %{buildroot}%{_mandir}/man1/okpkg.1


%files
%{_bindir}/okpkg
%{_mandir}/man1/okpkg.1*
%doc README.md
