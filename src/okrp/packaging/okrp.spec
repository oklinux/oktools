# rpmbuild -ba src/okrp/packaging/okrp.spec
Name:           okrp
Version:        0.8.2
Release:        1%{?dist}
Summary:        隧道与反向代理安装包（源码内嵌，现场编译）
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
# 推荐依赖：gcc, make, libc6-dev

%description
okrp 单文件自解压安装包：包内只有 C 源码，目标机现场 make；装完后 okrpc 是 C 单二进制，okrp 是 POSIX sh 壳。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okrp %{buildroot}%{{_bindir}}/okrp
install -Dm644 src/okrp/packaging/okrp.1 %{buildroot}%{{_mandir}}/man1/okrp.1
gzip -9n %{buildroot}%{_mandir}/man1/okrp.1


%files
%{_bindir}/okrp
%{_mandir}/man1/okrp.1*
%doc README.md
