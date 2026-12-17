# rpmbuild -ba src/okqn/packaging/okqn.spec
Name:           okqn
Version:        0.1.0
Release:        1%{?dist}
Summary:        基于 qshell 的七牛云存储同步与静态索引生成
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash

%description
读取 qn-*.conf 配置（name/dir/title），生成 /bin/okqn-<名称> 独立实例并注册开机服务。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okqn %{buildroot}%{{_bindir}}/okqn
install -Dm644 src/okqn/packaging/okqn.1 %{buildroot}%{{_mandir}}/man1/okqn.1
gzip -9n %{buildroot}%{_mandir}/man1/okqn.1


%files
%{_bindir}/okqn
%{_mandir}/man1/okqn.1*
%doc README.md
