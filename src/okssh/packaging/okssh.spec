# rpmbuild -ba src/okssh/packaging/okssh.spec
Name:           okssh
Version:        0.1.0
Release:        1%{?dist}
Summary:        加密保管 SSH 账号密码的命令行登录工具
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
Requires:       openssh-client

%description
凭据存入加密库 ~/.okssh/vault.json，用 SSH_ASKPASS 传密码，纯终端可用，零第三方 Python 依赖。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okssh %{buildroot}%{{_bindir}}/okssh
install -Dm644 src/okssh/packaging/okssh.1 %{buildroot}%{{_mandir}}/man1/okssh.1
gzip -9n %{buildroot}%{_mandir}/man1/okssh.1


%files
%{_bindir}/okssh
%{_mandir}/man1/okssh.1*
%doc README.md
