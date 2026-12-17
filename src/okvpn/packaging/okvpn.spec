# rpmbuild -ba src/okvpn/packaging/okvpn.spec
Name:           okvpn
Version:        0.1.0
Release:        1%{?dist}
Summary:        PPTP VPN 客户端拨号与服务器配置
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires:       iptables
Requires:       sed
# 推荐依赖：ppp, pptp-linux

%description
PPTP 拨号工具，支持客户端与服务器两种角色，配置写入 /etc/vpn-userscfg。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okvpn %{buildroot}%{{_bindir}}/okvpn
install -Dm644 src/okvpn/packaging/okvpn.1 %{buildroot}%{{_mandir}}/man1/okvpn.1
gzip -9n %{buildroot}%{_mandir}/man1/okvpn.1


%files
%{_bindir}/okvpn
%{_mandir}/man1/okvpn.1*
%doc README.md
