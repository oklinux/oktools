# rpmbuild -ba src/okddns-noip6/packaging/okddns-noip6.spec
Name:           okddns-noip6
Version:        0.1.0
Release:        1%{?dist}
Summary:        每步（meibu）IPv6 DDNS 与 IPv6 默认路由维护
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires:       iproute2
Requires:       wget
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
守护循环，维护 IPv6 默认路由，并在全局 IPv6 地址变化时向每步（meibu）上报。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okddns-noip6 %{buildroot}%{{_bindir}}/okddns-noip6
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.1 %{buildroot}%{{_mandir}}/man1/okddns-noip6.1
gzip -9n %{buildroot}%{_mandir}/man1/okddns-noip6.1
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.config %{buildroot}%{_sysconfdir}/noip.cnf
install -Dm644 src/okddns-noip6/packaging/okddns-noip6.service %{buildroot}%{_unitdir}/okddns-noip6.service
mkdir -p %%{buildroot}%%{_initddir}
ln -s %{_bindir}/okddns-noip6 %{buildroot}%{_initddir}/okddns-noip6


%post
%systemd_post okddns-noip6.service
if [ ! -d /run/systemd/system ]; then
  echo "提示：请先配置 /etc/noip.cnf 或 /etc/okddns-oray-*.cnf，再启用 okddns-noip6.service" >&2
fi

%preun
%systemd_preun okddns-noip6.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ]; then
  if [ -x %{_initddir}/okddns-noip6 ]; then %{_initddir}/okddns-noip6 stop || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del okddns-noip6 || true; fi
fi

%postun
%systemd_postun_with_restart okddns-noip6.service

%files
%{_bindir}/okddns-noip6
%config(noreplace) %{_sysconfdir}/noip.cnf
%{_mandir}/man1/okddns-noip6.1*
%doc README.md
%{_unitdir}/okddns-noip6.service
%attr(0755,root,root) %{_initddir}/okddns-noip6
