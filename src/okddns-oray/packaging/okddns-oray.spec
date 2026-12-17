# rpmbuild -ba src/okddns-oray/packaging/okddns-oray.spec
Name:           okddns-oray
Version:        0.1.0
Release:        1%{?dist}
Summary:        贝锐（花生壳）DDNS 更新
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires:       netcat
Requires:       wget
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
贝锐（花生壳）DDNS。先用 nc 探测目标地址 22 端口判断当前 IP 是否已生效，未生效才调用更新接口。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okddns-oray %{buildroot}%{{_bindir}}/okddns-oray
install -Dm644 src/okddns-oray/packaging/okddns-oray.1 %{buildroot}%{{_mandir}}/man1/okddns-oray.1
gzip -9n %{buildroot}%{_mandir}/man1/okddns-oray.1
mkdir -p %{buildroot}%{_datadir}/doc/okddns-oray
install -Dm644 src/okddns-oray/packaging/okddns-oray.conf.example %{buildroot}%{_datadir}/doc/okddns-oray/okddns-oray.conf.example
install -Dm644 src/okddns-oray/packaging/okddns-oray.service %{buildroot}%{_unitdir}/okddns-oray.service
mkdir -p %%{buildroot}%%{_initddir}
ln -s %{_bindir}/okddns-oray %{buildroot}%{_initddir}/okddns-oray


%post
%systemd_post okddns-oray.service
if [ ! -d /run/systemd/system ]; then
  echo "提示：请先配置 /etc/noip.cnf 或 /etc/okddns-oray-*.cnf，再启用 okddns-oray.service" >&2
fi

%preun
%systemd_preun okddns-oray.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ]; then
  if [ -x %{_initddir}/okddns-oray ]; then %{_initddir}/okddns-oray stop || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del okddns-oray || true; fi
fi

%postun
%systemd_postun_with_restart okddns-oray.service

%files
%{_bindir}/okddns-oray
%{_mandir}/man1/okddns-oray.1*
%doc README.md
%{_datadir}/doc/okddns-oray/okddns-oray.conf.example
%{_unitdir}/okddns-oray.service
%attr(0755,root,root) %{_initddir}/okddns-oray
