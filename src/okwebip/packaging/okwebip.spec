# rpmbuild -ba src/okwebip/packaging/okwebip.spec
Name:           okwebip
Version:        0.1.0
Release:        1%{?dist}
Summary:        按账号记录客户机最新 IP 的 Web 服务
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
按账号记录最新访问 IP 的轻量 Web 服务（默认端口 3099，可环境变量 IPR_PORT/IPR_ADMIN_PATH 覆盖），并可生成客户机上报脚本。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okwebip.py %{buildroot}%{_bindir}/okwebip
install -Dm644 src/okwebip/packaging/okwebip.1 %{buildroot}%{_mandir}/man1/okwebip.1
gzip -9n %{buildroot}%{_mandir}/man1/okwebip.1
install -Dm644 src/okwebip/packaging/okwebip.service %{buildroot}%{_unitdir}/okwebip.service
install -Dm755 src/okwebip/packaging/okwebip.init %{buildroot}%{_initddir}/okwebip
install -Dm644 src/okwebip/packaging/okwebip.config %{buildroot}%{_sysconfdir}/okwebip.conf


%pre
if ! getent group okwebip >/dev/null 2>&1; then groupadd -r okwebip || true; fi
if ! id okwebip >/dev/null 2>&1; then
  useradd -r -M -g okwebip -d /var/lib/okwebip -s /sbin/nologin okwebip || true
fi

%post
%systemd_post okwebip.service
if [ ! -d /run/systemd/system ] && [ -x %{_initddir}/okwebip ]; then
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --add okwebip || true; fi
  %{_initddir}/okwebip restart || true
fi

%preun
%systemd_preun okwebip.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ]; then
  if [ -x %{_initddir}/okwebip ]; then %{_initddir}/okwebip stop || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del okwebip || true; fi
fi

%postun
%systemd_postun_with_restart okwebip.service
if [ "$1" = "0" ]; then
  if id okwebip >/dev/null 2>&1; then userdel okwebip >/dev/null 2>&1 || true; fi
  if getent group okwebip >/dev/null 2>&1; then groupdel okwebip >/dev/null 2>&1 || true; fi
fi

%files
%{_bindir}/okwebip
%{_mandir}/man1/okwebip.1*
%doc README.md
%{_unitdir}/okwebip.service
%attr(0755,root,root) %{_initddir}/okwebip
