# rpmbuild -ba src/okautorun/packaging/okautorun.spec
Name:           okautorun
Version:        0.1.0
Release:        1%{?dist}
Summary:        开机自启框架（执行 /etc/okautorun）
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
通用开机自启框架，开机时执行 /etc/okautorun 中的命令。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okautorun %{buildroot}%{{_bindir}}/okautorun
install -Dm644 src/okautorun/packaging/okautorun.1 %{buildroot}%{{_mandir}}/man1/okautorun.1
gzip -9n %{buildroot}%{_mandir}/man1/okautorun.1
install -Dm644 src/okautorun/packaging/okautorun.config %{buildroot}%{_sysconfdir}/okautorun
install -Dm644 src/okautorun/packaging/okautorun.service %{buildroot}%{_unitdir}/okautorun.service
mkdir -p %%{buildroot}%%{_initddir}
ln -s %{_bindir}/okautorun %{buildroot}%{_initddir}/okautorun


%post
%systemd_post okautorun.service
if [ ! -d /run/systemd/system ] && [ -x %{_initddir}/okautorun ]; then
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --add okautorun || true; fi
  %{_initddir}/okautorun restart || true
fi

%preun
%systemd_preun okautorun.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ]; then
  if [ -x %{_initddir}/okautorun ]; then %{_initddir}/okautorun stop || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del okautorun || true; fi
fi

%postun
%systemd_postun_with_restart okautorun.service

%files
%{_bindir}/okautorun
%config(noreplace) %{_sysconfdir}/okautorun
%{_mandir}/man1/okautorun.1*
%doc README.md
%{_unitdir}/okautorun.service
%attr(0755,root,root) %{_initddir}/okautorun
