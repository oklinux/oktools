# rpmbuild -ba src/mousekey/packaging/mousekey.spec
Name:           mousekey
Version:        0.3
Release:        1%{?dist}
Summary:        键盘模拟鼠标与手机浏览器远程控制
License:        GPLv2
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
Recommends:     python3-pynput, python3-evdev
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
单文件 Python 3 工具：本机用数字小键盘或笔记本主键区控制鼠标，另内置 Web 服务供手机浏览器远程控制鼠标和键盘。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 mousekey.py %{buildroot}%{_bindir}/mousekey
install -Dm644 src/mousekey/packaging/mousekey.1 %{buildroot}%{_mandir}/man1/mousekey.1
gzip -9n %{buildroot}%{_mandir}/man1/mousekey.1
install -Dm644 src/mousekey/packaging/mouseremote.service %{buildroot}%{_unitdir}/mouseremote.service
install -Dm755 src/mousekey/packaging/mousekey.init %{buildroot}%{_initddir}/mouseremote
install -Dm644 src/mousekey/packaging/LICENSE %{buildroot}%{_datadir}/doc/mousekey/LICENSE
install -d %{buildroot}%{_datadir}/ok-mousekey

%post
%systemd_post mouseremote.service
echo "提示：请先执行 mousekey passwd 设置访问密码，再 systemctl enable --now mouseremote.service" >&2

%preun
%systemd_preun mouseremote.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ]; then
  if [ -x %{_initddir}/mouseremote ]; then %{_initddir}/mouseremote stop || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del mouseremote || true; fi
fi

%postun
%systemd_postun_with_restart mouseremote.service
if [ "$1" = "0" ]; then
  rm -f %{_datadir}/ok-mousekey/secret
  rmdir %{_datadir}/ok-mousekey 2>/dev/null || true
fi

%files
%{_bindir}/mousekey
%{_mandir}/man1/mousekey.1*
%{_unitdir}/mouseremote.service
%attr(0755,root,root) %{_initddir}/mouseremote
%dir %{_datadir}/ok-mousekey
%{_datadir}/doc/mousekey/LICENSE
%doc README.md
