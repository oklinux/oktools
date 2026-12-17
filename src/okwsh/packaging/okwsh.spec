# rpmbuild -ba packaging/okwsh.spec
Name:           okwsh
Version:        0.5.1
Release:        1%{?dist}
Summary:        Browser-based local WebShell (terminal, file manager, virtual display)
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
Requires:       pam
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
%{?systemd_requires}

%description
okwsh 是单文件本机 WebShell（界面对标 Xshell），不是远程 SSH 客户端：
用本机系统账号密码（PAM）登录，直接进入本机 shell 和本机文件面板，权限按登录用户。
前端资源（xterm.js、noVNC）内嵌在单文件里，零第三方 Python 依赖（仅标准库）。
每个终端会话附带独立虚拟 X11 显示器（Xvnc，仅 unix socket），分辨率由浏览器决定，
画面经 noVNC 推送，鼠标/触摸/键盘输入回传；没有 Xvnc 时自动降级为纯终端。
支持 systemd 与 SysV（/etc/init.d/okwsh）两种启动方式。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okwsh %{buildroot}%{_bindir}/okwsh
install -Dm600 packaging/okwsh.config.json %{buildroot}%{_sysconfdir}/okwsh/config.json
install -Dm644 packaging/okwsh.service %{buildroot}%{_unitdir}/okwsh.service
install -Dm755 packaging/okwsh.init %{buildroot}%{_initddir}/okwsh
install -Dm644 packaging/okwsh.1 %{buildroot}%{_mandir}/man1/okwsh.1
gzip -9n %{buildroot}%{_mandir}/man1/okwsh.1

%post
%systemd_post okwsh.service
mkdir -p /var/log/okwsh
if [ ! -d /run/systemd/system ]; then
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --add okwsh || true; fi
  %{_initddir}/okwsh restart || true
fi

%preun
%systemd_preun okwsh.service
if [ "$1" = "0" ] && [ ! -d /run/systemd/system ] && [ -x %{_initddir}/okwsh ]; then
  %{_initddir}/okwsh stop || true
  if command -v chkconfig >/dev/null 2>&1; then chkconfig --del okwsh || true; fi
fi

%postun
%systemd_postun_with_restart okwsh.service
if [ "$1" = "0" ]; then
  rm -rf /var/log/okwsh
fi

%files
%{_bindir}/okwsh
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/okwsh/config.json
%{_unitdir}/okwsh.service
%attr(0755,root,root) %{_initddir}/okwsh
%{_mandir}/man1/okwsh.1*
%doc README.md
