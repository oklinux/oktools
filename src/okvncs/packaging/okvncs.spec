# rpmbuild -ba src/okvncs/packaging/okvncs.spec
Name:           okvncs
Version:        0.1.0
Release:        1%{?dist}
Summary:        VNC/xrdp 远程桌面部署工具
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
# 推荐依赖：tigervnc-standalone-server, xrdp

%description
一键部署 VNC 远程桌面：创建 vncuser、生成 xstartup、启动 vncserver，并通过 okfrp 暴露端口；也支持 xrdp。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okvncs %{buildroot}%{{_bindir}}/okvncs
install -Dm644 src/okvncs/packaging/okvncs.1 %{buildroot}%{{_mandir}}/man1/okvncs.1
gzip -9n %{buildroot}%{_mandir}/man1/okvncs.1


%files
%{_bindir}/okvncs
%{_mandir}/man1/okvncs.1*
%doc README.md
