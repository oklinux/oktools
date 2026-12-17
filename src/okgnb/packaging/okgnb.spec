# rpmbuild -ba src/okgnb/packaging/okgnb.spec
Name:           okgnb
Version:        1.5.0.c
Release:        1%{?dist}
Summary:        GNB 1.5.0.c 组网工具（源码内嵌）
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
Requires:       iproute2
# 推荐依赖：gcc, make

%description
GNB 1.5.0.c 组网工具，源码内嵌在脚本里，可现场编译，双守护（okgnb-attend / okgnb-keeper）管理节点。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okgnb %{buildroot}%{{_bindir}}/okgnb
install -Dm644 src/okgnb/packaging/okgnb.1 %{buildroot}%{{_mandir}}/man1/okgnb.1
gzip -9n %{buildroot}%{_mandir}/man1/okgnb.1


%files
%{_bindir}/okgnb
%{_mandir}/man1/okgnb.1*
%doc README.md
