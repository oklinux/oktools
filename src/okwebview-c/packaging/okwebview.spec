# rpmbuild -ba src/okwebview-c/packaging/okwebview.spec
Name:           okwebview
Version:        0.5.0
Release:        1%{?dist}
Summary:        WebKit/Qt/HTTP 浏览与下载工具（C 实现）
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  gcc, make, openssl-devel
Requires:       openssl-libs
Recommends:     webkit2gtk4.1

%description
okwebview 是 C 重写的浏览与交互工具，后端可选 qt/gtk/http；下载能力已拆分为独立
可执行文件 okget（HTTP(S)/BT(含 DHT/LSD/uTP)/eD2K/OKUDP，含 eD2K 共享服务）。

%prep
%setup -q

%build
make -C src/okwebview-c -j"$(nproc 2>/dev/null || echo 2)"

%install
rm -rf %{buildroot}
install -Dm755 src/okwebview-c/okwebview %{buildroot}%{_bindir}/okwebview
install -Dm755 src/okwebview-c/okget     %{buildroot}%{_bindir}/okget
install -Dm644 src/okwebview-c/packaging/okwebview.1 %{buildroot}%{_mandir}/man1/okwebview.1
install -Dm644 src/okwebview-c/packaging/okget.1     %{buildroot}%{_mandir}/man1/okget.1
gzip -9n %{buildroot}%{_mandir}/man1/okwebview.1 %{buildroot}%{_mandir}/man1/okget.1
install -Dm644 src/okwebview-c/PARITY.md %{buildroot}%{_docdir}/okwebview/PARITY.md

%files
%{_bindir}/okwebview
%{_bindir}/okget
%{_mandir}/man1/okwebview.1*
%{_mandir}/man1/okget.1*
%doc PARITY.md
