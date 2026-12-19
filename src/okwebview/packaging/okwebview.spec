# rpmbuild -ba src/okwebview/packaging/okwebview.spec
Name:           okwebview
Version:        0.2.0
Release:        1%{?dist}
Summary:        SSH 下使用的轻量交互式网页/下载工具
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3
# 推荐依赖：python3-pyqt5, python3-pyqt5.qtwebkit, python3-gi, gir1.2-webkit2-4.0, qtbase5-dev, libqt5webkit5-dev, build-essential

%description
轻量交互式网页工具，qt / pyqt / gtk / http 四后端自动选择；另支持 HTTP/FTP/file/BitTorrent/eD2K/KAD 下载、源发布与截图。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okwebview %{buildroot}%{_bindir}/okwebview
install -Dm644 src/okwebview/packaging/okwebview.1 %{buildroot}%{_mandir}/man1/okwebview.1
gzip -9n %{buildroot}%{_mandir}/man1/okwebview.1


%files
%{_bindir}/okwebview
%{_mandir}/man1/okwebview.1*
%doc README.md
