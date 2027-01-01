# rpmbuild -ba src/okshareserver/packaging/okshareserver.spec
Name:           okshareserver
Version:        0.1.23
Release:        1%{?dist}
Summary:        BT/eD2K/KAD long-term seeding server
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      %{_arch}
BuildRequires:  gcc, make, zlib-devel
Requires:       glibc, zlib

%description
扫描共享目录，长时间做种 BT 种子，并通过 eD2K TCP 与 eMule KAD 共享文件。

%prep
%setup -q

%build
make -C src/okshareserver/c

%install
rm -rf %{buildroot}
install -Dm755 src/okshareserver/c/okshareserver %{buildroot}%{_bindir}/okshareserver
install -Dm644 src/okshareserver/packaging/okshareserver.conf %{buildroot}%{_sysconfdir}/okshareserver.conf
install -Dm644 src/okshareserver/packaging/okshareserver.service %{buildroot}/usr/lib/systemd/system/okshareserver.service
install -Dm755 src/okshareserver/packaging/okshareserver.init %{buildroot}%{_initrddir}/okshareserver
install -Dm644 src/okshareserver/packaging/okshareserver.1 %{buildroot}%{_mandir}/man1/okshareserver.1
gzip -9n %{buildroot}%{_mandir}/man1/okshareserver.1
mkdir -p %{buildroot}/Home/upload

%files
%{_bindir}/okshareserver
%config(noreplace) %{_sysconfdir}/okshareserver.conf
/usr/lib/systemd/system/okshareserver.service
%{_initrddir}/okshareserver
%{_mandir}/man1/okshareserver.1*
%doc src/okshareserver/c/README.md
%dir /Home/upload
