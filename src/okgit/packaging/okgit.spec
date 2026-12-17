# rpmbuild -ba src/okgit/packaging/okgit.spec
Name:           okgit
Version:        0.1.0
Release:        1%{?dist}
Summary:        一键 git add/commit/push（带凭据缓存）
License:        MIT
URL:            https://github.com/oklinux/oktools
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       bash
Requires:       git
# 推荐依赖：python3, python3-pynput

%description
在当前仓库一键 git add -A && git commit && git push，凭据缓存到 ~/.git-credentials。

%prep
%setup -q

%build
:

%install
rm -rf %{buildroot}
install -Dm755 okgit %{buildroot}%{{_bindir}}/okgit
install -Dm644 src/okgit/packaging/okgit.1 %{buildroot}%{{_mandir}}/man1/okgit.1
gzip -9n %{buildroot}%{_mandir}/man1/okgit.1


%files
%{_bindir}/okgit
%{_mandir}/man1/okgit.1*
%doc README.md
