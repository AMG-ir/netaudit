%global debug_package %{nil}

Name:           netaudit
Version:        %{pkgver}
Release:        %{pkgrel}%{?dist}
Summary:        Network scanner and security audit toolkit (detection only)

License:        MIT
URL:            https://github.com/AMG-ir/netaudit
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

# Everything runs on the Python 3 standard library.
Requires:       python3 >= 3.9
# Fedora/RHEL package names differ from the Debian ones used by the .deb:
#   Debian iproute2     -> Fedora iproute
#   Debian iputils-ping -> Fedora iputils
Recommends:     iproute
Recommends:     iputils
Recommends:     python3-reportlab
#   Debian smbclient    -> Fedora/RHEL samba-client
#   Debian nfs-common   -> Fedora/RHEL nfs-utils (provides showmount)
Suggests:       samba-client
Suggests:       nfs-utils
Suggests:       nftables
Suggests:       python3-scapy

%{?systemd_requires}
BuildRequires:  systemd-rpm-macros

%description
NetAudit scans networks you own or are authorised to test and reports
weaknesses: open and risky services, outdated service versions, weak TLS,
exposed shares, default credentials and more. It is a detection and
enumeration tool, not an exploitation tool.

The package also ships a local, password-protected web dashboard
(netaudit-web), a read-only endpoint agent (netaudit-agent, with an optional
systemd unit that is NOT enabled automatically) and an IDS engine library.

PDF reports need python3-reportlab; the --check-shares option uses the
samba-client (smbclient) and nfs-utils (showmount) tools.

%prep
%autosetup -n %{name}-%{version}

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}%{_prefix}/lib/netaudit/web
install -d -m 0755 %{buildroot}%{_bindir}
install -d -m 0755 %{buildroot}%{_mandir}/man1
install -d -m 0755 %{buildroot}%{_unitdir}
install -d -m 0755 %{buildroot}%{_docdir}/%{name}

# program files (every top-level module; never tests or caches)
install -m 0644 *.py %{buildroot}%{_prefix}/lib/netaudit/
install -m 0644 web/index.html %{buildroot}%{_prefix}/lib/netaudit/web/index.html
install -m 0644 web/__init__.py %{buildroot}%{_prefix}/lib/netaudit/web/__init__.py

# commands + man pages + systemd unit (reuse the packaging/debian assets so
# there is a single source of truth for the wrappers, man pages and unit)
for cmd in netaudit netaudit-web netaudit-agent; do
    install -m 0755 packaging/debian/wrapper-$cmd %{buildroot}%{_bindir}/$cmd
    install -m 0644 packaging/debian/$cmd.1 %{buildroot}%{_mandir}/man1/$cmd.1
done
install -m 0644 packaging/debian/netaudit-agent.service %{buildroot}%{_unitdir}/netaudit-agent.service

# docs
install -m 0644 README.md CHANGELOG.md SECURITY.md LICENSE %{buildroot}%{_docdir}/%{name}/

%post
# Pre-compile so the first run is not slow and works for users who cannot
# write __pycache__ under /usr/lib.
/usr/bin/python3 -m compileall -q %{_prefix}/lib/netaudit >/dev/null 2>&1 || :
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    # On upgrade ($1 >= 2) restart the agent only if the operator enabled it.
    if [ "$1" -ge 2 ] && systemctl is-enabled netaudit-agent.service >/dev/null 2>&1; then
        systemctl try-restart netaudit-agent.service >/dev/null 2>&1 || :
    fi
fi

%preun
# $1 == 0 on erase (not upgrade). Stop and disable so the enablement symlink
# is not left pointing at a unit that no longer exists.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop netaudit-agent.service >/dev/null 2>&1 || :
    systemctl disable netaudit-agent.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi
# bytecode written by %post is not tracked by the package manager
find %{_prefix}/lib/netaudit -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || :

%files
%license %{_docdir}/%{name}/LICENSE
%doc %{_docdir}/%{name}/README.md
%doc %{_docdir}/%{name}/CHANGELOG.md
%doc %{_docdir}/%{name}/SECURITY.md
%{_prefix}/lib/netaudit/
%{_bindir}/netaudit
%{_bindir}/netaudit-web
%{_bindir}/netaudit-agent
%{_mandir}/man1/netaudit.1*
%{_mandir}/man1/netaudit-web.1*
%{_mandir}/man1/netaudit-agent.1*
%{_unitdir}/netaudit-agent.service

%changelog
* Fri Dec 18 2026 NetAudit Maintainer <maintainer@example.invalid> - %{pkgver}-%{pkgrel}
- Initial RPM (Fedora/RHEL/CentOS/Stream) packaging, mirroring the Debian package.
