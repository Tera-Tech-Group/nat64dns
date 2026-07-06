set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

name := "nat64dns"
version := `sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | sed -n '1p'`
release := env_var_or_default("RELEASE", "1")
dist := env_var_or_default("DIST", ".fc44")
gpg_name := env_var_or_default("GPG_NAME", "")

_default:
    @just --list

# Build the Fedora 44 RPM without using ~/rpmbuild.
build: rpm

rpm:
    #!/usr/bin/env bash
    set -euo pipefail

    rm -rf .rpm
    mkdir -p .rpm/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

    tar \
      --exclude='./.git' \
      --exclude='./.rpm' \
      --exclude='./target' \
      --transform='s,^\./,{{name}}-{{version}}/,' \
      -czf .rpm/SOURCES/{{name}}-{{version}}.tar.gz .

    cat > .rpm/SPECS/{{name}}.spec <<'EOF'
    Name:           {{name}}
    Version:        {{version}}
    Release:        {{release}}%{?dist}
    Summary:        NAT64 DNS helper
    License:        LicenseRef-Unknown
    Source0:        %{name}-%{version}.tar.gz

    BuildRequires:  cargo
    BuildRequires:  rust
    BuildRequires:  gcc
    BuildRequires:  systemd-rpm-macros
    %{?systemd_requires}

    %description
    NAT64 DNS helper.

    %prep
    %autosetup

    %build
    cargo build --release --locked

    %install
    install -Dpm 0755 target/release/%{name} %{buildroot}%{_bindir}/%{name}
    install -Dpm 0644 systemd/%{name}.service %{buildroot}%{_unitdir}/%{name}.service

    %post
    %systemd_post %{name}.service

    %preun
    %systemd_preun %{name}.service

    %postun
    %systemd_postun_with_restart %{name}.service

    %files
    %{_bindir}/%{name}
    %{_unitdir}/%{name}.service

    %changelog
    * Sun Jul 05 2026 nat64dns local build <local> - {{version}}-{{release}}
    - Local Fedora 44 build.
    EOF

    rpmbuild -ba --nodeps \
      --define "_topdir $PWD/.rpm" \
      --define "dist {{dist}}" \
      .rpm/SPECS/{{name}}.spec

    find .rpm/RPMS .rpm/SRPMS -type f -name '*.rpm' -print

# GPG-sign existing RPMs in .rpm/. Set GPG_NAME to select the key.
sign:
    #!/usr/bin/env bash
    set -euo pipefail

    if [ -z "{{gpg_name}}" ]; then
      echo "Set GPG_NAME to your RPM signing key, for example:" >&2
      echo "  GPG_NAME='Your Name <you@example.com>' just signed" >&2
      exit 1
    fi

    rpmsign --define "_gpg_name {{gpg_name}}" --addsign .rpm/RPMS/*/*.rpm .rpm/SRPMS/*.rpm

# Build, then GPG-sign the RPMs.
signed: rpm sign

clean:
    rm -rf .rpm
