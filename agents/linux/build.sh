#!/usr/bin/env bash
# Пакеты mfa-gate-login для Linux: помощник на Go и модуль PAM, .deb и .rpm для amd64 и arm64. Модуль собирается в контейнере, требования к glibc проверяются.
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(tr -d '[:space:]' < ../VERSION)"
out="$PWD/dist"; mkdir -p "$out"
work="$(mktemp -d "$out/work.XXXX")"; trap 'rm -rf "$work"' EXIT
image="$(docker build -q - <<'DOCKER'
FROM debian:12-slim
RUN dpkg --add-architecture arm64 && apt-get update -q && apt-get install -y -q --no-install-recommends rpm gcc libc6-dev libpam0g-dev gcc-aarch64-linux-gnu libc6-dev-arm64-cross libpam0g-dev:arm64
DOCKER
)"
for arch in amd64 arm64; do
  case $arch in amd64) triplet=x86_64-linux-gnu cpu=x86_64 ;; arm64) triplet=aarch64-linux-gnu cpu=aarch64 ;; esac
  root="$work/$arch"; mkdir -p "$root"/{DEBIAN,usr/sbin,usr/lib/$triplet/security,usr/share/doc/mfa-gate-login}
  (cd helper && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$root/usr/sbin/mfa-gate-login" .)
  module="$root/usr/lib/$triplet/security/pam_mfa_gate.so"
  docker run --rm -i -v "$PWD/linux:/src:ro" "$image" sh -euc '
    $1-gcc -Wall -Wextra -Werror -O2 -fPIC -shared -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -o /tmp/m.so /src/pam_mfa_gate.c -lpam
    $1-strip /tmp/m.so
    $1-objdump -T /tmp/m.so | grep -oE "GLIBC_2\.[0-9]+" | cut -d. -f2 | sort -n | tail -1 | { read v; [ "$v" -le 28 ] || { echo "нужна glibc 2.$v" >&2; exit 1; }; }
    cat /tmp/m.so' sh "$triplet" < /dev/null > "$module"
  cp ../LICENSE "$root/usr/share/doc/mfa-gate-login/copyright"
  cat > "$root/DEBIAN/control" <<EOF_C
Package: mfa-gate-login
Version: $version
Architecture: $arch
Maintainer: MFA Gate <noreply@example.org>
Depends: libc6 (>= 2.28), libpam0g
Recommends: openssh-server
Section: admin
Priority: optional
Homepage: https://github.com/calleograph/mfa-gate
Description: MFA Gate second factor for Linux sign-in
 Asks for a phone approval or a one-time code after the password: SSH, sudo, su, console, desktop, xrdp.
EOF_C
  hint='[ -e /etc/mfa-gate/login.conf ] || echo "Второй фактор ещё не включён. Настройте: sudo mfa-gate-login setup"'
  # без модуля строки в /etc/pam.d закрыли бы вход: убираем их до удаления файлов
  off='if [ -e /etc/mfa-gate/login.conf ]; then mfa-gate-login remove; fi'
  printf '#!/bin/sh\nif [ "$1" = configure ]; then %s; fi\nexit 0\n' "$hint" > "$root/DEBIAN/postinst"
  printf '#!/bin/sh\nset -e\nif [ "$1" = remove ]; then %s; fi\nexit 0\n' "$off" > "$root/DEBIAN/prerm"
  printf '#!/bin/sh\n[ "$1" = purge ] && rm -rf /etc/mfa-gate\nexit 0\n' > "$root/DEBIAN/postrm"
  chmod 755 "$root"/DEBIAN/p* "$root"/usr/sbin/*; find "$root" -type d -exec chmod 755 {} +; chmod 644 "$module" "$root"/usr/share/doc/*/*
  dpkg-deb -Zxz --root-owner-group --build "$root" "$out/mfa-gate-login-$version-linux-$arch.deb" >&2

  # в ALT до p11 каталог /lib64 — не ссылка на /usr/lib64, а модули PAM ищет именно там
  cat > "$work/$arch.spec" <<EOF_S
Name: mfa-gate-login
Version: ${version//-/\~}
Release: 1
Summary: MFA Gate second factor for Linux sign-in
License: Apache-2.0
Group: System/Base
URL: https://github.com/calleograph/mfa-gate
AutoReqProv: no
Requires: libpam.so.0()(64bit)
%global __os_install_post %{nil}
%global debug_package %{nil}
%define _binary_payload w9.gzdio
%description
Asks for a phone approval or a one-time code after the password: SSH, sudo, su, console, desktop, xrdp.
%install
install -Dm755 /work/$arch/usr/sbin/mfa-gate-login %{buildroot}/usr/sbin/mfa-gate-login
install -Dm755 /work/$arch/usr/lib/$triplet/security/pam_mfa_gate.so %{buildroot}/usr/lib64/security/pam_mfa_gate.so
install -Dm644 /work/$arch/usr/share/doc/mfa-gate-login/copyright %{buildroot}/usr/share/doc/mfa-gate-login/copyright
%files
/usr/sbin/mfa-gate-login
/usr/lib64/security/pam_mfa_gate.so
/usr/share/doc/mfa-gate-login
%post
[ /lib64 -ef /usr/lib64 ] || ln -sf /usr/lib64/security/pam_mfa_gate.so /lib64/security/pam_mfa_gate.so
$hint
%preun
if [ "\$1" = 0 ]; then
  { $off; } || exit 1
  [ /lib64 -ef /usr/lib64 ] || rm -f /lib64/security/pam_mfa_gate.so
fi
EOF_S
  docker run --rm -v "$work:/work" "$image" sh -euc 'rpmbuild -bb --target "$1" --define "_topdir /tmp/r" "/work/$2.spec" >&2; cat /tmp/r/RPMS/*/*.rpm > "/work/$2.rpm"; chmod 644 "/work/$2.rpm"' sh "$cpu" "$arch"
  cp "$work/$arch.rpm" "$out/mfa-gate-login-$version-linux-$cpu.rpm"
done
ls "$out"/mfa-gate-login-"$version"-linux-*
