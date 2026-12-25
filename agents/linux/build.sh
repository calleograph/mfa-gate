#!/usr/bin/env bash
# Пакет mfa-gate-login для Debian и Ubuntu: помощник на Go и модуль PAM. Модуль собирается в контейнере, требования к glibc проверяются.
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(tr -d '[:space:]' < ../VERSION)"
out="$PWD/dist"; root="$out/deb"
rm -rf "$root"; mkdir -p "$root"/{DEBIAN,usr/sbin,usr/lib/x86_64-linux-gnu/security,usr/share/doc/mfa-gate-login}
(cd helper && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$root/usr/sbin/mfa-gate-login" .)
image="$(printf 'FROM debian:12-slim\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends gcc libc6-dev libpam0g-dev\n' | docker build -q -)"
docker run --rm -i -v "$PWD/linux:/src:ro" "$image" sh -euc '
  gcc -Wall -Wextra -Werror -O2 -fPIC -shared -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -o /tmp/m.so /src/pam_mfa_gate.c -lpam
  strip /tmp/m.so
  objdump -T /tmp/m.so | grep -oE "GLIBC_2\.[0-9]+" | cut -d. -f2 | sort -n | tail -1 | { read v; [ "$v" -le 31 ] || { echo "нужна glibc 2.$v" >&2; exit 1; }; }
  cat /tmp/m.so' < /dev/null > "$root/usr/lib/x86_64-linux-gnu/security/pam_mfa_gate.so"
cp ../LICENSE "$root/usr/share/doc/mfa-gate-login/copyright"
cat > "$root/DEBIAN/control" <<EOF
Package: mfa-gate-login
Version: $version
Architecture: amd64
Maintainer: MFA Gate <noreply@example.org>
Depends: libc6 (>= 2.31), libpam0g, openssh-server (>= 1:8.2)
Section: admin
Priority: optional
Homepage: https://github.com/calleograph/mfa-gate
Description: MFA Gate second factor for SSH sign-in
 Asks for a phone approval or a one-time code after the password.
EOF
cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
[ "$1" = configure ] && [ ! -e /etc/mfa-gate/login.conf ] && echo "Второй фактор ещё не включён. Настройте: sudo mfa-gate-login setup"
exit 0
EOF
# без модуля строка в /etc/pam.d/sshd закрыла бы вход: убираем её до удаления файлов
cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
[ "$1" = remove ] && [ -e /etc/ssh/sshd_config.d/00-mfa-gate.conf ] && mfa-gate-login remove
exit 0
EOF
printf '#!/bin/sh\n[ "$1" = purge ] && rm -rf /etc/mfa-gate\nexit 0\n' > "$root/DEBIAN/postrm"
chmod 755 "$root"/DEBIAN/p* "$root"/usr/sbin/*; find "$root" -type d -exec chmod 755 {} +; chmod 644 "$root"/usr/lib/*/security/*.so "$root"/usr/share/doc/*/*
deb="$out/mfa-gate-login-$version-linux-amd64.deb"
dpkg-deb --root-owner-group --build "$root" "$deb" >&2
rm -rf "$root"; echo "$deb"
