#!/usr/bin/env bash
# Контроллер домена Active Directory на Samba в Docker (без привилегий, порты только на 127.0.0.1): смена и сброс пароля, состав групп.
# Прогоняет `pytest -m samba` и удаляет контейнер при любом исходе. Использование: tests/ldap_fixture/samba.sh [аргументы pytest]
# MFA_GATE_SAMBA_PYTEST — другой pytest (в нём должен быть gssapi); MFA_GATE_SAMBA_KEEP=<файл> — не запускать тесты, оставить контейнер и записать переменные в файл (для сквозных тестов на стенде).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER="$(cd "$HERE/../.." && pwd)"
IMAGE="${MFA_GATE_SAMBA_IMAGE:-mfa-gate-test-samba}"
BIND="${MFA_GATE_SAMBA_BIND:-127.0.0.1}"
NAME="mfa-gate-test-samba-$(openssl rand -hex 4)"
KEEP="${MFA_GATE_SAMBA_KEEP:-}"
WORK="$(mktemp -d)"
cleanup() { if [[ -n "$KEEP" && -s "$KEEP" ]]; then return; fi; rm -rf "$WORK"; docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

pw() { echo "Aa1-$(openssl rand -hex 12)"; }
ADMIN_PW="$(pw)"; SVC_PW="$(pw)"; USER_PW="$(pw)"; HTTP_PW="$(pw)"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" - < "$HERE/samba.Dockerfile" >/dev/null
# posix:eadb — права файлов в базе вместо xattr: иначе контейнеру понадобился бы SYS_ADMIN; база в памяти: запись счётчика ошибок на диск ждёт секундами
docker run -d --name "$NAME" --tmpfs /var/lib/samba --hostname dc1.example.org -p "$BIND::636" -p "$BIND::389" -p "$BIND::88" -e ADMIN_PW="$ADMIN_PW" "$IMAGE" sh -c '
  mkdir -p /var/lib/samba/private && samba-tool domain provision --realm=EXAMPLE.ORG --domain=EXAMPLE --server-role=dc --dns-backend=NONE --adminpass="$ADMIN_PW" \
    --option="posix:eadb = /var/lib/samba/private/eadb.tdb" --option="server services = ldap, cldap, kdc, winbindd, drepl" &&
  exec samba -F --no-process-group -M single --debug-stdout' >/dev/null
for _ in $(seq 120); do docker exec "$NAME" sh -c 'grep -qh ":027C .* 0A " /proc/net/tcp /proc/net/tcp6' 2>/dev/null && break; sleep 1; done

docker exec -i -e SVC_PW="$SVC_PW" -e USER_PW="$USER_PW" -e HTTP_PW="$HTTP_PW" "$NAME" sh -e >/dev/null <<'SH'
samba-tool domain passwordsettings set --min-pwd-age=0 --history-length=3 --account-lockout-threshold=3
samba-tool ou create OU=Staff
for u in alice bob carol dave erin frank; do samba-tool user create "$u" "$USER_PW" --userou=OU=Staff --given-name="$u" --surname=Example --mail-address="$u@example.org"; done
samba-tool user create svc-mfa "$SVC_PW"; samba-tool user create svc-read "$SVC_PW"
# kim — вход по Kerberos: пароль не меняют другие тесты
samba-tool user create kim "$USER_PW" --userou=OU=Staff --given-name=kim --surname=Example
# служба HTTP для входа по Kerberos: её keytab уходит в настройки домена; для веб-браузера это тот же порядок, что setspn и ktpass
# ключи AES (msDS-SupportedEncryptionTypes=24): keytab только с RC4 у Samba не сходится с билетом KDC; новый пароль — новая версия ключа
samba-tool user create svc-web "$SVC_PW"; samba-tool spn add HTTP/app.example.org svc-web
printf 'dn: CN=svc-web,CN=Users,DC=example,DC=org\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: 24\n' > /var/lib/samba/enc.ldif
ldbmodify -H /var/lib/samba/private/sam.ldb /var/lib/samba/enc.ldif >/dev/null
samba-tool user setpassword svc-web --newpassword="$HTTP_PW"
samba-tool domain exportkeytab /var/lib/samba/http.keytab --principal=HTTP/app.example.org@EXAMPLE.ORG
for g in engineers vpn-users office; do samba-tool group add "$g"; done
samba-tool group addmembers engineers alice,carol
samba-tool group addmembers vpn-users engineers,dave,erin
samba-tool group addmembers office bob
samba-tool group addmembers 'Domain Admins' carol
samba-tool user disable erin
samba-tool user setpassword dave --newpassword="$USER_PW" --must-change-at-next-login
# право «Сброс пароля» и запись lockoutTime на сотрудников подразделения — как в мастере делегирования
SID="$(samba-tool user show svc-mfa --attributes=objectSid | sed -n 's/^objectSid: //p')"
samba-tool dsacl set --objectdn=OU=Staff,DC=example,DC=org --sddl="(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;$SID)(OA;CIIO;RPWP;28630ebf-41d5-11d1-a9c1-0000f80367c1;bf967aba-0de6-11d0-a285-00aa003049e2;$SID)"
SH

port() { docker port "$NAME" "$1" | head -1 | sed 's/.*://'; }
# docker cp не видит файлы на tmpfs, поэтому читаем через exec
docker exec "$NAME" cat /var/lib/samba/http.keytab > "$WORK/http.keytab"
vars=("MFA_GATE_TEST_AD_HOST=$BIND" "MFA_GATE_TEST_AD_LDAPS=$(port 636)" "MFA_GATE_TEST_AD_LDAP=$(port 389)" "MFA_GATE_TEST_AD_BIND_PASSWORD=$SVC_PW" "MFA_GATE_TEST_AD_USER_PASSWORD=$USER_PW"
      "MFA_GATE_TEST_AD_KDC=$(port 88)" "MFA_GATE_TEST_AD_KEYTAB=$WORK/http.keytab")
if [[ -n "$KEEP" ]]; then printf '%s\n' "${vars[@]}" "MFA_GATE_TEST_AD_CONTAINER=$NAME" > "$KEEP"; exit 0; fi
cd "$SERVER"
env "${vars[@]}" "${MFA_GATE_SAMBA_PYTEST:-$SERVER/.venv/bin/pytest}" -m samba tests/test_samba.py tests/test_kerberos.py "$@"
