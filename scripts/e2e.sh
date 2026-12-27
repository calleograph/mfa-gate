#!/usr/bin/env bash
# Изолированный стенд в Docker: установка через mfagatectl → сквозные тесты → жизненный цикл → уборка.
# Порты случайные на 127.0.0.1, имя compose-проекта уникальное: рядом работающие проекты не затрагиваются.
# Использование: scripts/e2e.sh [--keep | --stand]   (--keep — не удалять стенд после прогона; --stand — только поднять стенд и записать test.env)
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP=0; [[ "${1:-}" == "--keep" || "${1:-}" == "--stand" ]] && KEEP=1
WORK="${MFA_GATE_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/mfa-gate-e2e.XXXXXX")}"
NAME="mfa-gate-e2e-$(openssl rand -hex 3)"
IMAGE="${MFA_GATE_E2E_IMAGE:-mfa-gate}"   # своё имя образа, если рядом идёт прогон другой ветки
RESULTS="$WORK/results.txt"
CTL="$ROOT/deploy/mfagatectl"
export MFA_GATE_ENV_FILE="$WORK/.env"

pass=0; fail=0
ok()   { echo "PASS $*" | tee -a "$RESULTS"; pass=$((pass + 1)); }
bad()  { echo "FAIL $*" | tee -a "$RESULTS"; fail=$((fail + 1)); [[ -s "$WORK/last.log" ]] && tail -n 25 "$WORK/last.log" | sed 's/^/    | /'; }
run()  { "$@" > "$WORK/last.log" 2>&1; }   # вывод операции сохраняется и показывается при провале
step() { printf '\n\033[1m### %s\033[0m\n' "$*"; }

free_port() { python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_$1); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])"; }

cleanup() {
  if (( KEEP )); then echo "стенд оставлен: MFA_GATE_ENV_FILE=$MFA_GATE_ENV_FILE $CTL status"; return; fi
  [[ -s "$WORK/samba.env" ]] && docker rm -f "$(sed -n 's/^MFA_GATE_TEST_AD_CONTAINER=//p' "$WORK/samba.env")" >/dev/null 2>&1 || true
  [[ -s "$WORK/openldap.env" ]] && docker rm -f "$(sed -n 's/^MFA_GATE_TEST_OPENLDAP_CONTAINER=//p' "$WORK/openldap.env")" >/dev/null 2>&1 || true
  docker compose --project-directory "$ROOT/deploy" --env-file "$MFA_GATE_ENV_FILE" -f "$ROOT/deploy/compose.yml" -p "$NAME" down -v --remove-orphans >/dev/null 2>&1 || true
  docker compose --project-directory "$ROOT/deploy" --env-file "$WORK/n2/.env" -f "$ROOT/deploy/compose.yml" -p "$NAME-n2" down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f "$NAME-extdb" >/dev/null 2>&1 || true
  # данные postgres принадлежат uid контейнера — удаляем изнутри
  docker run --rm -v "$WORK:/w" alpine:3 rm -rf /w/data /w/backups >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

dc() { docker compose --project-directory "$ROOT/deploy" --env-file "$MFA_GATE_ENV_FILE" -f "$ROOT/deploy/compose.yml" -p "$NAME" "$@"; }

step "стенд $NAME в $WORK"
HTTP_PORT="$(free_port STREAM)"; RADIUS_PORT="$(free_port DGRAM)"
BOTS="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'):$(free_port STREAM)"   # поддельные Telegram и MAX (tests/fake_bots.py)
cp "$ROOT/deploy/.env.example" "$MFA_GATE_ENV_FILE"; chmod 600 "$MFA_GATE_ENV_FILE"
sed -i -e "s|^COMPOSE_PROJECT_NAME=.*|COMPOSE_PROJECT_NAME=$NAME|" \
  -e "s|^MFA_GATE_IMAGE=.*|MFA_GATE_IMAGE=$IMAGE|" -e "s|^MFA_GATE_VERSION=.*|MFA_GATE_VERSION=0.1.0|" \
  -e "s|^MFA_GATE_DATA=.*|MFA_GATE_DATA=$WORK/data|" -e "s|^MFA_GATE_BACKUPS=.*|MFA_GATE_BACKUPS=$WORK/backups|" \
  -e "s|^MFA_GATE_PUBLIC_URL=.*|MFA_GATE_PUBLIC_URL=http://127.0.0.1:$HTTP_PORT|" \
  -e "s|^MFA_GATE_DEVICE_URL=.*|MFA_GATE_DEVICE_URL=http://device.e2e.invalid:$HTTP_PORT|" \
  -e "s|^MFA_GATE_HTTP_PORT=.*|MFA_GATE_HTTP_PORT=$HTTP_PORT|" \
  -e "s|^MFA_GATE_RADIUS_BIND=.*|MFA_GATE_RADIUS_BIND=127.0.0.1|" -e "s|^MFA_GATE_RADIUS_PORT=.*|MFA_GATE_RADIUS_PORT=$RADIUS_PORT|" \
  -e "s|^MFA_GATE_PUSH_TIMEOUT=.*|MFA_GATE_PUSH_TIMEOUT=10|" -e "s|^MFA_GATE_COOKIE_SECURE=.*|MFA_GATE_COOKIE_SECURE=false|" \
  "$MFA_GATE_ENV_FILE"
printf '%s\n' "MFA_GATE_TELEGRAM_API=http://$BOTS" "MFA_GATE_MAX_API=http://$BOTS/max" >> "$MFA_GATE_ENV_FILE"

step "установка"
if "$CTL" install; then ok "чистая установка через mfagatectl install"; else bad "установка"; exit 1; fi
if "$CTL" install >/dev/null; then ok "повторный install идемпотентен"; else bad "повторный install"; fi

KEY="$(dc exec -T api python -m mfa_gate create-api-client e2e --scopes all | tail -n1)"
ADMIN_PW="$(openssl rand -hex 12)"
echo "$ADMIN_PW" | dc exec -T api python -m mfa_gate create-admin e2e-root --temporary --password-stdin >/dev/null
if "$CTL" admin-init 2>&1 | grep -q "пропущено"; then ok "admin-init не трогает существующего администратора"; else bad "admin-init при наличии администратора"; fi
SUBNET="$(docker network inspect "${NAME}_backend" -f '{{(index .IPAM.Config 0).Gateway}}')/32"

if [[ "${1:-}" == "--stand" ]]; then
  printf '%s\n' "MFA_GATE_TEST_URL=http://127.0.0.1:$HTTP_PORT" "MFA_GATE_TEST_RADIUS=127.0.0.1:$RADIUS_PORT" "MFA_GATE_TEST_KEY=$KEY" \
    "MFA_GATE_TEST_ADMIN=e2e-root:$ADMIN_PW" "MFA_GATE_TEST_CLIENT_CIDR=$SUBNET" "MFA_GATE_TEST_PUSH_TIMEOUT=10" \
    "MFA_GATE_TEST_DEVICE_HOST=device.e2e.invalid" "MFA_GATE_TEST_VPN_PROJECT=$NAME" "MFA_GATE_TEST_PROJECT=$NAME" "MFA_GATE_TEST_BOTS=$BOTS" > "$WORK/test.env"
  exit 0
fi

step "сквозные тесты (RADIUS → push → подтверждение)"
if MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" \
   MFA_GATE_TEST_ADMIN="e2e-root:$ADMIN_PW" MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 \
   MFA_GATE_TEST_DEVICE_HOST=device.e2e.invalid MFA_GATE_TEST_BOTS="$BOTS" MFA_GATE_TEST_PROJECT="$NAME" \
   "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_stack.py" "$ROOT/server/tests/test_policies.py" "$ROOT/server/tests/test_people.py" > "$WORK/pytest.txt" 2>&1; then
  tail -n 3 "$WORK/pytest.txt"
else
  sed -n '/= FAILURES =/,$p' "$WORK/pytest.txt" | tail -n 80   # в журнал CI — имя теста и место отказа
fi
summary="$(grep -E '[0-9]+ (passed|failed)' "$WORK/pytest.txt" | tail -n1)"
[[ "$summary" == *passed* && "$summary" != *failed* && "$summary" != *error* ]] && ok "сквозные тесты: $summary" || bad "сквозные тесты: $summary"

step "код по SMS"
if MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" \
   MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_PROJECT="$NAME" MFA_GATE_TEST_BOTS="$BOTS" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_sms.py"; then
  ok "SMS: $(tail -n1 "$WORK/last.log")"
else bad "SMS"; fi

step "уведомления: почта, мессенджер, syslog"
if MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" \
   MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_VPN_PROJECT="$NAME" MFA_GATE_TEST_BOTS="$BOTS" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_notify.py"; then
  ok "уведомления: $(tail -n1 "$WORK/last.log")"
else bad "уведомления"; fi

step "VPN-шлюз на настоящем клиенте OpenVPN"
if run "$CTL" vpn on 127.0.0.1 "$(free_port DGRAM)" && MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" \
   MFA_GATE_TEST_ADMIN="e2e-root:$ADMIN_PW" MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 \
   MFA_GATE_TEST_DEVICE_HOST=device.e2e.invalid MFA_GATE_TEST_VPN_PROJECT="$NAME" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_vpn.py"; then
  ok "VPN: $(tail -n1 "$WORK/last.log")"
else bad "VPN"; fi
run "$CTL" vpn off && [[ -z "$(dc --profile vpn ps -q vpn)" ]] && ok "vpn off убирает шлюз" || bad "vpn off"

step "доменный пароль и синхронизация на контроллере домена"
SAMBA="$WORK/samba.env"
if MFA_GATE_SAMBA_KEEP="$SAMBA" MFA_GATE_SAMBA_BIND="${BOTS%:*}" run "$ROOT/server/tests/ldap_fixture/samba.sh" && ( set -a; . "$SAMBA"; set +a
   MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" MFA_GATE_TEST_PUSH_TIMEOUT=10 \
   MFA_GATE_TEST_PROJECT="$NAME" MFA_GATE_TEST_VPN_PROJECT="$NAME" run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_directory.py" ); then
  ok "домен: $(tail -n1 "$WORK/last.log")"
else bad "домен"; fi

step "другой RADIUS-сервер проверяет пароль (FreeRADIUS)"
if run docker build -t mfa-gate-test-tools "$ROOT/server/tests/radius_fixture" && MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" \
   MFA_GATE_TEST_KEY="$KEY" MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_PROJECT="$NAME" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_radius_relay.py"; then
  ok "другой RADIUS-сервер: $(tail -n1 "$WORK/last.log")"
else bad "другой RADIUS-сервер"; fi

step "посредник LDAP перед OpenLDAP и контроллером домена"
LDAPS_PORT="$(free_port STREAM)"; LDAP_PORT="$(free_port STREAM)"; OPENLDAP="$WORK/openldap.env"
sed -i 's|^MFA_GATE_LDAP_PROXY_BIND=.*|MFA_GATE_LDAP_PROXY_BIND=127.0.0.1|' "$MFA_GATE_ENV_FILE"
if MFA_GATE_LDAP_KEEP="$OPENLDAP" MFA_GATE_LDAP_BIND="${BOTS%:*}" run "$ROOT/server/tests/ldap_fixture/run.sh" && run "$CTL" ldap-proxy on "$LDAPS_PORT" "$LDAP_PORT" && ( set -a; . "$OPENLDAP"; . "$SAMBA"; set +a
   MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" \
   MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_PROJECT="$NAME" MFA_GATE_TEST_LDAP_PROXY="$LDAPS_PORT:$LDAP_PORT" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_ldap_proxy.py" ); then
  ok "посредник LDAP: $(tail -n1 "$WORK/last.log")"
else bad "посредник LDAP"; fi
run "$CTL" ldap-proxy off && [[ -z "$(dc --profile ldap-proxy ps -q ldap-proxy)" ]] && ok "ldap-proxy off убирает службу" || bad "ldap-proxy off"

step "внутренний порт"
INNER="$(free_port STREAM)"
codes() { local p; for p in "$1/" "$1/admin/" "$1/api/v1/portal/app" "$2/" "$2/admin/" "$2/api/v1/portal/app" "$2/health/ready"; do curl -s -o /dev/null -w '%{http_code} ' "http://127.0.0.1:$p"; done; }
if run "$CTL" internal-port on "$INNER" 127.0.0.1; then
  got="$(codes "$INNER" "$HTTP_PORT")"
  [[ "$got" == "200 200 200 404 404 404 200 " ]] && ok "кабинет и панель только на внутреннем порту, телефонам — основной" || bad "внутренний порт: $got"
  grep -q "^MFA_GATE_PUBLIC_URL=http://127.0.0.1:$INNER$" "$MFA_GATE_ENV_FILE" && ok "адрес кабинета сменился" || bad "адрес кабинета не сменился"
else bad "internal-port on"; fi
run "$CTL" internal-port off && [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/admin/")" == 200 ]] \
  && grep -q "^MFA_GATE_PUBLIC_URL=http://127.0.0.1:$HTTP_PORT$" "$MFA_GATE_ENV_FILE" && ok "internal-port off возвращает всё на один порт" || bad "internal-port off"

step "веб-шлюз к внутренним сайтам"
WEB_PORT="$(free_port STREAM)"
if MFA_GATE_WEB_NO_80=1 run "$CTL" web on "gate.e2e.invalid" "$WEB_PORT" internal && run "$CTL" desktops on && MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" \
   MFA_GATE_TEST_KEY="$KEY" MFA_GATE_TEST_CLIENT_CIDR="$SUBNET" MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_WEB="127.0.0.1:$WEB_PORT" \
   MFA_GATE_TEST_WEB_HOST="gate.e2e.invalid:$WEB_PORT" MFA_GATE_TEST_INNER="${BOTS%:*}" MFA_GATE_TEST_DESK_PROJECT="$NAME" \
   run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_webgate.py" "$ROOT/server/tests/test_desk.py"; then
  ok "веб-шлюз: $(tail -n1 "$WORK/last.log")"
else bad "веб-шлюз"; fi
run "$CTL" desktops off && [[ -z "$(dc --profile desktops ps -q desk guacd)" ]] && ok "desktops off убирает службы" || bad "desktops off"
run "$CTL" web off && ! curl -sk -m 3 "https://127.0.0.1:$WEB_PORT/" && ok "web off убирает шлюз" || bad "web off"

step "сохранность данных при пересоздании контейнеров"
users_before="$(dc exec -T postgres psql -U mfagate -d mfagate -tAc 'SELECT count(*) FROM users')"
dc down >/dev/null 2>&1 && "$CTL" start >/dev/null
users_after="$(dc exec -T postgres psql -U mfagate -d mfagate -tAc 'SELECT count(*) FROM users')"
[[ "$users_before" == "$users_after" && "$users_before" -gt 0 ]] && ok "пересоздание: пользователей $users_after, данные на месте" || bad "пересоздание: было $users_before, стало $users_after"

step "резервная копия и восстановление"
backup="$("$CTL" backup | tail -n1)"
[[ -f "$backup/db.dump" ]] && ok "резервная копия $backup" || bad "резервная копия"
dc exec -T postgres psql -U mfagate -d mfagate -qc "INSERT INTO groups (id, name, description) VALUES (gen_random_uuid(), 'после-копии', '')"
if run "$CTL" restore "$backup"; then
  left="$(dc exec -T postgres psql -U mfagate -d mfagate -tAc "SELECT count(*) FROM groups WHERE name='после-копии'")"
  [[ "$left" == 0 ]] && ok "восстановление вернуло состояние копии" || bad "восстановление: запись после копии осталась"
else bad "restore"; fi

cp -r "$backup" "$WORK/broken" && head -c 2000 "$backup/db.dump" > "$WORK/broken/db.dump" && ( cd "$WORK/broken" && sha256sum db.dump > SHA256SUMS )
run "$CTL" restore "$WORK/broken" && bad "повреждённая копия принята" \
  || { [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/health/ready")" == 200 ]] && ok "повреждённая копия отклонена, сервисы не останавливались" || bad "после неудачного restore сервис не работает"; }
for d in 20200101 20200102 20200103; do mkdir -p "$WORK/backups/${d}T000000Z-auto"; done; mkdir -p "$WORK/backups/20200101T000000Z-manual"
sed -i 's|^MFA_GATE_BACKUP_KEEP=.*|MFA_GATE_BACKUP_KEEP=2|' "$MFA_GATE_ENV_FILE"
run "$CTL" backup auto
left="$(cd "$WORK/backups" && ls -d ./*Z-auto | wc -l)"
[[ "$left" == 2 && -d "$WORK/backups/20200103T000000Z-auto" && -d "$WORK/backups/20200101T000000Z-manual" ]] \
  && ok "копии по расписанию: хранятся последние 2, ручные не тронуты" || bad "очистка копий: осталось $left"

step "обновление и откат"
docker tag "$IMAGE:0.1.0" "$IMAGE:0.1.1"
if run "$CTL" update 0.1.1; then
  grep -q '^MFA_GATE_VERSION=0.1.1' "$MFA_GATE_ENV_FILE" && ok "обновление 0.1.0 → 0.1.1 (копия, миграции, healthy)" || bad "версия после update"
else bad "update"; fi
run "$CTL" update 0.1.1 && grep -q '^previous=0.1.0' "$WORK/backups/last-update" && ok "повторный update на ту же версию не портит сведения для отката" || bad "повторный update"
if run "$CTL" rollback; then
  grep -q '^MFA_GATE_VERSION=0.1.0' "$MFA_GATE_ENV_FILE" && ok "откат на 0.1.0 с восстановлением базы" || bad "версия после rollback"
else bad "rollback"; fi
docker rmi "$IMAGE:0.1.1" >/dev/null 2>&1 || true
sed -i "s|^MFA_GATE_IMAGE=.*|MFA_GATE_IMAGE=127.0.0.1:9/absent/mfa-gate|" "$MFA_GATE_ENV_FILE"   # реестр недоступен
"$CTL" update 9.9.9 >/dev/null 2>&1 && bad "обновление на недоступный образ должно отменяться" \
  || { grep -q '^MFA_GATE_VERSION=0.1.0' "$MFA_GATE_ENV_FILE" && ok "недоступный образ → обновление отменено, версия 0.1.0" || bad "после сбоя обновления версия не возвращена"; }
sed -i "s|^MFA_GATE_IMAGE=.*|MFA_GATE_IMAGE=$IMAGE|" "$MFA_GATE_ENV_FILE"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/health/ready")"
[[ "$code" == 200 ]] && ok "после отменённого обновления сервис работает" || bad "после отменённого обновления /health/ready = $code"

step "недоступность базы и восстановление соединения"
dc stop postgres >/dev/null
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/health/ready")"
[[ "$code" == 503 ]] && ok "без БД /health/ready = 503" || bad "без БД /health/ready = $code"
dc start postgres >/dev/null; sleep 6
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/health/ready")"
[[ "$code" == 200 ]] && ok "после возврата БД /health/ready = 200 без перезапуска api" || bad "после возврата БД /health/ready = $code"

step "диагностика"
if "$CTL" diagnose > "$WORK/diag.txt" 2>&1; then
  ok "diagnose: $(grep -c '^OK' "$WORK/diag.txt") проверок OK, $(grep -c '^WARN' "$WORK/diag.txt") предупреждений, $(grep -c '^FAIL' "$WORK/diag.txt") ошибок"
else bad "diagnose"; fi

step "метрики Prometheus"
METRICS="$(free_port STREAM)"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/metrics")" == 404 ]] && ok "на основном порту метрик нет" || bad "метрики на основном порту"
if run "$CTL" metrics on "$METRICS" 127.0.0.1 && curl -fsS "http://127.0.0.1:$METRICS/metrics" > "$WORK/last.log" && grep -q '^mfa_gate_service_up{service="worker",node="primary"} 1$' "$WORK/last.log" \
   && ! grep -q "e2e-root\|127\.0\.0\.1" "$WORK/last.log"; then ok "метрики: $(grep -vc '^#' "$WORK/last.log") значений"; else bad "метрики"; fi
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$METRICS/admin/")" == 404 ]] && ok "на порту метрик нет панели" || bad "порт метрик открывает панель"
run "$CTL" metrics off && ! curl -s -m 3 -o /dev/null "http://127.0.0.1:$METRICS/metrics" && ok "metrics off закрывает порт" || bad "metrics off"

step "два сервера на своей базе"
DB_PORT="$(free_port STREAM)"; DB_PW="$(openssl rand -hex 8)%2B"   # знак «+» в пароле — процентами
docker run -d --name "$NAME-extdb" -p "${BOTS%:*}:$DB_PORT:5432" -e POSTGRES_USER=gate -e POSTGRES_DB=gatedb -e POSTGRES_PASSWORD="${DB_PW%\%2B}+" postgres:16-alpine >/dev/null
for _ in $(seq 30); do docker exec "$NAME-extdb" pg_isready -h 127.0.0.1 -U gate -d gatedb >/dev/null 2>&1 && break; sleep 1; done
extdb() { docker exec "$NAME-extdb" psql -U gate -d gatedb -tAc "$1"; }
users_before="$(dc exec -T postgres psql -U mfagate -d mfagate -tAc 'SELECT count(*) FROM users')"
if run "$CTL" external-db <<< "postgresql://gate:wrong@${BOTS%:*}:$DB_PORT/gatedb"; then bad "external-db принял неверный пароль"
else [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/health/ready")" == 200 ]] && ok "неверный пароль базы: ничего не изменено" || bad "external-db сломал систему"; fi
if run "$CTL" external-db <<< "postgresql://gate:$DB_PW@${BOTS%:*}:$DB_PORT/gatedb" && [[ "$(extdb 'SELECT count(*) FROM users')" == "$users_before" && -z "$(docker ps -aq -f "name=^$NAME-postgres-1$")" ]]; then
  ok "данные перенесены в свою базу: пользователей $users_before"
else bad "external-db"; fi
backup="$("$CTL" backup 2>/dev/null | tail -n1)"; extdb "INSERT INTO groups (id, name, description) VALUES (gen_random_uuid(), 'после-копии', '')" >/dev/null
run "$CTL" restore "$backup" && [[ "$(extdb "SELECT count(*) FROM groups WHERE name='после-копии'")" == 0 ]] && ok "копия и восстановление своей базы" || bad "восстановление своей базы"

mkdir -p "$WORK/n2/data/secrets"; cp "$MFA_GATE_ENV_FILE" "$WORK/n2/.env"
HTTP2="$(free_port STREAM)"; RADIUS2="$(free_port DGRAM)"
sed -i -e "s|^COMPOSE_PROJECT_NAME=.*|COMPOSE_PROJECT_NAME=$NAME-n2|" -e "s|^MFA_GATE_DATA=.*|MFA_GATE_DATA=$WORK/n2/data|" -e "s|^MFA_GATE_BACKUPS=.*|MFA_GATE_BACKUPS=$WORK/n2/backups|" \
  -e "s|^MFA_GATE_HTTP_PORT=.*|MFA_GATE_HTTP_PORT=$HTTP2|" -e "s|^MFA_GATE_RADIUS_PORT=.*|MFA_GATE_RADIUS_PORT=$RADIUS2|" "$WORK/n2/.env"
CTL2() { MFA_GATE_ENV_FILE="$WORK/n2/.env" "$CTL" "$@"; }
refused() { if run CTL2 node join office2; then bad "$1: узел запустился"; elif grep -q "$2" "$WORK/last.log"; then ok "$1: понятный отказ"; else bad "$1: нет объяснения"; fi; }
refused "нет мастер-ключа" "скопируйте мастер-ключ"
openssl rand -base64 32 > "$WORK/n2/data/secrets/master.key"; chmod 644 "$WORK/n2/data/secrets/master.key"
refused "чужой мастер-ключ" "мастер-ключ не подходит"
cp "$WORK/data/secrets/master.key" "$WORK/n2/data/secrets/master.key"
schema="$(extdb 'SELECT version_num FROM alembic_version')"; extdb "UPDATE alembic_version SET version_num='0001'" >/dev/null
refused "другая версия" "версии узлов расходятся"
extdb "UPDATE alembic_version SET version_num='$schema'" >/dev/null
if run CTL2 node join office2; then
  ok "второй сервер подключён"
  CTL2 restore "$backup" >/dev/null 2>&1 && bad "второй сервер восстановил базу" || ok "второй сервер не восстанавливает общую базу"
  # адрес клиента — любой: каждый экземпляр видит тест через шлюз своей сети; прежний, более точный, его перекрыл бы
  extdb "DELETE FROM radius_clients" >/dev/null
  if MFA_GATE_TEST_URL="http://127.0.0.1:$HTTP_PORT" MFA_GATE_TEST_RADIUS="127.0.0.1:$RADIUS_PORT" MFA_GATE_TEST_KEY="$KEY" MFA_GATE_TEST_CLIENT_CIDR=0.0.0.0/0 \
     MFA_GATE_TEST_PUSH_TIMEOUT=10 MFA_GATE_TEST_BOTS="$BOTS" MFA_GATE_TEST_PROJECT="$NAME" MFA_GATE_TEST_VPN_PROJECT="$NAME" \
     MFA_GATE_TEST_URL2="http://127.0.0.1:$HTTP2" MFA_GATE_TEST_RADIUS2="127.0.0.1:$RADIUS2" MFA_GATE_TEST_PROJECT2="$NAME-n2" \
     run "$ROOT/server/.venv/bin/pytest" -q -rfE --tb=short -p no:cacheprovider "$ROOT/server/tests/test_ha.py" "$ROOT/server/tests/test_stack.py::test_login_rate_limit_is_shared_between_api_instances"; then
    ok "два сервера: $(tail -n1 "$WORK/last.log")"
  else bad "два сервера"; fi
  run CTL2 node leave && [[ "$(extdb "SELECT count(*) FROM heartbeats WHERE service LIKE '%@office2'")" == 0 ]] && ok "второй сервер выведен из работы" || bad "node leave"
  dc stop api radius worker >/dev/null
  run CTL2 start && run CTL2 node primary && grep -q '^MFA_GATE_NODE=$' "$WORK/n2/.env" && ok "второй сервер стал основным" || bad "node primary"
else bad "второй сервер"; fi

printf '\nИтог: %d пройдено, %d провалено\n' "$pass" "$fail" | tee -a "$RESULTS"
exit $(( fail > 0 ))
