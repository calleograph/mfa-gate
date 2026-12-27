#!/usr/bin/env bash
# MFA Gate — установка All-in-One на Ubuntu/Debian: все компоненты на одном сервере.
#
#   curl -fsSL https://raw.githubusercontent.com/calleograph/mfa-gate/main/install.sh | sudo bash
#
# Так скачивается последний выпуск в /opt/mfa-gate; из готового каталога с исходниками — sudo ./install.sh.
# Повторный запуск безопасен: существующие настройки, секреты и данные сохраняются.
# Переопределения (необязательно): MFA_GATE_HTTP_PORT, MFA_GATE_RADIUS_PORT, MFA_GATE_PUBLIC_URL, COMPOSE_PROJECT_NAME.
set -Eeuo pipefail

LOG_DIR="/var/log/mfa-gate"
LOG="$LOG_DIR/install-$(date +%Y%m%d-%H%M%S).log"
STEPS=6
STEP=0
STAGE="начало"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
step() { STEP=$((STEP + 1)); STAGE="$1"; printf '\n\033[1m[%d/%d] %s\033[0m\n' "$STEP" "$STEPS" "$1"; echo "### [$STEP/$STEPS] $1" >> "$LOG"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; echo "OK $*" >> "$LOG"; }
info() { printf '  · %s\n' "$*"; echo "-- $*" >> "$LOG"; }
fail() {
  printf '\n\033[31mОШИБКА на этапе «%s»:\033[0m %s\n' "$STAGE" "$1" >&2
  [[ -n "${2:-}" ]] && printf '\033[1mКак исправить:\033[0m %s\n' "$2" >&2
  printf '\nПоследние строки журнала:\n' >&2; tail -n 6 "$LOG" | sed 's/^/  /' >&2
  printf 'Весь журнал: %s — приложите его, если обращаетесь за помощью.\n' "$LOG" >&2
  echo "FAIL stage=\"$STAGE\" reason=\"$1\"" >> "$LOG"
  exit 1
}
run() { "$@" >> "$LOG" 2>&1; }   # команда с выводом только в журнал
apt_get() {   # на только что созданном сервере apt занят первым обновлением системы: ждём его, а не падаем
  local from tries=0
  while true; do
    from="$(stat -c %s "$LOG")"
    run env LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get -q "$@" < /dev/null && return 0
    tail -c "+$((from + 1))" "$LOG" | grep -qE 'Could not get lock|Unable to (acquire|lock)' || return 1
    [[ -n "${APT_NOTICE:-}" ]] || { APT_NOTICE=1; info "система устанавливает свои обновления — ждём, пока закончит (до 15 минут)"; }
    (( ++tries < 90 )) || return 1
    sleep 10
  done
}
trap 'fail "команда завершилась ошибкой (строка $LINENO)" "посмотрите последние строки журнала"' ERR

# ------------------------------------------------------------------------------------------------ права и журнал
if [[ $EUID -ne 0 ]]; then
  echo "Нужны права администратора: добавьте sudo (sudo bash или sudo ./install.sh)" >&2
  exit 1
fi
mkdir -p "$LOG_DIR" && chmod 700 "$LOG_DIR" && : > "$LOG" && chmod 600 "$LOG"

# ------------------------------------------------------------------------------------------------ запуск одной командой
self="${BASH_SOURCE[0]:-}"   # пусто, когда скрипт пришёл через curl | bash
ROOT="$([[ -f "$self" ]] && cd "$(dirname "$self")" && pwd || true)"
if [[ ! -x "$ROOT/deploy/mfagatectl" ]]; then
  STAGE="загрузка MFA Gate"
  installed="$(readlink -f /usr/local/bin/mfagatectl 2>/dev/null || true)" repo=https://github.com/calleograph/mfa-gate
  latest_tag() {
    tag="$(curl -fsSLI --max-time 30 -o /dev/null -w '%{url_effective}' "$repo/releases/latest" 2>> "$LOG" || true)"; tag="${tag##*/}"
    [[ "$tag" == v[0-9]* ]] || fail "не удалось узнать последнюю версию на github.com" "проверьте доступ в Интернет и повторите"
  }
  if [[ -n "$installed" && -f "$(dirname "$installed")/.env" ]]; then
    ROOT="$(dirname "$(dirname "$installed")")"
    if ! grep -q '^latest_version' "$installed"; then   # до 0.8.0 mfagatectl не умел скачивать новую версию сам
      latest_tag
      info "MFA Gate уже установлен в $ROOT — обновляем до ${tag#v}"
      run git -C "$ROOT" fetch origin "refs/tags/$tag:refs/tags/$tag" && run git -C "$ROOT" checkout "$tag" \
        || fail "не удалось обновить файлы в $ROOT" "верните изменённые вручную файлы (sudo git -C $ROOT status) и повторите"
      exec "$installed" update "${tag#v}" < /dev/null
    fi
    echo "MFA Gate уже установлен в $ROOT — проверяем его. Обновить до новой версии: sudo mfagatectl update"
  else
    ROOT=/opt/mfa-gate
    command -v git >/dev/null && command -v curl >/dev/null || { info "устанавливаем git и curl"; apt_get update && apt_get install -y git curl ca-certificates; } \
      || fail "не удалось установить git и curl" "проверьте доступ в Интернет и повторите"
    latest_tag
    info "скачиваем MFA Gate ${tag#v} в $ROOT"
    if [[ -d "$ROOT/.git" ]]; then
      run git -C "$ROOT" fetch origin "refs/tags/$tag:refs/tags/$tag" && run git -C "$ROOT" checkout "$tag" \
        || fail "не удалось обновить файлы в $ROOT" "переименуйте этот каталог и повторите"
    else
      run git clone -c advice.detachedHead=false --depth 1 --branch "$tag" "$repo.git" "$ROOT" || fail "не удалось скачать MFA Gate в $ROOT" "проверьте доступ к github.com и что каталог $ROOT пуст"
    fi
  fi
  exec "$ROOT/install.sh" < /dev/null
fi
DEPLOY="$ROOT/deploy"
ENV_FILE="$DEPLOY/.env"
CTL="$DEPLOY/mfagatectl"
PRODUCT_VERSION="$(cat "$ROOT/VERSION")"
# root будет запускать скрипты и читать конфигурацию из этого каталога: менять их должен только root
# файлы работающей базы принадлежат пользователю контейнера: смена владельца остановила бы её
db_dir="$( (grep -m1 '^MFA_GATE_DATA=' "$ENV_FILE" 2>/dev/null || true) | cut -d= -f2- | tr -d "\"'")"
db_dir="$(cd "$DEPLOY" && realpath -m "${db_dir:-./data}")/postgres"
if [[ "$(stat -c %u "$ROOT")" != 0 ]] || find "$ROOT" \( -path "$ROOT/.git" -o -path "$db_dir" \) -prune -o ! -type l -perm /022 -print -quit 2>/dev/null | grep -q .; then
  find "$ROOT" -path "$db_dir" -prune -o -exec chown -h root:root {} +
  find "$ROOT" -path "$db_dir" -prune -o ! -type l -exec chmod go-w {} +
  echo "каталог $ROOT передан root (иначе обычный пользователь мог бы подменить скрипты, которые выполняются от root)."
fi
bold "Установка MFA Gate $PRODUCT_VERSION — обычно 2–5 минут"
echo "журнал: $LOG"

# ------------------------------------------------------------------------------------------------ 1. система
step "Проверка сервера"
# os-release читается в подоболочке: он определяет свои VERSION/ID/NAME, которые иначе затёрли бы переменные установщика
os_id="$(. /etc/os-release 2>/dev/null && echo "${ID:-}")"
os_name="$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-$ID}")"
case "$os_id" in
  ubuntu|debian) ok "ОС: $os_name" ;;
  *) fail "ОС ${os_name:-неизвестна} не поддерживается установщиком" "используйте Ubuntu 22.04 и новее или Debian 12; на других ОС — ручная установка (docs/install.md)" ;;
esac
case "$(uname -m)" in x86_64|aarch64) ok "архитектура $(uname -m)" ;; *) fail "архитектура $(uname -m) не поддерживается" "нужен x86_64 или aarch64" ;; esac
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( mem_mb >= 900 )) && ok "память: ${mem_mb} МБ" || fail "мало памяти: ${mem_mb} МБ" "нужно не меньше 1 ГБ"
free_gb=$(df -BG --output=avail "$ROOT" | tail -n1 | tr -dc 0-9)
(( free_gb >= 5 )) && ok "свободно на диске: ${free_gb} ГБ" || fail "мало места на диске: ${free_gb} ГБ" "освободите место (нужно не меньше 5 ГБ) или расширьте раздел"
if curl -fsS --max-time 10 -o /dev/null https://ghcr.io/ || curl -fsS --max-time 10 -o /dev/null https://github.com/; then
  ok "доступ в Интернет есть"
else
  fail "нет доступа к ghcr.io и github.com" "проверьте DNS, шлюз и прокси (переменные https_proxy), затем повторите"
fi

# ------------------------------------------------------------------------------------------------ 2. пакеты и Docker
step "Docker и необходимые пакеты"
need=()
for cmd in curl openssl ss realpath; do command -v "$cmd" >/dev/null || need+=("$cmd"); done
if (( ${#need[@]} )); then
  info "установка: ${need[*]}"
  apt_get update && apt_get install -y curl openssl iproute2 coreutils || fail "не удалось установить ${need[*]}" "проверьте доступ в Интернет и повторите"
fi
if ! command -v docker >/dev/null; then
  info "Docker не найден — установка из репозитория дистрибутива"
  apt_get update || true
  if ! apt_get install -y docker.io docker-compose-v2; then
    info "пакеты дистрибутива недоступны — установка официальным скриптом get.docker.com"
    getdocker="$(mktemp)"
    curl -fsSL https://get.docker.com -o "$getdocker" >> "$LOG" 2>&1 || fail "не удалось скачать установщик Docker" "проверьте доступ к get.docker.com"
    run sh "$getdocker" || fail "установка Docker не удалась" "см. журнал; можно установить Docker вручную: https://docs.docker.com/engine/install/"
    rm -f "$getdocker"
  fi
fi
run systemctl enable --now docker || true
docker info >/dev/null 2>&1 || fail "служба Docker не запущена" "systemctl status docker; journalctl -u docker"
ok "Docker $(docker version --format '{{.Server.Version}}')"
if ! docker compose version >/dev/null 2>&1; then
  apt_get install -y docker-compose-v2 || apt_get install -y docker-compose-plugin \
    || fail "нет docker compose v2" "установите пакет docker-compose-v2 или docker-compose-plugin"
fi
ok "$(docker compose version)"

# ------------------------------------------------------------------------------------------------ 3. конфигурация
step "Конфигурация"
port_busy() { ss -H "$2" "sport = :$1" 2>/dev/null | grep -q .; }
running_here=0
[[ -f "$ENV_FILE" ]] && docker ps --format '{{.Label "com.docker.compose.project"}}' | grep -qx "$(grep -m1 '^COMPOSE_PROJECT_NAME=' "$ENV_FILE" | cut -d= -f2)" && running_here=1
if [[ -f "$ENV_FILE" ]]; then
  ok "найдена существующая конфигурация $ENV_FILE — секреты и настройки сохраняются"
else
  ip_addr="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -n1)"
  [[ -n "$ip_addr" ]] || ip_addr="$(hostname -I | awk '{print $1}')"
  http_port="${MFA_GATE_HTTP_PORT:-8080}"
  if [[ -z "${MFA_GATE_HTTP_PORT:-}" ]]; then
    while port_busy "$http_port" -ltn && (( http_port < 8100 )); do http_port=$((http_port + 1)); done
  fi
  port_busy "$http_port" -ltn && fail "порт $http_port/tcp занят" "задайте свободный порт: sudo MFA_GATE_HTTP_PORT=8180 $ROOT/install.sh"
  radius_port="${MFA_GATE_RADIUS_PORT:-1812}"
  port_busy "$radius_port" -lun && fail "порт $radius_port/udp (RADIUS) занят другой программой" \
    "освободите порт или задайте другой: sudo MFA_GATE_RADIUS_PORT=11812 $ROOT/install.sh (этот порт укажите на VPN-шлюзе)"
  cp "$DEPLOY/.env.example" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  set_env() { if grep -q "^$1=" "$ENV_FILE"; then sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; else echo "$1=$2" >> "$ENV_FILE"; fi; }
  set_env COMPOSE_PROJECT_NAME "${COMPOSE_PROJECT_NAME:-mfa-gate}"
  set_env MFA_GATE_VERSION "$PRODUCT_VERSION"
  set_env MFA_GATE_HTTP_PORT "$http_port"
  set_env MFA_GATE_RADIUS_PORT "$radius_port"
  set_env MFA_GATE_PUBLIC_URL "${MFA_GATE_PUBLIC_URL:-http://$ip_addr:$http_port}"
  set_env POSTGRES_PASSWORD "$(openssl rand -hex 24)"
  ok "создан $ENV_FILE (права 600)"
fi
# shellcheck disable=SC1090
bash -n "$ENV_FILE" 2>>"$LOG" || fail "файл $ENV_FILE повреждён (синтаксическая ошибка)" "исправьте строку, указанную в журнале, или удалите файл и запустите установку заново"
set -a; . "$ENV_FILE"; set +a
info "адрес: $MFA_GATE_PUBLIC_URL (личный кабинет), $MFA_GATE_PUBLIC_URL/admin/ (панель)"
info "RADIUS: UDP $MFA_GATE_RADIUS_BIND:$MFA_GATE_RADIUS_PORT"
(( running_here )) && info "экземпляр уже запущен — будет обновлён до состояния конфигурации"

# ------------------------------------------------------------------------------------------------ 4–6. образы, запуск, миграции
step "Образы, база данных и запуск"
info "это займёт 1–5 минут; подробности — в журнале"
trap - ERR
if ! "$CTL" install >> "$LOG" 2>&1; then
  reason="$(grep -E 'FAIL|ERROR|Error|error' "$LOG" | tail -n 3 | tr '\n' ' ')"
  fail "контейнеры не запустились: ${reason:-см. журнал}" "проверьте: sudo $CTL status; sudo $CTL logs"
fi
trap 'fail "команда завершилась ошибкой (строка $LINENO)" "посмотрите последние строки журнала"' ERR
ok "PostgreSQL, миграции, api, radius и worker запущены и прошли проверку готовности"

# ------------------------------------------------------------------------------------------------ 7. администратор
step "Первый администратор"
# вывод только на экран: пароль не попадает ни в журнал установки, ни в журналы контейнеров
admin_out="$("$CTL" admin-init 2>&1)" || fail "не удалось создать администратора: $admin_out" "sudo $CTL logs api"
if grep -q "пропущено" <<< "$admin_out"; then
  ok "главный администратор уже существует (пароль не менялся)"
  ADMIN_PASSWORD=""
else
  ADMIN_PASSWORD="$(sed -n 's/^пароль (показывается один раз): //p' <<< "$admin_out")"
  [[ -n "$ADMIN_PASSWORD" ]] || fail "администратор создан, но пароль не получен" "создайте заново: sudo $CTL admin admin"
  ok "создан администратор admin с временным паролем"
  echo "OK администратор создан (пароль на экране, в журнал не записан)" >> "$LOG"
fi

# ------------------------------------------------------------------------------------------------ 8. проверка
step "Проверка работы"
http_host="$MFA_GATE_HTTP_BIND"; [[ "$http_host" == 0.0.0.0 || "$http_host" == "[::]" ]] && http_host=127.0.0.1
ready="$(curl -fsS --max-time 10 "http://$http_host:$MFA_GATE_HTTP_PORT/health/ready" 2>>"$LOG" || true)"
[[ "$ready" == *'"ok"'* ]] && ok "API отвечает: $ready" || fail "API не отвечает на /health/ready" "sudo $CTL logs api"
panel="$http_host:$MFA_GATE_HTTP_PORT"
if [[ -n "${MFA_GATE_INTERNAL_PORT:-}" ]]; then
  panel="${MFA_GATE_INTERNAL_BIND:-0.0.0.0}:$MFA_GATE_INTERNAL_PORT"; panel="${panel/#0.0.0.0:/127.0.0.1:}"
fi
curl -fsS --max-time 10 "http://$panel/admin/" 2>>"$LOG" | grep -q "MFA Gate" && ok "панель администратора открывается" \
  || fail "панель не открывается" "sudo $CTL logs api"
ss -H -lun "sport = :$MFA_GATE_RADIUS_PORT" | grep -q . && ok "RADIUS слушает UDP $MFA_GATE_RADIUS_PORT" || fail "RADIUS не слушает порт $MFA_GATE_RADIUS_PORT" "sudo $CTL logs radius"
ln -sf "$CTL" /usr/local/bin/mfagatectl && ok "команда управления: mfagatectl (status, logs, update, backup, diagnose …)"
if [[ ! -f "/etc/systemd/system/${COMPOSE_PROJECT_NAME:-mfa-gate}-backup.timer" ]]; then
  "$CTL" auto-backup on >> "$LOG" 2>&1 && ok "ежедневная резервная копия в 03:30 (выключить: mfagatectl auto-backup off)" \
    || echo "  резервные копии по расписанию не включены — позже: sudo mfagatectl auto-backup on"
fi

printf '\n'
bold "Готово. MFA Gate $MFA_GATE_VERSION работает."
echo
if [[ -n "$ADMIN_PASSWORD" ]]; then
  cat <<EOF
  Откройте в браузере:  $MFA_GATE_PUBLIC_URL/admin/
  Логин:                admin
  Временный пароль:     $ADMIN_PASSWORD     (показан один раз)

  Панель попросит сменить пароль и подключить телефон, а потом подскажет, что делать дальше.
EOF
else
  echo "  Панель администратора: $MFA_GATE_PUBLIC_URL/admin/"
fi
cat <<EOF
  Страница для сотрудников: $MFA_GATE_PUBLIC_URL/

  Важно:
  1. Скопируйте в надёжное место ключ $DEPLOY/data/secrets/master.key
     Без него резервные копии не восстановить.
  2. Прежде чем звать сотрудников, включите HTTPS: https://github.com/calleograph/mfa-gate#https

  Обновить: sudo mfagatectl update      Проверить: sudo mfagatectl diagnose
EOF
