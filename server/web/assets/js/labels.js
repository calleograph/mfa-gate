// Подписи и статусы предметной области. Статус всегда = цвет + значок + текст (ui.statusBadge).
export const REQUEST_STATUS = {
  approved: ['ok', 'Подтверждён'],
  allowed: ['ok', 'Пропущен по правилу'],
  pending: ['pending', 'Ожидает ответа'],
  denied: ['error', 'Отклонён сотрудником'],
  rejected: ['error', 'Отказ'],
  expired: ['warning', 'Истекло время'],
  consumed: ['ok', 'Подтверждён'],
};
export const CHANNEL = { radius: 'RADIUS', ldap: 'LDAP', vpn: 'VPN', api: 'API', admin: 'Панель', portal: 'Личный кабинет', sso: 'Сайт' };
export const MESSENGER = { telegram: 'Telegram', max: 'MAX', express: 'eXpress' };
export const MESSENGER_ICON = { telegram: 'send', max: 'message-circle', express: 'message-square' };
export const METHOD = { push: 'Телефон', ...MESSENGER, totp: 'Код', sms: 'Код по SMS', webauthn: 'Ключ безопасности', choice: 'Выбирает сотрудник', setup: 'Подключает телефон', policy: 'Правило', emergency: 'Аварийный код', backup_code: 'Запасной код' };
// Совпадает с authflow.REASONS на сервере: нужен для фильтра (в ответе списка есть reason_text)
export const REASONS = {
  local_password: 'Неверный пароль (локальная запись)',
  ldap_password: 'Каталог не принял пароль',
  unknown_user: 'Пользователь не найден',
  user_disabled: 'Учётная запись отключена',
  locked: 'Временная блокировка',
  directory_unavailable: 'Каталог недоступен',
  directory_denied: 'Каталог отклонил вход',
  password_expired: 'Доменный пароль пора сменить',
  policy_deny: 'Запрещено правилом входа',
  no_factor: 'Нет второго фактора',
  invalid_otp: 'Неверный одноразовый код',
  push_denied: 'Отклонён на телефоне',
  number_mismatch: 'Число на телефоне не совпало',
  push_expired: 'Нет ответа с телефона',
  messenger_failed: 'Бот не смог написать сотруднику',
  push_limited: 'Слишком много push подряд',
  code_required: 'Нужен код вместе с паролем',
  radius_rejected: 'Отклонил другой RADIUS-сервер',
  radius_unavailable: 'Другой RADIUS-сервер не ответил',
  radius_identity: 'Чужое имя внутри запроса EAP',
  resource_disabled: 'Ресурс отключён',
  remembered: 'Не спрашивали: недавно подтверждён',
  admin_skip: 'Пропустил администратор',
};
export const SOURCE = { local: 'Отдельный', ldap: 'Доменный' };
export const ROLES = { superadmin: 'Главный администратор', admin: 'Администратор', operator: 'Оператор', auditor: 'Аудитор' };
export const RESOURCE_KIND = { vpn: 'VPN', server: 'Сервер', app: 'Приложение', other: 'Другое' };
export const WEEKDAYS = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
export const POLICY_ACTION = {
  mfa: ['ok', 'Второй фактор'],
  allow: ['warning', 'Пропустить без MFA'],
  deny: ['error', 'Запретить'],
};
export const SEVERITY = { info: ['neutral', 'Обычное'], warning: ['warning', 'Внимание'], critical: ['error', 'Критичное'] };
export const DIAG = { ok: 'В порядке', warning: 'Требует внимания', error: 'Ошибка' };
export const ENCRYPTION = { ldaps: 'LDAPS', starttls: 'StartTLS', none: 'Без шифрования' };

export const AUDIT_EVENT = {
  'admin.login': 'Вход в панель',
  'admin.mfa': 'Второй фактор в панели',
  'admin.emergency_access': 'Аварийный вход в панель',
  'user.renamed': 'Пользователь переименован в каталоге',
  'admin.password_changed': 'Смена пароля администратора',
  'admin.emergency_code_issued': 'Выпущен аварийный код',
  'admin.created_cli': 'Администратор создан в консоли',
  'auth.accept': 'Вход разрешён',
  'auth.reject': 'Вход отклонён',
  'auth.push_sent': 'Отправлен push',
  'auth.sms_sent': 'Отправлено SMS с кодом', 'auth.sms_failed': 'SMS с кодом не отправлено', 'auth.sms_limited': 'SMS не отправлено: исчерпан предел',
  'sms.updated': 'Изменены настройки SMS', 'sms.test': 'Проверочное SMS',
  'auth.admin_skip': 'Администратор пропустил вход',
  'auth.identity_conflict': 'Конфликт учётной записи каталога',
  'device.bad_signature': 'Неверная подпись устройства',
  'device.unbound': 'Устройство отвязано с телефона',
  'radius.bad_authenticator': 'Неверный RADIUS-аутентификатор',
  'user.created': 'Создан пользователь',
  'user.updated': 'Изменён пользователь',
  'user.deleted': 'Удалён пользователь',
  'user.exported': 'Выгружен список пользователей',
  'user.imported': 'Загружены пользователи из файла',
  'user.locked': 'Заблокирован после ошибок входа',
  'user.unlocked': 'Снята блокировка',
  'device.enrollment_issued': 'Выдана ссылка привязки',
  'device.enrolled': 'Привязан телефон',
  'device.revoked': 'Отозвано устройство',
  'portal.login': 'Вход в личный кабинет',
  'portal.mfa': 'Второй фактор в личном кабинете',
  'portal.enroll_denied': 'Отказ в самостоятельной настройке',
  'portal.backup_codes_issued': 'Выпущены запасные коды',
  'portal.backup_code_used': 'Вход по запасному коду',
  'portal.session_closed': 'Завершён сеанс личного кабинета',
  'portal.password_changed': 'Сотрудник сменил доменный пароль',
  'portal.password_reset_confirmed': 'Подтверждён сброс забытого пароля',
  'portal.password_reset': 'Сброшен забытый доменный пароль',
  'portal.account_unlocked': 'Сотрудник снял блокировку учётной записи домена',
  'portal.password_failed': 'Не удалось сменить доменный пароль',
  'user.sync_disabled': 'Отключён синхронизацией', 'user.sync_enabled': 'Включён синхронизацией',
  'user.reenroll_allowed': 'Разрешена повторная настройка',
  'user.backup_codes_reset': 'Сброшены запасные коды',
  'messenger.enabled': 'Подключён бот мессенджера', 'messenger.disabled': 'Отключён бот мессенджера', 'messenger.link_issued': 'Выдана ссылка на бота',
  'messenger.linked': 'Подключён мессенджер', 'messenger.unlinked': 'Отвязан мессенджер',
  'key.enrolled': 'Подключён ключ безопасности', 'key.revoked': 'Удалён ключ безопасности',
  'totp.issued': 'Выпущен TOTP',
  'totp.enrolled': 'Подключён TOTP',
  'totp.revoked': 'Удалён TOTP',
  'group.created': 'Создана группа', 'group.updated': 'Изменена группа', 'group.deleted': 'Удалена группа',
  'resource.created': 'Создан ресурс', 'resource.updated': 'Изменён ресурс', 'resource.deleted': 'Удалён ресурс', 'resource.sso_secret': 'Выпущен новый секрет сайта', 'sso.login': 'Вход на сайт',
  'site.opened': 'Открыт внутренний сайт', 'site.closed': 'Закрыт сеанс веб-шлюза', 'desk.opened': 'Открыт удалённый компьютер', 'desk.closed': 'Закрыт удалённый компьютер',
  'radius_client.created': 'Добавлен RADIUS-клиент', 'radius_client.updated': 'Изменён RADIUS-клиент', 'radius_client.deleted': 'Удалён RADIUS-клиент',
  'ldap_proxy.created': 'Добавлена программа по LDAP', 'ldap_proxy.updated': 'Изменена программа по LDAP', 'ldap_proxy.deleted': 'Удалена программа по LDAP',
  'ldap_proxy.certificate': 'Сменён сертификат посредника LDAP', 'ldap_proxy.refused': 'Посредник LDAP отказал программе',
  'api_client.created': 'Создан API-клиент', 'api_client.updated': 'Изменён API-клиент', 'api_client.rotated': 'Сменён секрет API-клиента', 'api_client.deleted': 'Удалён API-клиент',
  'policy.created': 'Добавлено правило входа', 'policy.updated': 'Изменено правило входа', 'policy.deleted': 'Удалено правило входа', 'organization.updated': 'Изменён часовой пояс или сверка числа',
  'role.created': 'Создана роль администратора', 'role.updated': 'Изменена роль администратора', 'role.deleted': 'Удалена роль администратора', 'branding.updated': 'Изменён вид страниц входа',
  'notifications.updated': 'Изменены уведомления', 'notifications.invited': 'Отправлены приглашения', 'notifications.test': 'Проверка уведомлений',
  'service.down': 'Служба не отвечает', 'service.up': 'Служба снова работает',
  'vpn.updated': 'Изменены настройки VPN', 'vpn.connected': 'Подключение к VPN', 'vpn.disconnected': 'Отключение от VPN',
  'ldap.created': 'Добавлен каталог', 'ldap.updated': 'Изменён каталог', 'ldap.deleted': 'Удалён каталог', 'ldap.diagnosed': 'Диагностика каталога', 'ldap.sync_updated': 'Изменена синхронизация каталога', 'ldap.synced': 'Синхронизация каталога',
};
export const AUDIT_GROUPS = [
  ['', 'Все события'], ['admin.', 'Администраторы'], ['auth.', 'Входы пользователей'], ['portal.', 'Личный кабинет'], ['radius.', 'RADIUS'], ['user.', 'Пользователи'], ['device.', 'Устройства'], ['totp.', 'TOTP'], ['key.', 'Ключи безопасности'], ['messenger.', 'Мессенджеры'], ['sms.', 'SMS'],
  ['group.', 'Группы'], ['resource.', 'Ресурсы'], ['radius_client.', 'RADIUS-клиенты'], ['ldap_proxy.', 'Программы по LDAP'], ['api_client.', 'API-клиенты'],
  ['site.', 'Внутренние сайты'], ['desk.', 'Удалённые компьютеры'],
  ['policy.', 'Правила входа'], ['organization.', 'Часовой пояс и сверка числа'], ['role.', 'Роли администраторов'], ['branding.', 'Вид страниц входа'], ['ldap.', 'Каталоги'], ['vpn.', 'VPN'],
  ['notifications.', 'Уведомления'], ['service.', 'Доступность служб'],
];
export const RESOURCE_PROTOCOL = { oidc: 'OpenID Connect', saml: 'SAML 2.0', web: 'через веб-шлюз', rdp: 'в браузере', ssh: 'в браузере' };
export const AREA = { auth: 'Запросы доступа', users: 'Пользователи', groups: 'Группы', devices: 'Телефоны и другие способы', resources: 'Ресурсы', policies: 'Правила входа', radius: 'VPN-шлюзы', ldap: 'Каталоги', apiclients: 'Ключи API', requests: 'История входов', audit: 'Журнал действий', system: 'Система и уведомления', admins: 'Роли администраторов' };
