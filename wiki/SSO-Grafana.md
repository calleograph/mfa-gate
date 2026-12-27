# Grafana: единый вход

*Для кого: администратор Grafana.*

Сотрудники входят в Grafana кнопкой **Sign in with MFA Gate**, а роль получают по группе.

![Кнопка входа в Grafana](images/sso-grafana-login.png)

| | |
|---|---|
| **Способ** | OpenID Connect (в Grafana — Generic OAuth) |
| **Время** | 20 минут и перезапуск Grafana |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: Grafana 13.4.1, вход, роль по группе, русские имена, выход |

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `Grafana` |
| **Адрес возврата (redirect URI)** | `https://grafana.example.org/login/generic_oauth` |
| **Адрес сайта** | `https://grafana.example.org/` |
| **Кому доступен** | все или группа отдела |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

## Шаг 2. Настройте Grafana

1. Сохраните копию: `sudo cp /etc/grafana/grafana.ini /etc/grafana/grafana.ini.bak`.
2. Измените разделы:

   ```ini
   [server]
   root_url = https://grafana.example.org/

   [auth]
   signout_redirect_url = https://mfa.example.org/sso/logout?client_id=ИДЕНТИФИКАТОР&post_logout_redirect_uri=https://grafana.example.org/login

   [auth.generic_oauth]
   enabled = true
   name = MFA Gate
   client_id = ИДЕНТИФИКАТОР
   client_secret = СЕКРЕТ
   scopes = openid profile email groups
   auth_url = https://mfa.example.org/sso/authorize
   token_url = https://mfa.example.org/sso/token
   api_url = https://mfa.example.org/sso/userinfo
   use_pkce = true
   allow_sign_up = true
   login_attribute_path = preferred_username
   name_attribute_path = name
   role_attribute_path = contains(groups[*], 'Администраторы серверов') && 'Admin' || 'Viewer'
   ```

3. Перезапустите: `sudo systemctl restart grafana-server`.

| Строка | Что делает |
|---|---|
| `root_url` | из него строится адрес возврата. Ошибка здесь — «Адрес возврата сайта не совпадает…» |
| `signout_redirect_url` | выход закрывает и личный кабинет |
| `role_attribute_path` | группа `Администраторы серверов` получает роль Admin, остальные — просмотр |
| `tls_client_ca` | путь к корневому сертификату компании, если сертификат MFA Gate выпустил свой центр |

Нужна и роль редактора:

```ini
role_attribute_path = contains(groups[*], 'Администраторы серверов') && 'Admin' || contains(groups[*], 'Аналитики') && 'Editor' || 'Viewer'
```

Роль пересчитывается при каждом входе. Назначенная в Grafana вручную роль при следующем входе заменится.

В Docker те же строки задают переменными: `GF_AUTH_GENERIC_OAUTH_ENABLED=true`, `GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=…`, `GF_SERVER_ROOT_URL=…`.

## Проверка

| Что сделать | Должно быть |
|---|---|
| Нажать **Sign in with MFA Gate** | вход и подтверждение, затем Grafana |
| Открыть профиль | логин, имя, почта |
| Войти участником `Администраторы серверов` | есть раздел **Administration** |
| **Sign out**, затем открыть кабинет MFA Gate | снова страница входа |
| Отклонить запрос на телефоне | вход не выполнен |

![Профиль после входа](images/sso-grafana.png)

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| «Адрес возврата сайта не совпадает…» | `root_url` без `https` или с портом | Исправьте `root_url` |
| `Login failed`, в журнале `x509: certificate signed by unknown authority` | Свой центр сертификации | `tls_client_ca` |
| `User sync failed` | Запись с такой почтой уже есть | Удалите лишнюю или временно включите `oauth_allow_insecure_email_lookup`, свяжите записи и выключите |
| Все получили Viewer | Имя группы другое | Сверьте до буквы |
| `invalid_client` | Секрет обрезан | В ini символы `#` и `;` начинают комментарий: возьмите значение в тройные кавычки |

Журнал: `sudo journalctl -u grafana-server -n 50`.

## Вернуть как было

Верните `grafana.ini.bak`, перезапустите Grafana, удалите ресурс. Запись `admin` работает всё это время: форма логина и пароля остаётся на странице входа.

Не включайте `disable_login_form`, пока не проверите вход и не убедитесь, что пароль `admin` сохранён.

## Что дальше

- [Мониторинг через веб-шлюз](Веб-шлюз-мониторинг.md)
- [Выход со всех сайтов](Выход-со-всех-сайтов.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
