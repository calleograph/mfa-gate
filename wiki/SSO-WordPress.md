# WordPress: единый вход

*Для кого: администратор сайта на WordPress.*

На странице входа появится кнопка **Login with OpenID Connect**.

![Кнопка входа в WordPress](images/sso-wordpress-login.png)

| | |
|---|---|
| **Способ** | OpenID Connect, модуль «OpenID Connect Generic Client» |
| **Время** | 20 минут |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: WordPress 7.2, модуль 3.12.1 |

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `Блог компании` |
| **Адрес возврата (redirect URI)** | `https://blog.example.org/wp-admin/admin-ajax.php?action=openid-connect-authorize` |
| **Адрес сайта** | `https://blog.example.org/` |
| **Кому доступен** | все или группа отдела |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

## Шаг 2. Настройте WordPress

1. **Плагины → Добавить**: найдите **OpenID Connect Generic Client**, установите и включите.
2. **Настройки → OpenID Connect Client**:

| Поле | Значение |
|---|---|
| Login Type | OpenID Connect button on login form |
| Client ID, Client Secret Key | из окна MFA Gate |
| OpenID Scope | `openid profile email` |
| Login Endpoint URL | `https://mfa.example.org/sso/authorize` |
| Userinfo Endpoint URL | `https://mfa.example.org/sso/userinfo` |
| Token Validation Endpoint URL | `https://mfa.example.org/sso/token` |
| End Session Endpoint URL | `https://mfa.example.org/sso/logout` |
| Identity Key | `preferred_username` |
| Nickname Key | `preferred_username` |
| Email Formatting | `{email}` |
| Display Name Formatting | `{name}` |
| Link Existing Users | включить, если записи уже есть |
| Create user if does not exist | включить |

3. Сохраните. Адрес возврата модуль показывает внизу той же страницы: сравните с шагом 1.

**Link Existing Users** связывает по логину или почте. Включайте, только если почту и логины в MFA Gate меняют одни администраторы.

Новые люди получают роль из **Настройки → Общие → Роль нового пользователя**. Поставьте «Подписчик». Права авторов и администраторов выдавайте вручную: группы модуль не читает.

## Свой центр сертификации

WordPress не смотрит на список сертификатов системы, у него свой файл. Допишите в него корневой сертификат:

```bash
cat company-ca.crt | sudo tee -a /var/www/html/wp-includes/certificates/ca-bundle.crt
```

Обновление WordPress заменит этот файл: команду придётся повторить. С публичным сертификатом шаг не нужен.

## Проверка

| Что сделать | Должно быть |
|---|---|
| Открыть `/wp-login.php`, нажать кнопку | вход, подтверждение, консоль WordPress |
| Открыть профиль | логин, имя, почта |
| Войти местной записью администратора | работает |

![WordPress после входа](images/sso-wordpress.png)

## Закройте вход по паролю

Кнопка не отменяет прежнюю форму: подбирать пароли на `/wp-login.php` по-прежнему можно. Поставьте всем длинные случайные пароли или закройте форму [веб-шлюзом](Внутренние-сайты.md). Проверьте и `xmlrpc.php`: он принимает пароль мимо страницы входа. Не нужен — отключите.

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| `cURL error 60: SSL certificate problem: unable to get local issuer certificate` | Свой центр сертификации | Раздел выше |
| `cURL error 28` | WordPress не видит MFA Gate | `curl` адреса описания с сервера |
| «Адрес возврата сайта не совпадает…» | В адресе потеряна часть после `?` | Скопируйте целиком |
| «User claim incomplete» | Нет почты в карточке | Укажите почту |
| Ошибка `state` | Страница входа попала в кеш | Исключите `/wp-login.php` из кеша |

## Вернуть как было

Выключите модуль и удалите ресурс. Созданные записи останутся.

## Что дальше

- [Свой сайт](SSO-свой-сайт.md)
- [Выход со всех сайтов](Выход-со-всех-сайтов.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
