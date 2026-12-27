# Zabbix: единый вход

*Для кого: администратор Zabbix.*

На странице входа Zabbix появится ссылка **Sign in with Single Sign-On (SAML)**. Записи и роли создаются сами по группам.

![Ссылка входа в Zabbix](images/sso-zabbix-login.png)

| | |
|---|---|
| **Способ** | SAML 2.0 |
| **Время** | 30 минут |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: Zabbix 8.0.1, вход, создание записи, роль по группе, выход. Настраивали через API: подписи полей в форме могут немного отличаться |

## Главное: подпись

С настройками по умолчанию вход **не заработает**: Zabbix ждёт подпись всего сообщения, а MFA Gate подписывает сведения о сотруднике. Отметьте в Zabbix только **Assertions**. Это безопасно: подписано именно то, чему верит Zabbix.

## Шаг 1. Добавьте сайт в MFA Gate

**Добавить ресурс → SAML 2.0**:

| Поле | Значение |
|---|---|
| **Название** | `Zabbix` |
| **Entity ID сайта** | `zabbix` |
| **Адрес ACS** | `https://zabbix.example.org/index_sso.php?acs` |
| **Адрес сайта** | `https://zabbix.example.org/index_sso.php` |
| **Как сайт узнаёт сотрудника** | **По логину** |
| **Адрес выхода (SLO)** | `https://zabbix.example.org/index_sso.php?sls` |
| **Кому доступен** | `Администраторы серверов` |

Если Zabbix открывается с `/zabbix/`, добавьте эту часть во все адреса. Затем нажмите **Скачать сертификат**.

## Шаг 2. Настройте Zabbix

1. Создайте группу пользователей для отключённых: `Disabled SSO`, статус Disabled.
2. **Users → Authentication → SAML settings**:

| Поле | Значение |
|---|---|
| Enable SAML authentication | включить |
| Enable JIT provisioning | включить, чтобы записи создавались сами |
| IdP entity ID | `https://mfa.example.org` |
| SSO service URL | `https://mfa.example.org/sso/saml` |
| SLO service URL | `https://mfa.example.org/sso/saml/logout` |
| Username attribute | `login` |
| SP entity ID | `zabbix` |
| SP name ID format | пусто |
| Sign | **только Assertions**. Messages, AuthN requests, Logout requests, Logout responses — снять |
| Encrypt | ничего |
| Group name attribute | `groups` |
| User name attribute | `name` |
| User group mapping | `Администраторы серверов` → группа Zabbix и роль |

3. Сертификат MFA Gate. В Zabbix 8.0 он хранится в настройках: вставьте текст в поле сертификата IdP. В версиях, где сертификаты лежат в файлах, положите его как `conf/certs/idp.crt` в папке веб-интерфейса.
   Zabbix 8.0 попросил и собственные сертификат с ключом. Создайте их и вставьте в поля SP:

   ```bash
   openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=zabbix.example.org -keyout sp.key -out sp.crt
   ```
4. На вкладке **Authentication** выберите **Deprovisioned users group**: `Disabled SSO`.
5. Если Zabbix стоит за прокси с HTTPS, добавьте в `zabbix.conf.php`:

   ```php
   $SSO['SETTINGS'] = [
       'baseurl' => 'https://zabbix.example.org',
       'use_proxy_headers' => true,
   ];
   ```

Кто не подошёл ни под одну строку **User group mapping**, в Zabbix не войдёт. Чтобы пустить всех для просмотра, добавьте строку с группой, в которой состоят все.

## Проверка

| Что сделать | Должно быть |
|---|---|
| Нажать **Sign in with Single Sign-On (SAML)** | вход, подтверждение, Zabbix |
| **User settings → Profile** | ваш логин и имя |
| **Sign out**, затем открыть кабинет MFA Gate | страница входа |
| Войти записью `Admin` | работает |

![Zabbix после входа](images/sso-zabbix.png)

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| «The Message of the Response is not signed and the SP requires it» | Отмечено **Messages** | Снимите, оставьте **Assertions** |
| «The response was received at http://… instead of https://…» | Zabbix за прокси | Пункт 5 |
| «…is not a valid audience for this Response» | Разные Entity ID | `zabbix` в обоих местах |
| «Signature validation failed» | Не тот сертификат | Скачайте заново |
| «No permissions for system access» | Группа не сопоставлена | **User group mapping** |

## Вернуть как было

Снимите **Enable SAML authentication** и удалите ресурс. Вход по паролю при этом не отключается.

## Ограничения

Ключи API и рабочие соединения агентов через MFA Gate не идут. При увольнении удалите ключи API этого человека в Zabbix.

## Что дальше

- [SAML: общая инструкция](Единый-вход-SAML.md)
- [Мониторинг через веб-шлюз](Веб-шлюз-мониторинг.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
