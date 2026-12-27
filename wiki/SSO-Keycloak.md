# Keycloak как посредник

*Для кого: администратор, у которого сайты уже подключены к Keycloak.*

Сайты остаются подключены к Keycloak. А Keycloak отправляет людей на вход в MFA Gate. Менять настройки каждого сайта не нужно.

![Keycloak предлагает вход через MFA Gate](images/sso-keycloak-login.png)

| | |
|---|---|
| **Способ** | OpenID Connect, поставщик удостоверений Keycloak |
| **Время** | 30 минут |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: Keycloak 26.8.4 |

```mermaid
flowchart LR
    A["Сайт 1"] --> K["Keycloak"]
    B["Сайт 2"] --> K
    K --> M["MFA Gate:<br/>пароль и подтверждение"]
```

Посредник полезен и тогда, когда сайту нужно то, чего нет в MFA Gate: токены обновления, шифрование SAML, отдельные поля имени.

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `Keycloak` |
| **Адрес возврата (redirect URI)** | `https://sso.example.org/realms/company/broker/mfagate/endpoint` |
| **Адрес сайта** | `https://sso.example.org/realms/company/account/` |
| **Кому доступен** | все или группа отдела |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

Здесь `company` — ваша область (realm), `mfagate` — псевдоним из шага 2.

## Шаг 2. Настройте Keycloak

1. Выберите свою область, не `master`.
2. **Identity providers → OpenID Connect v1.0**.

| Поле | Значение |
|---|---|
| Alias | `mfagate` |
| Display name | `MFA Gate` |
| Discovery endpoint | `https://mfa.example.org/.well-known/openid-configuration` |
| Client authentication | Client secret sent as post |
| Client ID, Client Secret | из окна MFA Gate |

3. Нажмите **Add**, затем на странице настроек:

| Поле | Значение |
|---|---|
| Scopes | `openid profile email groups` |
| Validate Signatures | включить |
| Use PKCE, метод | включить, `S256` |
| Trust Email | включить |
| Sync mode | Force |
| Logout URL | `https://mfa.example.org/sso/logout` |

4. Свой центр сертификации: положите корневой сертификат на сервер и укажите `KC_TRUSTSTORE_PATHS=/путь/company-ca.crt`, перезапустите Keycloak.

**Trust Email** допустимо, только если почту в MFA Gate вписывают администраторы или каталог.

## Шаг 3. Передайте группы

**Identity provider → Mappers → Add mapper**, тип **Advanced Claim to Group**: Claim `groups`, значение `Бухгалтерия`, группа Keycloak. По одному правилу на группу. Этот шаг мы не проверяли.

## Шаг 4. Уберите лишний выбор

Чтобы сотрудник сразу попадал в MFA Gate, минуя страницу Keycloak: **Authentication → browser → Identity Provider Redirector → настройки**, Default Identity Provider = `mfagate`. Делайте это последним. Консоль администратора живёт в области `master`, и её вход не изменится.

## Прежние пользователи

При первом входе Keycloak найдёт запись с тем же логином или почтой и предложит связать её. Сотрудник подтвердит это прежним паролем или письмом. Включённый второй фактор самого Keycloak спросит ещё раз: снимите его у этих людей, чтобы не подтверждать дважды.

## Проверка

| Что сделать | Должно быть |
|---|---|
| Открыть страницу учётной записи, выбрать **MFA Gate** | вход и подтверждение |
| Посмотреть **Users** | запись с логином, именем и связью `mfagate` |
| Открыть сайт, подключённый к Keycloak | вход через MFA Gate |

![Учётная запись в Keycloak](images/sso-keycloak.png)

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| «Адрес возврата сайта не совпадает…» | Иной псевдоним, область или адрес Keycloak | Скопируйте Redirect URI со страницы поставщика |
| «Unexpected error when authenticating with identity provider» | Секрет или сертификат | Журнал Keycloak |
| Просит заполнить профиль | Нет почты или фамилии | Укажите в MFA Gate полное имя и почту |
| Новая группа не пришла | Sync mode не Force | Включите Force, войдите заново |

## Ограничения

- Правила MFA Gate видят один ресурс — Keycloak. Разные правила для сайтов задавайте в Keycloak.
- При увольнении отключите запись и там: его сеансы живут отдельно.

## Вернуть как было

Уберите Default Identity Provider, выключите поставщика, удалите ресурс.

## Что дальше

- [OpenID Connect: общая инструкция](Единый-вход-OpenID-Connect.md)
- [Выход со всех сайтов](Выход-со-всех-сайтов.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
