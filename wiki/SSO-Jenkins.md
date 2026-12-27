# Jenkins: единый вход

*Для кого: администратор Jenkins.*

Jenkins сразу отправляет на страницу MFA Gate, а права раздаёт по группам.

![Jenkins после входа](images/sso-jenkins.png)

| | |
|---|---|
| **Способ** | OpenID Connect, модуль OpenID Connect Authentication (`oic-auth`) |
| **Время** | 30 минут |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: Jenkins 2.580.3 LTS, oic-auth 4.741 |

## Осторожно: можно закрыть себе вход

В Jenkins работает только один способ входа. После сохранения прежние пароли перестанут действовать. Сначала сделайте копию:

```bash
sudo cp /var/lib/jenkins/config.xml /var/lib/jenkins/config.xml.bak
```

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `Jenkins` |
| **Адрес возврата (redirect URI)** | `https://jenkins.example.org/securityRealm/finishLogin` |
| **Адрес сайта** | `https://jenkins.example.org/` |
| **Кому доступен** | `Разработчики` |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

## Шаг 2. Настройте Jenkins

1. **Manage Jenkins → System → Jenkins URL**: `https://jenkins.example.org/`.
2. **Manage Jenkins → Plugins → Available**: поставьте **OpenID Connect Authentication**.
3. Свой центр сертификации добавьте в Java и перезапустите Jenkins:

   ```bash
   sudo keytool -importcert -trustcacerts -alias mfa -file company-ca.crt -cacerts -storepass changeit
   ```

   После обновления Java команду придётся повторить.
4. **Manage Jenkins → Security → Security Realm → Login with Openid Connect**:

| Поле | Значение |
|---|---|
| Client id, Client secret | из окна MFA Gate |
| Configuration mode | Discovery via well-known endpoint |
| Well-known configuration endpoint | `https://mfa.example.org/.well-known/openid-configuration` |
| Override scopes | `openid profile email groups` |
| User name field name | `preferred_username` |
| Full name field name | `name` |
| Email field name | `email` |
| Groups field name | `groups` |

5. Включите запасной вход (escape hatch) в том же разделе: логин и длинный пароль на случай, когда MFA Gate недоступен.
6. **Authorization**: назначьте права группам. Группе `Администраторы серверов` — **Administer**. Себе по логину — тоже **Administer**, до проверки.
7. Сохраните.

Для настройки файлом (JCasC):

```yaml
jenkins:
  securityRealm:
    oic:
      clientId: "ИДЕНТИФИКАТОР"
      clientSecret: "${MFA_CLIENT_SECRET}"
      serverConfiguration:
        wellKnown:
          wellKnownOpenIDConfigurationUrl: "https://mfa.example.org/.well-known/openid-configuration"
          scopesOverride: "openid profile email groups"
      userNameField: "preferred_username"
      fullNameFieldName: "name"
      emailFieldName: "email"
      groupsFieldName: "groups"
```

## Проверка

| Что сделать | Должно быть |
|---|---|
| Открыть Jenkins в окне инкогнито | страница MFA Gate, после подтверждения — Jenkins |
| Открыть `https://jenkins.example.org/whoAmI/` | логин и группы |
| Войти обычным разработчиком | нет **Manage Jenkins** |

Не закрывайте окно администратора, пока не проверите вход в другом.

## Токены и сборки

Токены API и агенты работают без второго фактора. Права по группам у токена могут не действовать, пока человек не вошёл в браузере: служебным записям давайте права по имени.

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| `PKIX path building failed` | Java не доверяет центру | Пункт 3 |
| «Адрес возврата сайта не совпадает…» | Неверный **Jenkins URL** | Пункт 1 |
| «…is missing the Overall/Read permission» | Группе не дано право | Запасной вход, затем Authorization |
| Выкидывает через 10 минут | Модуль проверяет срок токена, а обновления токенов у MFA Gate нет | В настройках модуля отключите проверку срока токена (Disable token expiration check) |

## Вернуть как было

```bash
sudo systemctl stop jenkins
sudo cp /var/lib/jenkins/config.xml.bak /var/lib/jenkins/config.xml
sudo systemctl start jenkins
```

Вход по прежним паролям вернётся. Затем удалите ресурс.

## Что дальше

- [GitLab](SSO-GitLab.md)
- [OpenID Connect: общая инструкция](Единый-вход-OpenID-Connect.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
