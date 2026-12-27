# GitLab: единый вход

*Для кого: администратор своего сервера GitLab.*

На странице входа GitLab появится кнопка **MFA Gate**.

![Кнопка входа в GitLab](images/sso-gitlab-login.png)

| | |
|---|---|
| **Способ** | OpenID Connect |
| **Время** | 30 минут, GitLab перенастраивается несколько минут |
| **Проверка** | проверено на нашем сервере в декабре 2026 года: GitLab CE 19.7.0, пакет Omnibus |

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `GitLab` |
| **Адрес возврата (redirect URI)** | `https://gitlab.example.org/users/auth/openid_connect/callback` |
| **Адрес сайта** | `https://gitlab.example.org/` |
| **Кому доступен** | все или группа отдела |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

## Шаг 2. Настройте GitLab

1. Проверьте, что вход под `root` работает и пароль сохранён.
2. Сохраните копию: `sudo cp /etc/gitlab/gitlab.rb /etc/gitlab/gitlab.rb.bak`.
3. Добавьте в `/etc/gitlab/gitlab.rb`:

   ```ruby
   gitlab_rails['omniauth_allow_single_sign_on'] = ['openid_connect']
   gitlab_rails['omniauth_block_auto_created_users'] = false
   gitlab_rails['omniauth_providers'] = [
     {
       name: 'openid_connect',
       label: 'MFA Gate',
       args: {
         name: 'openid_connect',
         scope: ['openid', 'profile', 'email', 'groups'],
         response_type: 'code',
         issuer: 'https://mfa.example.org',
         discovery: true,
         client_auth_method: 'basic',
         uid_field: 'preferred_username',
         pkce: true,
         client_options: {
           identifier: 'ИДЕНТИФИКАТОР',
           secret: 'СЕКРЕТ',
           redirect_uri: 'https://gitlab.example.org/users/auth/openid_connect/callback'
         }
       }
     }
   ]
   ```

4. Если сертификат MFA Gate выпустил свой центр: `sudo cp company-ca.crt /etc/gitlab/trusted-certs/`.
5. Примените: `sudo gitlab-ctl reconfigure`.

**Что увидите:** `gitlab Reconfigured!`

Если `omniauth_providers` уже есть, добавьте новый блок в тот же список. Вторая такая строка отменит первую.

| Настройка | Что решает |
|---|---|
| `omniauth_allow_single_sign_on` | создавать запись при первом входе |
| `omniauth_block_auto_created_users` | `true` — новая запись ждёт одобрения администратора |
| `uid_field` | чем GitLab узнаёт человека. После запуска не меняйте: записи перестанут находиться |

## Шаг 3. Свяжите прежних пользователей

Новый вход не подхватит старую запись с той же почтой сам. Надёжный путь:

1. Сотрудник входит в GitLab прежним паролем.
2. Открывает **Edit profile → Account**.
3. В блоке внешних входов подключает **MFA Gate**.

## Проверка

| Что сделать | Должно быть |
|---|---|
| Нажать **MFA Gate** | вход, подтверждение, затем GitLab |
| Открыть профиль | логин и имя |
| Проверить у старого пользователя | прежние проекты на месте |
| Войти под `root` паролем | работает |

![GitLab после входа](images/sso-gitlab.png)

## Git, токены и ключи

Второй фактор закрывает только вход в браузере. `git push` по ключу SSH, токены доступа и агенты сборки работают как прежде. При увольнении заблокируйте запись в GitLab: это остановит и их.

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| Кнопки нет | Не выполнен `reconfigure`, второй список `omniauth_providers` | Проверьте файл |
| `Could not authenticate you from OpenIDConnect` | Сертификат, секрет или адрес издателя | `sudo gitlab-ctl tail gitlab-rails` |
| `SSL_connect… certificate verify failed` | Свой центр сертификации | Пункт 4, затем `reconfigure` |
| «Email has already been taken» | Есть старая запись с этой почтой | Шаг 3 |
| «Your account is pending approval» | Записи ждут одобрения | **Admin → Users → Pending approval** |

## Вернуть как было

Верните `gitlab.rb.bak`, выполните `sudo gitlab-ctl reconfigure`, удалите ресурс. Созданные записи останутся: задайте им пароль или удалите.

## Ограничения

Роли в проектах GitLab CE по группам не назначаются: это возможность платных версий. Выход из GitLab кабинет MFA Gate не закрывает.

## Что дальше

- [Gitea и Forgejo](SSO-Gitea-и-Forgejo.md)
- [Выход со всех сайтов](Выход-со-всех-сайтов.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
