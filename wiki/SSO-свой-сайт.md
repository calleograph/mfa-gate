# Свой сайт: вход через MFA Gate

*Для кого: разработчик внутреннего сайта на Python, Node.js, PHP или .NET.*

Готовый код входа на четырёх языках. Каждый пример — целая программа: скопируйте, запустите, перенесите в свой сайт. Все четыре запускали с MFA Gate в декабре 2026 года.

Используйте библиотеки из примеров. Не разбирайте ответ сами: легко забыть проверить подпись, срок или получателя.

## Шаг 1. Добавьте сайт в MFA Gate

**Панель → Что защищаем → Все ресурсы → Добавить ресурс → OpenID Connect**:

| Поле | Значение |
|---|---|
| **Название** | `Мой сайт` |
| **Адрес возврата (redirect URI)** | `https://app.example.org/callback` |
| **Адрес сайта** | `https://app.example.org/` |
| **Кому доступен** | все или группа отдела |
| **Сайт без серверной части** | выключено |

Нажмите **Подключить** и не закрывайте окно: секрет показывается один раз.

## Шаг 2. Передайте секреты сайту

Не храните их в коде и в Git:

```bash
export CLIENT_ID='ИДЕНТИФИКАТОР'
export CLIENT_SECRET='СЕКРЕТ'
export SESSION_SECRET="$(openssl rand -hex 32)"
```

`SESSION_SECRET` создайте один раз и сохраните: при смене все сотрудники выйдут. Для PHP и .NET он не нужен.

## Шаг 3. Поставьте HTTPS

Во всех примерах сайт слушает только свой компьютер, порт 5005, а HTTPS держит nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:5005;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Без `X-Forwarded-Proto` сайт решит, что работает по HTTP, и вход не завершится.

## Python: Flask

```bash
pip install authlib flask requests gunicorn
gunicorn -b 127.0.0.1:5005 app:app
```

```python
import os
from authlib.integrations.flask_client import OAuth
from flask import Flask, redirect, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

ISSUER = "https://mfa.example.org"

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)  # сайт стоит за nginx с HTTPS

oauth = OAuth(app)
oauth.register(
    "mfagate",
    client_id=os.environ["CLIENT_ID"],
    client_secret=os.environ["CLIENT_SECRET"],
    server_metadata_url=ISSUER + "/.well-known/openid-configuration",
    client_kwargs={"scope": "openid profile email groups", "code_challenge_method": "S256"},
)


@app.get("/")
def home():
    user = session.get("user")
    if not user:
        return '<a href="/login">Войти</a>'
    return f"{user['name']} ({user['login']}), группы: {', '.join(user['groups'])} <a href='/logout'>Выйти</a>"


@app.get("/login")
def login():
    return oauth.mfagate.authorize_redirect(url_for("callback", _external=True))


@app.get("/callback")
def callback():
    claims = oauth.mfagate.authorize_access_token()["userinfo"]  # подпись, срок и nonce проверены
    session["user"] = {"id": claims["sub"], "login": claims["preferred_username"], "name": claims["name"], "groups": claims.get("groups", [])}
    return redirect("/")


@app.get("/logout")
def logout():
    session.clear()
    return redirect(f"{ISSUER}/sso/logout?client_id={os.environ['CLIENT_ID']}&post_logout_redirect_uri={url_for('home', _external=True)}")
```

## Node.js: Express

```bash
npm install express express-openid-connect
node app.js
```

```javascript
const express = require('express');
const { auth, requiresAuth } = require('express-openid-connect');

const app = express();
app.set('trust proxy', 1); // сайт стоит за nginx с HTTPS
app.use(auth({
  issuerBaseURL: 'https://mfa.example.org',
  baseURL: 'https://app.example.org',
  clientID: process.env.CLIENT_ID,
  clientSecret: process.env.CLIENT_SECRET,
  secret: process.env.SESSION_SECRET,
  idTokenSigningAlg: 'RS256',
  authorizationParams: { response_type: 'code', scope: 'openid profile email groups' },
  authRequired: false,
  idpLogout: true,
}));

app.get('/', (req, res) => {
  if (!req.oidc.isAuthenticated()) return res.send('<a href="/login">Войти</a>');
  const u = req.oidc.user;
  res.type('text').send(`${u.name} (${u.preferred_username}), группы: ${(u.groups || []).join(', ')}`);
});
app.get('/reports', requiresAuth(), (req, res) => res.send('Только для вошедших'));

app.listen(5005, '127.0.0.1');
```

Страницы `/login`, `/logout` и `/callback` библиотека создаёт сама.

## PHP

```bash
composer require jumbojett/openid-connect-php
php -d display_errors=0 -S 127.0.0.1:5005 index.php
```

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Jumbojett\OpenIDConnectClient;

const ISSUER = 'https://mfa.example.org';
const SITE = 'https://app.example.org';

session_set_cookie_params(['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

if ($path === '/login' || $path === '/callback') {
    $oidc = new OpenIDConnectClient(ISSUER, getenv('CLIENT_ID'), getenv('CLIENT_SECRET'));
    $oidc->setRedirectURL(SITE . '/callback');
    $oidc->addScope(['profile', 'email', 'groups']);
    $oidc->setCodeChallengeMethod('S256');
    $oidc->authenticate();                 // первый раз — отправит на вход, на /callback — проверит ответ
    session_regenerate_id(true);
    $_SESSION['user'] = $oidc->getVerifiedClaims();
    header('Location: /');
    exit;
}
if ($path === '/logout') {
    session_destroy();
    header('Location: ' . ISSUER . '/sso/logout?' . http_build_query(['client_id' => getenv('CLIENT_ID'), 'post_logout_redirect_uri' => SITE . '/']));
    exit;
}

$user = $_SESSION['user'] ?? null;
echo $user
    ? htmlspecialchars("$user->name ($user->preferred_username), группы: " . implode(', ', $user->groups ?? []))
    : '<a href="/login">Войти</a>';
```

В `php.ini` нужно `display_errors = 0`. На PHP 8.5 библиотека выводит предупреждения, и из-за них перенаправление ломается. Встроенный сервер из команды годится только для пробы: в работе используйте PHP-FPM.

## .NET

```bash
dotnet new web -o app && cd app
dotnet add package Microsoft.AspNetCore.Authentication.OpenIdConnect
dotnet run --urls http://127.0.0.1:5005
```

```csharp
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication(o =>
{
    o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    o.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
}).AddCookie().AddOpenIdConnect(o =>
{
    o.Authority = "https://mfa.example.org";
    o.ClientId = builder.Configuration["CLIENT_ID"];
    o.ClientSecret = builder.Configuration["CLIENT_SECRET"];
    o.CallbackPath = "/callback";
    o.ResponseType = "code";
    o.ResponseMode = "query";              // MFA Gate возвращает код только в адресе
    o.MapInboundClaims = false;
    o.Scope.Add("email");
    o.Scope.Add("groups");
    o.TokenValidationParameters.NameClaimType = "name";
    o.TokenValidationParameters.RoleClaimType = "groups";
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseForwardedHeaders(new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost });
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", (ClaimsPrincipal u) => u.Identity?.IsAuthenticated == true
    ? Results.Text($"{u.Identity.Name} ({u.FindFirstValue("preferred_username")}), группы: {string.Join(", ", u.FindAll("groups").Select(c => c.Value))}")
    : Results.Content("<a href=\"/login\">Войти</a>", "text/html; charset=utf-8"));
app.MapGet("/login", () => Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }));
app.Run();
```

Строка `ResponseMode = "query"` обязательна: без неё библиотека просит ответ способом, которого у MFA Gate нет.

Проверяли на .NET 10. Страница только для группы: `.RequireAuthorization(p => p.RequireRole("Бухгалтерия"))`.

## Другой язык

Нужна библиотека OpenID Connect с Authorization Code и PKCE. Значения — [в общей инструкции](Единый-вход-OpenID-Connect.md#шаг-3-перенесите-значения-на-сайт). Для сайта целиком в браузере включите **Сайт без серверной части**: секрета не будет.

## Правила, которые нельзя пропускать

- **Храните в базе `sub`**, а не логин и не почту: он не меняется.
- **Права проверяйте на сервере**, на каждой странице. Спрятать кнопку недостаточно.
- **Группы обновляются при входе.** Поставьте сеансу сайта разумный срок, например 8 часов.
- **Увольнение.** Открытый сеанс сайта MFA Gate закрыть не может. Предусмотрите у себя кнопку «завершить сеансы».
- **Секрет только на сервере.** В коде страницы ему не место.

## Подтверждение важного действия

Чтобы попросить подтвердить вход заново, например перед платежом, отправьте на вход с параметром `prompt=login` или `max_age=300`. После возврата проверьте в ответе `auth_time`: он должен быть свежим. Для подтверждения отдельной операции с её описанием на телефоне используйте [REST API](Интеграция-по-REST-API.md).

## Проверка

| Что сделать | Должно быть |
|---|---|
| Открыть сайт, нажать «Войти» | вход, подтверждение, ваше имя и группы |
| Отклонить запрос | сайт не открыт |
| Нажать «Выйти», открыть кабинет | страница входа |
| Изменить букву в секрете | `invalid_client` |

В примере для .NET выхода нет: добавьте его по [инструкции](Выход-со-всех-сайтов.md).

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| «Адрес возврата сайта не совпадает…», в адресе `http://` | Не передан `X-Forwarded-Proto` | Шаг 3 |
| `mismatching_state`, `Correlation failed`, `checks.state` | Cookie не сохранилась | HTTPS, один адрес сайта |
| Ошибка сертификата | Свой центр сертификации | Python: `REQUESTS_CA_BUNDLE`; Node.js: `NODE_EXTRA_CA_CERTS`; PHP: `setCertPath`; .NET: сертификаты системы |
| `headers already sent` | Предупреждения PHP | `display_errors = 0` |

## Что дальше

- [OpenID Connect: общая инструкция](Единый-вход-OpenID-Connect.md)
- [REST API](Интеграция-по-REST-API.md)
- [Ошибки единого входа](Ошибки-единого-входа.md)
