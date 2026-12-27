# MikroTik: VPN OpenVPN

*Для кого: администратор MikroTik, которому нужен VPN с файлом настроек для разных систем.*

Сотрудник ставит программу OpenVPN, открывает файл `.ovpn` и вводит доменный пароль. Настройка займёт около 30 минут.

| | |
|---|---|
| Клиенты | OpenVPN 2.5 и новее |
| Что нужно | сертификат сервера на роутере |
| Способы подтверждения | телефон, Telegram, MAX; код — `пароль,123456` |

**Проверка:** RouterOS 7.25.3 и OpenVPN 2.6 на Linux, по TCP. По UDP, на Windows, macOS и телефонах не проверяли.

Роутер не показывает сотруднику отдельное окно для кода. Если это важно, посмотрите [встроенный VPN](Встроенный-VPN-шлюз.md): там оно есть.

Сначала пройдите [общую подготовку MikroTik](Подключение-MikroTik.md), шаги 1–3: там добавляют шлюз в панели, сервер RADIUS и пул адресов. На этой странице — только сервер OpenVPN и файл для сотрудников.

## Шаг 1. Подготовьте сертификат

Если сертификата нет, выпустите его на роутере:

```routeros
/certificate add name=vpn-ca common-name="VPN CA" key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate sign vpn-ca
/certificate add name=vpn.example.org common-name=vpn.example.org key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate sign vpn.example.org ca=vpn-ca
/certificate export-certificate vpn-ca file-name=vpn-ca
```

**Что увидите:** в **Files** появится `vpn-ca.crt`. Он понадобится в файле сотрудника. Закрытый ключ с роутера не выгружайте.

## Шаг 2. Включите сервер

```routeros
/interface ovpn-server server add name=ovpn port=1194 protocol=tcp mode=ip certificate=vpn.example.org default-profile=vpn auth=sha256 cipher=aes256-gcm user-auth-method=pap disabled=no
/ip firewall filter add chain=input protocol=tcp dst-port=1194 action=accept comment="OpenVPN" place-before=0
```

## Шаг 3. Соберите файл для сотрудников

Создайте `office.ovpn` и вставьте содержимое `vpn-ca.crt` между строками `<ca>`:

```text
client
dev tun
proto tcp
remote vpn.example.org 1194
remote-cert-tls server
auth-user-pass
auth-nocache
auth SHA256
cipher AES-256-GCM
data-ciphers AES-256-GCM
tls-version-max 1.2
hand-window 60
route 192.0.2.0 255.255.255.0
<ca>
-----BEGIN CERTIFICATE-----
…
-----END CERTIFICATE-----
</ca>
```

| Строка | Зачем |
|---|---|
| `hand-window 60` | время, чтобы ответить на телефоне |
| `tls-version-max 1.2` | без неё часть подключений OpenVPN 2.6 к RouterOS 7.25 обрывалась до проверки пароля |
| `auth-nocache` | программа не повторит одноразовый код при переподключении |
| `route` | сеть компании, которая доступна через VPN. Добавьте по строке на сеть |

Файл одинаковый для всех. Пароля в нём нет.

## Шаг 4. Подключитесь

1. Откройте файл в программе OpenVPN.
2. Введите доменный логин и пароль.
3. Нажмите **Подтвердить** на телефоне или сразу введите `пароль,123456`.

## Проверьте

| Что сделать | Что должно быть |
|---|---|
| Ввести верный пароль, нажать **Подтвердить** | VPN подключился |
| Нажать **Отклонить** | отказ, в истории «Отклонён сотрудником» |
| Ввести `пароль,123456` | VPN подключился сразу |
| Подтвердить на 35-й секунде | VPN подключился |
| Выполнить на роутере `/ppp active print` | в строке сотрудника есть буква `R`: вход через RADIUS |

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| `unknown cipher alg or key size` в журнале роутера | шифры не совпали | `cipher AES-256-GCM` в файле |
| Обрыв до вопроса о пароле | несовместимая версия TLS | `tls-version-max 1.2` |
| `TLS key negotiation failed to occur within 60 seconds` | не дошло до роутера или не успели подтвердить | проверьте порт TCP 1194 и `hand-window 60` |
| `VERIFY ERROR` | в файле не тот сертификат | вставьте `vpn-ca.crt` этого роутера |
| `AUTH_FAILED` | отказ | причина — в **Истории входов** |
| Подключился, но сети нет | нет маршрута или правила | добавьте `route` и разрешите трафик на роутере |

Остальные тексты: [Решение проблем входа в VPN](Решение-проблем-входа-в-VPN.md).

## Как отключить

```routeros
/interface ovpn-server server remove [find name=ovpn]
/ip firewall filter remove [find comment="OpenVPN"]
```

## Что дальше

- [Подключение MikroTik](Подключение-MikroTik.md#7-дайте-группам-разные-права) — права по группам
- [Как войти в VPN](Как-войти-в-VPN.md) — что разослать сотрудникам
- [Политики доступа](Политики-доступа.md) — кому, когда и откуда можно войти
- [Справочник: таймауты VPN](Справочник-таймауты-VPN.md)
