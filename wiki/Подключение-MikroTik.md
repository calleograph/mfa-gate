# Подключение MikroTik

*Для кого: сетевой администратор, который пускает сотрудников в сеть через VPN на MikroTik.*

MikroTik спрашивает MFA Gate по RADIUS, можно ли пустить сотрудника. MFA Gate проверяет доменный пароль, отправляет запрос на телефон и отвечает «да» или «нет». Заодно он сообщает, к какой группе относится сотрудник, и MikroTik сам открывает ему нужную часть сети.

Настройка занимает около получаса. Она проверена на RouterOS 7.25.3 с SSTP, L2TP и OpenVPN; какие клиенты испытаны и сколько они ждут, сказано [ниже](#сколько-ждёт-vpn-клиент).

## До начала

- MFA Gate установлен, [каталог подключён](Подключение-Active-Directory.md).
- У тестового сотрудника `ivanov` подключён телефон или приложение с кодами.
- Есть доступ к MikroTik через WinBox или SSH с правами администратора.
- UDP 1812 на сервере MFA Gate открыт для адреса MikroTik и закрыт для остальных.

В примерах MikroTik — `198.51.100.1`, сервер MFA Gate — `192.0.2.10`, адреса для VPN — `10.77.0.0/24`. Подставьте свои.

Сохраните конфигурацию роутера до первой команды: `/export file=before-mfa-gate`.

## 1. Добавьте MikroTik в MFA Gate

Откройте **Панель → Что защищаем → VPN-шлюзы → Добавить шлюз**.

| Поле | Что указать |
|---|---|
| **Название** | `MikroTik в офисе` |
| **Ресурс** | **Создать автоматически** |
| **Адрес шлюза** | `198.51.100.1` — адрес, с которого MikroTik обращается к серверу |
| **Кто проверяет доменный пароль** | **MFA Gate** |
| **Общий секрет** | оставьте пустым |

Нажмите **Создать** и сразу скопируйте **Общий секрет**: он показывается один раз.

## 2. Решите, сколько ждать ответа с телефона

MFA Gate ждёт сотрудника 45 с, а VPN-клиент может сдаться раньше. Windows 11 без настройки прерывает вход примерно через 21 с: сотрудник нажал **Подтвердить**, а VPN уже показал ошибку 718. Выберите одно:

- **Компьютеры под вашим управлением.** Оставьте 45 с и увеличьте ожидание в Windows, это одна команда из [шага 5](#5-настройте-компьютеры-с-windows).
- **Чужие и домашние компьютеры.** Сократите срок на сервере MFA Gate до 18 с. Настройка общая для всех шлюзов этого сервера:

  ```bash
  sudo sed -i 's|^MFA_GATE_PUSH_TIMEOUT=.*|MFA_GATE_PUSH_TIMEOUT=18|' /opt/mfa-gate/deploy/.env
  sudo mfagatectl start
  ```

Вход с кодом от этого срока не зависит: он занимает 1–3 с.

## 3. Подключите MikroTik к MFA Gate

Выполните в терминале MikroTik, подставив секрет из шага 1:

```routeros
/radius add service=ppp address=192.0.2.10 secret="СЕКРЕТ" timeout=60s
/ppp aaa set use-radius=yes accounting=no
/ip pool add name=vpn ranges=10.77.0.10-10.77.0.250
/ppp profile add name=vpn local-address=10.77.0.1 remote-address=vpn
```

RouterOS предупредит, что таймаут больше 3 с может прервать вход. При проверке VPN дождался ответа и через 40 с, поэтому оставьте 60 с. С коротким таймаутом сотрудник не успеет взять телефон.

Локальные пользователи из `/ppp secret` продолжат работать: MikroTik сначала ищет логин у себя и только потом спрашивает MFA Gate. Удалите оттуда сотрудников, которые должны входить со вторым фактором, иначе они войдут по одному паролю.

## 4. Включите VPN

Выберите один вариант. Во всех разрешён только способ **PAP**: MFA Gate должен получить сам пароль, чтобы проверить его в каталоге. До роутера пароль идёт внутри шифрованного туннеля.

### SSTP

Работает через один TCP-порт и встроен в Windows. Нужен сертификат, которому доверяет компьютер, на имя, по которому подключаются сотрудники, например `vpn.example.org`.

```routeros
/interface sstp-server server set enabled=yes port=443 certificate=vpn.example.org default-profile=vpn authentication=pap
/ip firewall filter add chain=input protocol=tcp dst-port=443 action=accept comment="SSTP" place-before=0
```

Если 443 занят, укажите другой порт, например `8443`. Тогда в Windows адрес сервера пишется с портом: `vpn.example.org:8443`.

### L2TP/IPsec

```routeros
/interface l2tp-server server set enabled=yes use-ipsec=required ipsec-secret="ОБЩИЙ-КЛЮЧ" default-profile=vpn authentication=pap
/ip firewall filter add chain=input protocol=udp dst-port=500,4500 action=accept comment="IPsec" place-before=0
/ip firewall filter add chain=input protocol=ipsec-esp action=accept comment="IPsec ESP" place-before=0
/ip firewall filter add chain=input protocol=udp dst-port=1701 ipsec-policy=in,ipsec action=accept comment="L2TP only in IPsec" place-before=0
```

Оставьте `use-ipsec=required`. Со значением `yes` роутер примет и незашифрованный L2TP, а пароль по PAP тогда уйдёт открытым текстом.

### OpenVPN

```routeros
/interface ovpn-server server add name=ovpn port=1194 protocol=tcp mode=ip certificate=vpn.example.org default-profile=vpn auth=sha256 cipher=aes256-gcm user-auth-method=pap disabled=no
/ip firewall filter add chain=input protocol=tcp dst-port=1194 action=accept comment="OpenVPN" place-before=0
```

В файле клиента нужны строки `auth-user-pass`, `auth SHA256`, `cipher AES-256-GCM`, `data-ciphers AES-256-GCM`, `tls-version-max 1.2` и `hand-window 60`. Без ограничения TLS 1.2 часть подключений OpenVPN 2.6 к RouterOS 7.25 обрывалась ещё до проверки пароля.

## 5. Настройте компьютеры с Windows

Команды выполняют в PowerShell от имени администратора. Их можно раздать групповой политикой как сценарий запуска.

Подключение SSTP:

```powershell
Add-VpnConnection -Name "Офис" -ServerAddress "vpn.example.org" -TunnelType Sstp -AuthenticationMethod Pap -EncryptionLevel Optional -AllUserConnection -Force
```

Для L2TP/IPsec замените `-TunnelType Sstp` на `-TunnelType L2tp -L2tpPsk "ОБЩИЙ-КЛЮЧ"`.

Windows предупредит, что при PAP не шифруются данные самого PPP. Это ожидаемо: трафик шифрует внешний туннель, TLS у SSTP и IPsec у L2TP.

Чтобы Windows дождалась ответа с телефона, увеличьте число попыток и перезапустите службу удалённого доступа. Открытые VPN-подключения при этом оборвутся:

```powershell
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\RasMan\PPP MaxConfigure 30
Restart-Service RasMan -Force
```

По умолчанию там `10`. Значение влияет на все подключения VPN и модема на этом компьютере: если сервер не отвечает, ошибка тоже появится позже.

Если сертификат SSTP выпустил ваш удостоверяющий центр, его корневой сертификат должен быть на компьютере в хранилище **Доверенные корневые центры сертификации** раздела **Локальный компьютер**.

## 6. Проверьте вход

Подключитесь как `ivanov`.

1. **Телефон.** Введите логин и пароль. На телефон придёт запрос с ресурсом `MikroTik в офисе`. Нажмите **Подтвердить** — VPN подключится.
2. **Код.** MikroTik не умеет показывать отдельное окно для кода. Введите в поле пароля пароль, запятую и код без пробелов: `пароль,123456`. VPN подключится сразу.
3. **Отказ.** Нажмите на телефоне **Отклонить**. VPN должен отказать, а в **Панель → История → Входы** появится причина «Отклонён на телефоне».

На роутере подключённого сотрудника показывает `/ppp active print`; буква `R` означает вход через RADIUS.

## 7. Дайте группам разные права

Бухгалтерии нужен один сервер, ИТ-отделу — вся сеть. Группа хранится в каталоге, а роутер открывает доступ сам, без списка сотрудников на MikroTik.

Откройте **Панель → Сотрудники → Группы → Создать группу**:

| Поле | Пример |
|---|---|
| **Название** | `Бухгалтерия` |
| **Группа каталога** | `VPN-Accounting` |
| **Передавать VPN-шлюзу** | `Mikrotik-Address-List=vpn-accounting`, затем Enter |

![Форма группы: название, группа каталога и атрибуты, которые получит VPN-шлюз](images/group-radius.png)

При входе сотрудника MikroTik занесёт его адрес в список `vpn-accounting`, а при отключении уберёт. Осталось написать правила для списка:

```routeros
/ip firewall filter add chain=forward src-address-list=vpn-accounting dst-address=192.0.2.50 action=accept comment="VPN accounting"
/ip firewall filter add chain=forward src-address=10.77.0.0/24 connection-state=new action=drop comment="VPN default drop"
```

Правило **закрыть остальное** должно стоять ниже разрешающих и выше общих правил, которые пропускают трафик. Проверьте порядок командой `/ip firewall filter print`, а список — `/ip firewall address-list print`.

Другие атрибуты: `Mikrotik-Group` выбирает профиль PPP, `Framed-Pool` — пул адресов, `Filter-Id` — цепочку правил с этим именем (для неё нужно правило `/ip firewall filter add chain=forward action=jump jump-target=ppp`).

## Сколько ждёт VPN-клиент

Измерено 25 декабря 2026 года на RouterOS 7.25.3. Подтверждение на телефоне отправлялось с задержкой.

| Клиент | С кодом | Подтверждение на телефоне | Когда сдаётся |
|---|---|---|---|
| Windows 11, SSTP | 0,6 с | через 5 и 18 с — вход | 22 с, ошибка 718 |
| Windows 11, L2TP/IPsec | 2–3 с | через 5 и 18 с — вход | 21 с, ошибка 718 |
| Windows 11 с `MaxConfigure=30` | — | SSTP через 28 и 40 с, L2TP/IPsec через 28 с — вход | за 40 с не сдалась |
| Linux, SSTP (`sstp-client`) | 0,6 с | от 3 до 40 с — вход | за 40 с не сдался |
| Linux, L2TP (`pppd`) | — | через 4 и 28 с — вход | около 30 с |
| Linux, OpenVPN 2.6 по TCP | — | от 2 до 40 с — вход | за 40 с не сдался |

Подтверждение отправляла программа, которая имитирует телефон. macOS, iOS и Android в роли VPN-клиентов не проверялись.

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| Телефон подтвердил, а Windows показала ошибку 718 | компьютер перестал ждать | [увеличьте ожидание](#5-настройте-компьютеры-с-windows) или срок ответа до 18 с; проверьте `timeout=60s` в `/radius` |
| Ошибка 720 при L2TP, хотя вход подтверждён | сбой службы удалённого доступа Windows; при проверке появлялась после переключения между SSTP и L2TP | в PowerShell от администратора `Restart-Service RasMan -Force` или перезагрузите компьютер |
| Ошибка 633 | предыдущее подключение ещё не закрылось | отключите VPN и повторите через несколько секунд |
| В журнале MikroTik `RADIUS server is not responding` | пакеты не доходят или секрет неверный | откройте UDP 1812, сверьте адрес в RADIUS-клиенте; событие «Неверный RADIUS-аутентификатор» в **Журнале** означает неверный секрет |
| «Поддерживается только PAP» | включён MS-CHAP или MS-CHAPv2 | оставьте на сервере VPN только `authentication=pap`, подключение Windows создайте командой из [шага 5](#5-настройте-компьютеры-с-windows) |
| Сотрудник вошёл без второго фактора | его логин есть в `/ppp secret` | удалите запись на MikroTik |
| Адрес не попал в список | сотрудника нет в группе или в имени атрибута опечатка | проверьте группы в карточке сотрудника; после правки группы нужно войти заново |
| `unknown cipher alg or key size` в журнале OpenVPN | шифры клиента и роутера не совпали | добавьте в файл клиента `cipher AES-256-GCM` |

Чтобы увидеть весь обмен, включите на время `/system logging add topics=radius,debug`. После разбора удалите правило: в журнал попадают логины и адреса.

## Как вернуть всё назад

```routeros
/ppp aaa set use-radius=no
/radius remove [find address=192.0.2.10]
```

После этого MikroTik пускает только пользователей из `/ppp secret`.

## Что дальше

- [Как сотруднику войти в VPN](Как-войти-в-VPN.md) — что разослать людям
- [Политики доступа](Политики-доступа.md) — кому вход запрещён или разрешён без второго фактора
- [Решение проблем входа в VPN](Решение-проблем-входа-в-VPN.md)
