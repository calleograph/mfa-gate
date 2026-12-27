# MikroTik: VPN L2TP/IPsec

*Для кого: администратор MikroTik, которому нужен VPN без своего сертификата.*

L2TP/IPsec встроен в Windows и многие телефоны. Вместо сертификата — общий ключ. Настройка займёт около 20 минут.

| | |
|---|---|
| Клиенты | Windows; Linux с `strongSwan` и `xl2tpd` |
| Что нужно | общий ключ IPsec, внешний адрес роутера |
| Способы подтверждения | телефон, Telegram, MAX; код — `пароль,123456` |

**Проверка:** RouterOS 7.25.3 с Windows 11 и Linux. С macOS, iOS и Android не проверяли.

Сначала пройдите [общую подготовку MikroTik](Подключение-MikroTik.md), шаги 1–3: там добавляют шлюз в панели, сервер RADIUS и пул адресов. На этой странице — только сервер L2TP и компьютеры.

## Шаг 1. Придумайте общий ключ

Он одинаковый у всех сотрудников. Возьмите не короче 20 знаков и храните в менеджере паролей:

```bash
openssl rand -base64 24
```

## Шаг 2. Включите сервер

```routeros
/interface l2tp-server server set enabled=yes use-ipsec=required ipsec-secret="ОБЩИЙ-КЛЮЧ" default-profile=vpn authentication=pap
/ip firewall filter add chain=input protocol=udp dst-port=500,4500 action=accept comment="IPsec" place-before=0
/ip firewall filter add chain=input protocol=ipsec-esp action=accept comment="IPsec ESP" place-before=0
/ip firewall filter add chain=input protocol=udp dst-port=1701 ipsec-policy=in,ipsec action=accept comment="L2TP only in IPsec" place-before=0
```

Обязательно `use-ipsec=required`. Со значением `yes` роутер примет и незашифрованный L2TP, и пароль уйдёт открытым.

Если роутер сам стоит за другим роутером, пробросьте на него UDP 500 и 4500.

## Шаг 3. Настройте компьютер с Windows

В PowerShell от имени администратора:

```powershell
Add-VpnConnection -Name "Офис" -ServerAddress "vpn.example.org" -TunnelType L2tp -L2tpPsk "ОБЩИЙ-КЛЮЧ" -AuthenticationMethod Pap -EncryptionLevel Optional -AllUserConnection -Force
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\RasMan\PPP MaxConfigure 30
Restart-Service RasMan -Force
```

- Первая команда создаёт подключение «Офис» для всех пользователей компьютера.
- Вторая увеличивает ожидание. Без неё Windows сдаётся примерно через 21 с, и подтверждать поздно.
- Третья перезапускает службу. Открытые VPN на этом компьютере оборвутся.

Windows предупредит, что при PAP данные не шифруются. Это нормально: всё соединение шифрует IPsec.

Для многих компьютеров раздайте команды групповой политикой как сценарий запуска. Чужие компьютеры настроить нельзя — [сократите срок ответа](Справочник-таймауты-VPN.md#как-сократить-ожидание-ответа) до 18 с.

Если роутер или сервер VPN стоит за NAT, Windows по умолчанию не подключится (ошибка 809). Разрешите это и перезагрузите компьютер:

```powershell
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent AssumeUDPEncapsulationContextOnSendRule 2
```

## Шаг 4. Подключитесь

1. Откройте **Параметры → Сеть и Интернет → VPN → Офис → Подключиться**.
2. Введите доменный логин и пароль.
3. Нажмите **Подтвердить** на телефоне.

Нет телефона — введите в поле пароля `пароль,123456`.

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
| Ошибка 718 | Windows перестала ждать | шаг 3, вторая и третья команды |
| Ошибка 720, хотя вход подтверждён | сбой службы удалённого доступа Windows. При проверке появлялась после переключения между SSTP и L2TP | `Restart-Service RasMan -Force` от администратора или перезагрузка |
| Ошибка 789 | не совпал общий ключ или закрыт порт | сверьте ключ, откройте UDP 500 и 4500 |
| Ошибка 809 | роутер за NAT или порты закрыты | команда из шага 3 и проброс портов |
| Ошибка 633 | прошлое подключение ещё закрывается | повторите через несколько секунд |
| «Поддерживается только PAP» | другой способ входа | `authentication=pap` и подключение из шага 3 |

Остальные тексты: [Решение проблем входа в VPN](Решение-проблем-входа-в-VPN.md).

## Как отключить

```routeros
/interface l2tp-server server set enabled=no
/ip firewall filter remove [find comment~"IPsec"]
```

Вторая команда удалит все правила, в комментарии которых есть `IPsec`. Сначала посмотрите их: `/ip firewall filter print where comment~"IPsec"`.

## Что дальше

- [Подключение MikroTik](Подключение-MikroTik.md#7-дайте-группам-разные-права) — права по группам
- [Как войти в VPN](Как-войти-в-VPN.md) — что разослать сотрудникам
- [Политики доступа](Политики-доступа.md) — кому, когда и откуда можно войти
- [Справочник: таймауты VPN](Справочник-таймауты-VPN.md)
