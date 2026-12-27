# MikroTik: VPN IKEv2

*Для кого: администратор MikroTik, который использует или хочет IKEv2 с доменным паролем.*

IKEv2 встроен в Windows, macOS и телефоны, быстро переподключается при смене сети. Но пароль в нём передаётся по EAP, поэтому сам MFA Gate проверить его не может: нужен ещё один RADIUS-сервер, например NPS.

| | |
|---|---|
| Что нужно | RouterOS 7.15 или новее, сертификат сервера, NPS или другой RADIUS-сервер с EAP-MSCHAPv2 |
| Способы подтверждения | телефон, Telegram, MAX |
| Код | ввести негде: сотруднику нужен телефон или мессенджер |

**Проверка:** по документации производителя; на настоящем устройстве не проверяли. Команды составлены по документации RouterOS.

## Подойдёт ли вам IKEv2

| У вас | Что выбрать |
|---|---|
| Нет NPS или другого RADIUS-сервера | [SSTP](VPN-MikroTik-SSTP.md) или [L2TP/IPsec](VPN-MikroTik-L2TP.md) |
| Есть сотрудники только с кодами | то же |
| NPS есть, у всех подключён телефон | IKEv2, эта страница |

## Как это работает

```mermaid
flowchart LR
    A["Компьютер сотрудника"] -->|IKEv2, EAP| B["MikroTik"]
    B -->|RADIUS| C["MFA Gate"]
    C -->|тот же запрос| N["NPS"]
    C -->|запрос| E["Телефон"]
```

## Шаг 1. Подготовьте NPS и MFA Gate

1. Добавьте MFA Gate клиентом в NPS.
2. Добавьте MikroTik в панели MFA Gate: плитка **MikroTik**, **Кто проверяет доменный пароль** — **Другой RADIUS-сервер**.

   ![Форма шлюза с другим RADIUS-сервером](images/vpn-form-upstream.png)

Подробно, с полями и портами: [Проверка пароля на другом RADIUS-сервере](Проверка-пароля-на-другом-RADIUS-сервере.md).

Один адрес роутера — один шлюз в панели. Если с этого же MikroTik уже работает SSTP или L2TP с PAP, они тоже пойдут через NPS. В его политике тогда разрешите и PAP.

## Шаг 2. Подготовьте сертификат

Сертификат роутера выпускают на имя `vpn.example.org`, с назначением `tls-server`. Компьютеры должны доверять его издателю. Команды выпуска: [MikroTik: OpenVPN, шаг 1](VPN-MikroTik-OpenVPN.md#шаг-1-подготовьте-сертификат). Для Windows добавьте в сертификат имя ещё и в `subject-alt-name=DNS:vpn.example.org`.

## Шаг 3. Настройте MikroTik

```routeros
/radius add service=ipsec address=192.0.2.10 secret="СЕКРЕТ" timeout=60s
/ip pool add name=ike2 ranges=10.77.1.10-10.77.1.250
/ip ipsec mode-config add name=ike2 address-pool=ike2 address-prefix-length=32 split-include=192.0.2.0/24
/ip ipsec policy group add name=ike2
/ip ipsec policy add group=ike2 template=yes src-address=0.0.0.0/0 dst-address=10.77.1.0/24
/ip ipsec profile add name=ike2 hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=modp2048
/ip ipsec proposal add name=ike2 auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=none
/ip ipsec policy set [find group=ike2] proposal=ike2
/ip ipsec peer add name=ike2 exchange-mode=ike2 passive=yes profile=ike2
/ip ipsec identity add peer=ike2 auth-method=eap-radius certificate=vpn.example.org generate-policy=port-strict mode-config=ike2 policy-template-group=ike2
/ip firewall filter add chain=input protocol=udp dst-port=500,4500 action=accept comment="IKEv2" place-before=0
```

Обратите внимание: `service=ipsec`. Запись `service=ppp` из других инструкций для IKEv2 не действует.

Если на роутере уже есть подключения IPsec между площадками, выполните команды сначала на запасном роутере: пассивный узел без адреса может перехватить чужие соединения.

## Шаг 4. Настройте компьютер с Windows

```powershell
Add-VpnConnection -Name "Офис IKEv2" -ServerAddress "vpn.example.org" -TunnelType IKEv2 -AuthenticationMethod Eap -EncryptionLevel Required -AllUserConnection -Force
Set-VpnConnectionIPsecConfiguration -ConnectionName "Офис IKEv2" -AuthenticationTransformConstants SHA256128 -CipherTransformConstants AES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None -AllUserConnection -Force
```

Способ внутри EAP — **Защищённый пароль (EAP-MSCHAP v2)**.

Сколько Windows ждёт ответа при IKEv2, мы не измеряли. Проверьте на одном компьютере. Если сдаётся раньше, чем сотрудник успевает подтвердить, [сократите срок ответа](Справочник-таймауты-VPN.md#как-сократить-ожидание-ответа).

## Шаг 5. Проверьте

| Что сделать | Что должно быть |
|---|---|
| Верный пароль, **Подтвердить** | VPN подключился, `/ip ipsec active-peers print` показывает сотрудника |
| **Отклонить** | отказ |
| Неверный пароль | отказ, телефон молчит |
| Сотрудник только с кодом | отказ «Нужен код…» в истории |

## Если не получается

| Что видно | Почему | Что сделать |
|---|---|---|
| Телефон молчит, **Последний запрос** пустой | MikroTik не спросил MFA Gate | `/radius print`: нужна запись с `service=ipsec` |
| «Нет имени или пароля» | в панели выбран **MFA Gate**, а пришёл EAP | выберите **Другой RADIUS-сервер** |
| «RADIUS-сервер, который проверяет пароль, не ответил.» | NPS не принял запрос | секрет и клиент `MFA Gate` в NPS |
| Ошибка 13801 в Windows | сертификат не подходит | имя, назначение `tls-server` и доверие к издателю |
| Ошибка 13868 | не совпали настройки шифрования | сравните шаги 3 и 4 |

Остальные тексты: [Решение проблем входа в VPN](Решение-проблем-входа-в-VPN.md).

## Как отключить

```routeros
/ip ipsec identity remove [find peer=ike2]
/ip ipsec peer remove [find name=ike2]
/radius remove [find service=ipsec address=192.0.2.10]
/ip firewall filter remove [find comment="IKEv2"]
```

## Что дальше

- [Проверка пароля на другом RADIUS-сервере](Проверка-пароля-на-другом-RADIUS-сервере.md)
- [Подключение MikroTik](Подключение-MikroTik.md) — остальные виды VPN
- [Как войти в VPN](Как-войти-в-VPN.md) — что разослать сотрудникам
- [Политики доступа](Политики-доступа.md) — кому, когда и откуда можно войти
