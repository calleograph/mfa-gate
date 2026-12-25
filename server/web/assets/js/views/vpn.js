// Встроенный VPN-шлюз: состояние, профиль для сотрудников, сети и подключённые сейчас.
import { get, put } from '../api.js';
import { h, pageHead, panel, table, button, notice, empty, cellMain, timeEl, loadingRegion, formDialog, toast, statusBadge, secretBox } from '../ui.js';

const ANY = '0.0.0.0/0';
const FIELDS = [
  { name: 'networks', label: 'Сети, доступные через VPN', type: 'tags', mono: true, placeholder: '192.0.2.0/24', hint: 'Клиент получит маршруты только в них, остальное закрыто на шлюзе. 0.0.0.0/0 — весь трафик сотрудника через VPN.' },
  { name: 'dns', label: 'DNS-серверы компании', type: 'tags', mono: true, placeholder: '192.0.2.53', hint: 'Чтобы внутренние имена открывались через VPN.' },
  { name: 'domain', label: 'Домен поиска', placeholder: 'corp.example.org', hint: 'Необязательно: короткие имена дополняются этим доменом.' },
  { name: 'pool', label: 'Адреса подключённых', mono: true, required: true, hint: 'Свободная частная сеть IPv4, не совпадающая с сетями компании и с домашними сетями сотрудников.' },
  { name: 'session_hours', label: 'Сеанс без повторного входа, часов', type: 'number', required: true, hint: 'Сколько клиент переподключается после обрыва связи без пароля и второго фактора: от 1 до 168.' },
];

export async function vpnPage(ctx) {
  const { main, can, signal, reload } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const d = await get('/vpn', null, signal);
  const writable = can('resources:write');
  const edit = () => formDialog({
    title: 'Настройки VPN', subtitle: 'После сохранения шлюз перезапустится, подключённые сотрудники переподключатся сами за минуту.', fields: FIELDS, values: d.config,
    async onSubmit(v) {
      await put('/vpn', { ...v, session_hours: Number(v.session_hours) });
      toast('Настройки сохранены');
      reload();
    },
  });
  const head = pageHead({
    title: 'Встроенный VPN',
    desc: 'Сотрудник ставит программу, вводит рабочий логин и пароль и подтверждает вход телефоном. Кому разрешён VPN, задают правила входа для «VPN MFA Gate».',
    actions: d.enabled ? [button('Скачать профиль', { kind: 'secondary', iconName: 'download', href: '/api/v1/vpn/profile' }),
      writable ? button('Настроить', { kind: 'primary', iconName: 'pencil', onClick: edit }) : null] : [],
  });
  if (!d.enabled) {
    main.replaceChildren(head, h('div', { class: 'panel' }, empty({
      iconName: 'shield-check', title: 'Встроенный VPN выключен',
      text: 'Если VPN в компании ещё нет, включите свой: одна команда на сервере. Вместо vpn.example.org подставьте внешний адрес этого сервера.',
      action: secretBox('sudo mfagatectl vpn on vpn.example.org', 'Скопировать команду'),
    })));
    return;
  }
  const c = d.config;
  const row = (k, v, mono) => h('div', null, h('dt', { text: k }), h('dd', { class: mono ? 'mono break' : '', text: v }));
  main.replaceChildren(head, h('div', { class: 'stack' }, ...[
    d.running ? null : notice('error', 'Шлюз не отвечает. Проверьте на сервере: mfagatectl status и mfagatectl logs vpn'),
    c.networks.length ? null : notice('warning', 'Не заданы сети: сотрудники подключатся, но никуда не попадут. Нажмите «Настроить».'),
    panel({ title: 'Шлюз', actions: statusBadge(d.running ? 'ok' : 'error', d.running ? 'Работает' : 'Не отвечает'), body: h('div', { class: 'panel-body' }, h('dl', { class: 'facts' },
      row('Адрес для клиентов', `${d.host}:${d.port} (${d.proto.toUpperCase()})`, true),
      row('Доступные сети', c.networks.includes(ANY) ? 'весь трафик через VPN' : c.networks.join(', ') || 'не заданы', !c.networks.includes(ANY)),
      row('DNS', [c.dns.join(', '), c.domain].filter(Boolean).join(' · ') || 'не задан', true),
      row('Адреса подключённых', c.pool, true),
      row('Сеанс без повторного входа', `${c.session_hours} ч`))) }),
    panel({ title: 'Подключены сейчас', count: d.clients.length, body: d.clients.length ? table({
      caption: 'Подключённые к VPN сотрудники',
      columns: [
        { label: 'Сотрудник', primary: true, render: (x) => cellMain(x.login, x.address) },
        { label: 'Откуда', render: (x) => h('span', { class: 'mono', text: x.ip }) },
        { label: 'Подключён', render: (x) => timeEl(x.since) },
      ],
      rows: d.clients,
    }) : h('div', { class: 'panel-body' }, empty({ iconName: 'users', title: 'Сейчас никто не подключён', text: 'Чтобы разорвать соединение сотрудника, отключите его в разделе «Пользователи»: VPN закроется в течение 15 секунд.', compact: true })) }),
  ].filter(Boolean)));
}
