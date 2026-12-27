// Уведомления: почта, письма сотрудникам, сообщения администраторам, отправка журнала на syslog.
import { get, put, post } from '../api.js';
import {
  h, icon, pageHead, panel, button, busy, notice, statusBadge, table, cellMain, timeEl, loadingRegion, formDialog, modal, toast, toastError, fmtAgo, num, plural } from '../ui.js';
import { MESSENGER } from '../labels.js';

const CHANNEL = { email: 'Почта', ...MESSENGER, syslog: 'Syslog' };
const SECURITY = { starttls: 'STARTTLS', tls: 'TLS', none: 'без шифрования' };
const fact = (k, v) => h('div', null, h('dt', { text: k }), h('dd', null, v));
const state = (cfg) => (cfg.enabled ? statusBadge(cfg.error ? 'error' : 'ok', cfg.error ? 'Не отправляется' : 'Включено') : statusBadge('neutral', 'Выключено'));
const TRUST = [
  { name: 'verify_tls', type: 'switch', label: 'Проверять сертификат сервера', hint: 'Без проверки сервер может подменить посторонний. Выключайте только на время.' },
  { name: 'ca_cert', type: 'textarea', mono: true, rows: 4, label: 'Сертификат своего центра сертификации', placeholder: '-----BEGIN CERTIFICATE-----', hint: 'Нужен, если сертификат сервера выпустила сама компания.' },
];

export async function notificationsPage(ctx) {
  const { main, can, signal, reload } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const d = await get('/notifications', null, signal);
  const writable = can('system:write');
  const save = (path, body) => put(`/notifications/${path}`, body).then(() => { toast('Настройки сохранены'); reload(); });
  const actions = (...items) => (writable ? h('div', { class: 'btn-row' }, items) : null);

  // --------------------------------------------------------------- почта
  const m = d.mail;
  const editMail = () => formDialog({
    title: 'Почта', subtitle: 'Через какой сервер MFA Gate отправляет письма. Эти данные есть у администратора почты.', values: m,
    fields: [
      { name: 'enabled', type: 'switch', label: 'Отправлять письма', default: true },
      { name: 'host', label: 'Сервер', mono: true, half: true, placeholder: 'mail.example.org' },
      { name: 'sender', label: 'Адрес отправителя', type: 'email', half: true, placeholder: 'mfa@example.org' },
      { name: 'security', type: 'choices', label: 'Шифрование', options: [
        { value: 'starttls', label: 'STARTTLS', icon: 'lock', hint: 'Обычно порт 587.' }, { value: 'tls', label: 'TLS', icon: 'lock', hint: 'Обычно порт 465.' },
        { value: 'none', label: 'Без шифрования', icon: 'lock-open', risk: true, hint: 'Порт 25. Письма и пароль видны в сети.' }] },
      { name: 'port', label: 'Порт', type: 'number', min: 1, max: 65535, required: true, half: true },
      { name: 'sender_name', label: 'Имя отправителя', half: true, placeholder: 'MFA Gate' },
      { name: 'login', label: 'Логин', mono: true, half: true, hint: 'Пусто — сервер принимает письма без входа.' },
      { name: 'password', label: 'Пароль', type: 'password', autocomplete: 'new-password', trim: false, half: true, hint: m.has_password ? 'Сохранён. Введите, если меняете его или сервер.' : 'Хранится зашифрованным и больше нигде не показывается.' },
      { type: 'more', label: 'Дополнительно' }, ...TRUST,
    ],
    onReady: (f) => {
      if (!m.host) f.controls.enabled.checked = true;
      const usual = { starttls: '587', tls: '465', none: '25' };
      f.controls.security.addEventListener('change', () => {
        if (Object.values(usual).includes(f.controls.port.value)) f.controls.port.value = usual[f.controls.security.getValue()];
      });
    },
    onSubmit: (v) => save('mail', { ...v, password: v.password || null }),
  });
  const testMail = () => formDialog({
    title: 'Проверочное письмо', submitLabel: 'Отправить', size: 'sm',
    fields: [{ name: 'to', label: 'Кому', type: 'email', required: true, default: d.admins.find((a) => a.login === ctx.me.login)?.email || '', hint: 'Ответ почтового сервера появится здесь же, обычно за несколько секунд.' }],
    async onSubmit(v, f) {
      const r = await post('/notifications/test/mail', v);
      if (!r.ok) { f.setErrors([{ field: 'to', message: r.items[0].error }]); return false; }
      toast(`Почтовый сервер принял письмо для ${v.to}. Если его нет во входящих, проверьте папку «Спам».`, 'ok', 8000);
      reload();
    },
  });
  const mail = panel({ title: 'Почта', cls: 'messenger', actions: state(m), body: h('div', { class: 'panel-body stack-s' },
    m.error ? notice('error', m.error) : null,
    m.host ? h('dl', { class: 'facts' }, fact('Сервер', `${m.host}:${m.port}`), fact('Шифрование', SECURITY[m.security]), fact('Отправитель', m.sender || '—'), fact('Вход на сервер', m.login || 'без входа'))
      : h('p', { class: 'muted', text: 'Нужна, чтобы приглашать сотрудников и предупреждать о важных событиях. Подойдёт почтовый сервер компании или любой ящик, который разрешает отправку программам.' }),
    m.enabled && m.security === 'none' && m.login ? notice('warning', 'Пароль почты идёт по сети без шифрования.') : null,
    actions(button('Настроить', { kind: m.enabled ? 'secondary' : 'primary', iconName: 'pencil', onClick: editMail }), m.enabled ? button('Отправить проверочное письмо', { iconName: 'send', onClick: testMail }) : null)) });

  // --------------------------------------------------------------- письма сотрудникам
  const g = d.messages;
  const editMessages = () => {
    let f;
    const show = async (btn) => busy(btn, async () => {
      f.clearErrors();
      try {
        const v = f.values();
        const r = await post('/notifications/preview', { subject: v.subject, body: v.body });
        modal({ title: r.subject, subtitle: 'Так письмо увидит сотрудник Иван Петров', body: h('div', { class: 'letter', text: r.text }) });
      } catch (err) { if (err.fields?.length) f.setErrors(err.fields); else toastError(err); }
    });
    const preview = button('Посмотреть письмо', { iconName: 'eye', onClick: () => show(preview) });
    const standard = button('Вернуть стандартный текст', { kind: 'ghost', onClick: () => { f.controls.subject.value = g.default_subject; f.controls.body.value = g.default_body; } });
    formDialog({
      title: 'Письма сотрудникам', size: 'lg', values: g,
      fields: [
        { name: 'auto_invite', type: 'switch', label: 'Приглашать новых сотрудников', hint: 'Письмо уходит само, когда сотрудник появился в MFA Gate, а второго фактора у него ещё нет.' },
        { name: 'security', type: 'switch', label: 'Предупреждать о событиях с учётной записью', hint: 'Подключён новый способ входа, использован запасной код, сотрудник отклонил вход, сменён пароль.' },
        { type: 'section', label: 'Текст приглашения', hint: `Вместо слов в скобках подставятся данные: ${Object.entries(g.placeholders).map(([k, v]) => `{${k}} — ${v}`).join(', ')}.` },
        { name: 'subject', label: 'Тема', required: true },
        { name: 'body', type: 'textarea', rows: 14, label: 'Текст', required: true },
        { type: 'node', node: h('div', { class: 'btn-row' }, preview, standard) },
      ],
      onReady: (form) => { f = form; },
      onSubmit: (v) => save('messages', v),
    });
  };
  const yes = (v, on = 'да', off = 'нет') => (v ? on : off);
  const staff = panel({ title: 'Письма сотрудникам', cls: 'messenger', body: h('div', { class: 'panel-body stack-s' },
    !m.enabled && (g.auto_invite || g.security) ? notice('warning', 'Письма не уходят: почта выключена.') : null,
    h('dl', { class: 'facts' }, fact('Приглашать новых сотрудников', yes(g.auto_invite)), fact('Предупреждать о событиях', yes(g.security)),
      fact('Текст приглашения', yes(g.subject !== g.default_subject || g.body !== g.default_body, 'свой', 'стандартный'))),
    h('p', { class: 'hint' }, 'Пригласить вручную — в разделе ', h('a', { href: '#/users', text: '«Пользователи»' }), ': одного, выбранных или всех без второго фактора.'),
    actions(button('Настроить', { iconName: 'pencil', onClick: editMessages }))) });

  // --------------------------------------------------------------- администраторам
  const a = d.alerts;
  const reach = (x) => [x.email, ...x.messengers.map((k) => MESSENGER[k])].filter(Boolean).join(', ') || 'нет ни почты, ни мессенджера';
  const editAlerts = () => formDialog({
    title: 'Сообщения администраторам', size: 'lg', values: { ...a, enabled: a.enabled },
    fields: [
      { name: 'enabled', type: 'switch', label: 'Сообщать о важных событиях' },
      { name: 'events', type: 'checks', oneCol: true, label: 'О чём', options: Object.entries(a.event_titles).map(([value, label]) => ({ value, label })) },
      { name: 'channels', type: 'checks', label: 'Куда', options: [{ value: 'email', label: 'Почта', hint: m.enabled ? '' : 'Почта сейчас выключена' },
        ...Object.entries(MESSENGER).map(([value, label]) => ({ value, label, hint: d.bots.includes(value) ? 'Тем, кто привязал его в личном кабинете' : 'Бот не подключён' }))] },
      { name: 'recipients', type: 'checks', label: 'Кому', options: d.admins.map((x) => ({ value: x.id, label: x.name || x.login, hint: reach(x) })) },
      { type: 'node', node: h('p', { class: 'hint', text: 'Никого не отметили — сообщения получат все администраторы, в том числе будущие.' }) },
      { name: 'emails', type: 'tags', label: 'Ещё адреса', placeholder: 'security@example.org', hint: 'Например, общий ящик дежурных. Введите адрес и нажмите Enter.' },
      { name: 'minutes', type: 'number', min: 1, max: 1440, required: true, half: true, label: 'Объединять повторы, минут', hint: 'Об одном и том же — не чаще. Остальное придёт одним сообщением.' },
    ],
    onSubmit: (v) => save('alerts', v),
  });
  const testAlerts = (btn) => busy(btn, async () => {
    try {
      const r = await post('/notifications/test/alerts');
      modal({ title: 'Проверка отправки', body: h('ul', { class: 'notes' }, r.items.map((x) => h('li', null, icon(x.ok ? 'circle-check' : 'circle-x'),
        h('span', { text: `${CHANNEL[x.channel]}, ${x.to}: ${x.ok ? 'отправлено' : x.error}` })))), onClose: reload });
    } catch (err) { toastError(err); }
  });
  const testAlertsBtn = button('Проверить', { iconName: 'send', onClick: () => testAlerts(testAlertsBtn) });
  const alerts = panel({ title: 'Сообщения администраторам', cls: 'messenger', actions: state(a), body: h('div', { class: 'panel-body stack-s' },
    a.enabled && !a.targets ? notice('warning', 'Сообщения никто не получит: у выбранных администраторов нет почты и мессенджеров или почта выключена.') : null,
    a.enabled ? h('dl', { class: 'facts' },
      fact('События', `${a.events.length} из ${Object.keys(a.event_titles).length}`),
      fact('Получатели', a.recipients.length ? `выбрано: ${num(a.recipients.length)}` : 'все администраторы'),
      fact('Адресов и чатов', num(a.targets)), fact('Об одном и том же', `не чаще раза в ${num(a.minutes)} ${plural(a.minutes, ['минуту', 'минуты', 'минут'])}`))
      : h('p', { class: 'muted', text: 'Блокировка учётной записи, череда отклонённых запросов, вход в панель, аварийный код, изменение правил, сбой домена или службы — письмом, в Telegram или MAX.' }),
    actions(button('Настроить', { iconName: 'pencil', onClick: editAlerts }), a.enabled && a.targets ? testAlertsBtn : null)) });

  // --------------------------------------------------------------- syslog
  const s = d.syslog;
  const editSyslog = () => formDialog({
    title: 'Журнал на syslog', subtitle: 'События безопасности и история входов уходят на сервер, где компания собирает журналы.', values: s,
    fields: [
      { name: 'enabled', type: 'switch', label: 'Отправлять журнал', hint: 'Уйдут события, которые произойдут после включения.' },
      { name: 'transport', type: 'choices', label: 'Как передавать', options: [
        { value: 'tls', label: 'TLS', icon: 'lock', hint: 'Зашифровано и с подтверждением. Обычно порт 6514.' },
        { value: 'tcp', label: 'TCP', icon: 'network', hint: 'С подтверждением, но без шифрования.' },
        { value: 'udp', label: 'UDP', icon: 'network', hint: 'Без подтверждения: часть событий может потеряться. Обычно порт 514.' }] },
      { name: 'host', label: 'Сервер', mono: true, half: true, placeholder: 'log.example.org' },
      { name: 'port', label: 'Порт', type: 'number', min: 1, max: 65535, required: true, half: true },
      { name: 'format', type: 'select', label: 'Формат события', options: [{ value: 'json', label: 'JSON' }, { value: 'cef', label: 'CEF' }], hint: 'Какой понимает ваш сборщик журналов. Конверт — RFC 5424.' },
      { type: 'more', label: 'Дополнительно (для TLS)' }, ...TRUST,
    ],
    onReady: (f) => {
      if (!s.host) f.controls.enabled.checked = true;
      f.controls.transport.addEventListener('change', () => {
        if (['514', '6514'].includes(f.controls.port.value)) f.controls.port.value = f.controls.transport.getValue() === 'tls' ? '6514' : '514';
      });
    },
    onSubmit: (v) => save('syslog', v),
  });
  const testSyslogBtn = button('Отправить проверочное сообщение', { iconName: 'send', onClick: () => busy(testSyslogBtn, async () => {
    try {
      const r = await post('/notifications/test/syslog');
      if (r.ok) toast(s.transport === 'udp' ? 'Сообщение отправлено. UDP не подтверждает доставку: проверьте на сервере журналов.' : 'Сервер журналов принял сообщение');
      else toast(r.items[0].error, 'error');
    } catch (err) { toastError(err); }
  }) });
  const syslog = panel({ title: 'Журнал на syslog', cls: 'messenger', actions: state(s), body: h('div', { class: 'panel-body stack-s' },
    s.error ? notice('error', `${s.error}. События не теряются: их досылка начнётся, когда сервер ответит.`) : null,
    s.enabled ? h('dl', { class: 'facts' }, fact('Сервер', `${s.host}:${s.port}`), fact('Передача', s.transport.toUpperCase()), fact('Формат', s.format.toUpperCase()), fact('Ещё не отправлено', num(s.waiting)))
      : h('p', { class: 'muted', text: 'Если в компании есть система сбора журналов, MFA Gate будет передавать ей действия администраторов и входы сотрудников. Пароли, коды и секреты в журнал не попадают.' }),
    actions(button('Настроить', { iconName: 'pencil', onClick: editSyslog }), s.enabled ? testSyslogBtn : null)) });

  // --------------------------------------------------------------- последние отправки
  const STATUS = { sent: ['ok', 'Отправлено'], failed: ['error', 'Не отправлено'], queued: ['pending', 'В очереди'] };
  const recent = d.recent.length ? h('div', { class: 'c-12' }, panel({ title: 'Последние сообщения', actions: d.queued ? statusBadge('pending', `В очереди: ${num(d.queued)}`) : null, body: table({
    caption: 'Последние сообщения',
    columns: [
      { label: 'Кому', primary: true, render: (x) => cellMain(x.to, x.subject) },
      { label: 'Канал', opt: true, render: (x) => CHANNEL[x.channel] },
      { label: 'Состояние', render: (x) => h('div', { class: 'cell-main' }, statusBadge(...STATUS[x.status]), x.error ? h('span', { class: 't2', text: x.error }) : null,
        x.status === 'queued' && x.error ? h('span', { class: 't2', text: `повтор ${fmtAgo(x.next_at)}` }) : null) },
      { label: 'Когда', render: (x) => timeEl(x.created_at) },
    ],
    rows: d.recent,
  }) })) : null;

  main.replaceChildren(
    pageHead({ title: 'Уведомления', desc: 'Письма сотрудникам, сообщения администраторам и передача журнала. Входы от этого не зависят: если почта не работает, сотрудники входят как обычно.' }),
    h('div', { class: 'grid stretch' }, ...[mail, staff, alerts, syslog].map((x) => h('div', { class: 'c-6' }, x)), recent));
}
