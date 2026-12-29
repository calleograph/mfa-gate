// Правила входа, история входов, проблемы входа, журнал, диагностика.
import { get, put } from '../api.js';
import {
  h, icon, pageHead, panel, button, busy, statusBadge, statusIcon, chip, risk, table, cellMain, timeEl, empty, errorState, loadingRegion,
  pager, segmented, notice, num, fmtDate, plural, fill, formDialog, toast, toastError } from '../ui.js';
import { crudPage } from './crud.js';
import { skipButton } from './users.js';
import { WEEKDAYS, REQUEST_STATUS, CHANNEL, METHOD, REASONS, POLICY_ACTION, SEVERITY, DIAG, AUDIT_EVENT, AUDIT_GROUPS } from '../labels.js';

// ------------------------------------------------------------------ политики
// «пн–пт, 09:00–18:00 · из 2 сетей» — одной строкой под названием правила
export function conditionText(p) {
  const days = p.weekdays.map((d) => WEEKDAYS[d - 1]).join(', ');
  const hours = p.time_from ? `${p.time_from}–${p.time_to}` : '';
  const nets = p.networks.length > 2 ? `сетей: ${p.networks.length}` : p.networks.length ? `из ${p.networks.join(', ')}` : '';
  const devices = p.devices?.length > 2 ? `устройств: ${p.devices.length}` : p.devices?.length ? `с ${p.devices.join(', ')}` : '';
  return [[days, hours].filter(Boolean).join(' '), nets, devices, p.action === 'mfa' && p.require_both ? 'код и телефон' : '', p.action === 'mfa' && p.remember_hours && !p.require_both ? `не спрашивать повторно ${p.remember_hours} ч` : ''].filter(Boolean).join(' · ');
}

async function timezoneDialog(ctx) {
  let o;
  try { o = await get('/organization'); } catch (err) { toastError(err); return; }
  const mine = Intl.DateTimeFormat().resolvedOptions().timeZone;
  formDialog({
    title: 'Часовой пояс', subtitle: `Сейчас ${o.now.slice(11, 16)} — по этим часам действуют правила с днями и временем и считаются даты в журналах.`,
    fields: [{ name: 'timezone', type: 'select', label: 'Часовой пояс организации', options: o.timezones.map((z) => ({ value: z, label: z.replaceAll('_', ' ') })),
      hint: mine && mine !== o.timezone ? `На этом компьютере — ${mine}.` : 'Совпадает с поясом этого компьютера.' }],
    values: { timezone: o.timezone },
    async onSubmit(v) { await put('/organization', v); toast('Часовой пояс сохранён'); ctx.reload(); },
  });
}

async function numberDialog(ctx) {
  let o;
  try { o = await get('/organization'); } catch (err) { toastError(err); return; }
  formDialog({
    title: 'Сверка числа', subtitle: 'Экран входа показывает двузначное число, а телефон просит его ввести. Чужой запрос так случайно не подтвердить.',
    fields: [
      { name: 'number_match', type: 'switch', label: 'Спрашивать число на телефоне', hint: 'Действует сразу для всех входов через приложение MFA Gate. Три неверных числа — запрос закрывается.' },
      { name: 'hide_login', type: 'switch', label: 'Не писать логин в Telegram, MAX, eXpress и приложении', hint: 'Запрос покажет, куда и откуда входят, но не учётную запись.' },
      { type: 'node', node: h('div', { class: 'stack-s' },
        o.old_phones ? notice('warning', `Телефонов со старым приложением: ${num(o.old_phones)}. Если у сотрудника все телефоны такие, он подтверждает вход по-старому, без числа. Обновите приложение — сверка включится сама. Такие телефоны отмечены в разделе «Сотрудники → Телефоны».`)
          : notice('ok', 'Все привязанные телефоны умеют спрашивать число.'),
        h('p', { class: 'hint', text: 'Число показывают: личный кабинет, панель, сайты, рабочие столы в браузере, вход на серверы Linux и Windows (mfa-gate-login), приложения через API и VPN-шлюзы с включённым «Спрашивать способ подтверждения».' }),
        h('p', { class: 'hint', text: 'Без числа, как раньше: остальные VPN-шлюзы, встроенный VPN, Telegram и MAX. Там экран не умеет его показать.' })) },
    ],
    values: { number_match: o.number_match, hide_login: o.hide_login },
    async onSubmit(v) { await put('/organization', v); toast('Настройки подтверждения сохранены'); ctx.reload(); },
  });
}

async function powDialog(ctx) {
  let o;
  try { o = await get('/organization'); } catch (err) { toastError(err); return; }
  formDialog({
    title: 'Защита входа от ботов', subtitle: 'Вход, сброс пароля и вход в кабинет без участия человека.',
    fields: [
      { name: 'login_pow', type: 'switch', label: 'Просить задачу в браузере после неудач', hint: 'После 5 неверных входов под одним логином или 20 с одного адреса за 15 минут браузер сотрудника решает короткую задачу (несколько секунд). Бот без задачи не входит. Работает только по HTTPS: на HTTP браузер задачу не решит, и вход будет закрыт. Существующие блокировки не меняются.' },
    ],
    values: { login_pow: o.login_pow },
    async onSubmit(v) { await put('/organization', v); toast('Защита входа сохранена'); ctx.reload(); },
  });
}

export function policiesPage(ctx) {
  return crudPage(ctx, {
    area: 'policies', endpoint: '/policies', title: 'Правила входа',
    desc: 'Кому, куда и как можно входить. Правила проверяются по порядку номеров, действует первое подходящее. Если ни одно не подошло, нужно подтверждение входа.',
    createLabel: 'Добавить правило', createTitle: 'Новое правило', createdText: 'Правило добавлено', formSize: 'lg',
    name: (p) => p.name,
    headActions: (c) => (c.can('policies:write') ? [button('Сверка числа', { iconName: 'smartphone', onClick: () => numberDialog(c) }), button('Защита входа', { iconName: 'shield', onClick: () => powDialog(c) }), button('Часовой пояс', { iconName: 'clock', onClick: () => timezoneDialog(c) })] : []),
    extras: async (c) => {
      const [res, org] = await Promise.all([c.can('resources:read') ? get('/resources') : { items: [] }, get('/organization')]);
      return { resources: res.items, zone: org.timezone };
    },
    toForm: (p) => ({ ...p, weekdays: p.weekdays.map(String) }),
    empty: { iconName: 'shield', title: 'Правил пока нет — и это нормально', text: 'Сейчас подтверждать вход нужно всем. Правила нужны только для исключений: запретить вход группе, ограничить способы, пропускать служебные записи по паролю.' },
    columns: ({ resources }) => [
      { label: '№', cls: 'num', render: (p) => h('span', { class: 'td-mono', text: String(p.priority) }) },
      { label: 'Правило', primary: true, render: (p) => h('div', { class: 'cell-main' }, h('span', { class: 't1', text: p.name }), conditionText(p) ? h('span', { class: 't2', text: conditionText(p) }) : null, p.enabled ? null : h('span', { class: 't2', text: 'выключено — не применяется' })) },
      { label: 'Кому', render: (p) => h('div', { class: 'cell-main' },
        h('span', { text: p.resource_ids.length ? p.resource_ids.map((id) => resources.find((r) => r.id === id)?.name || 'ресурс').join(', ') : 'Все ресурсы' }),
        h('span', { class: 't2', text: [p.groups.length ? `группы: ${p.groups.join(', ')}` : 'все пользователи', p.exclude_groups.length ? `кроме: ${p.exclude_groups.join(', ')}` : ''].filter(Boolean).join('; ') })) },
      { label: 'Действие', render: (p) => { const [s, t] = POLICY_ACTION[p.action]; return h('div', { class: 'cell-main' }, statusBadge(p.enabled ? s : 'neutral', t), p.action === 'mfa' ? h('span', { class: 't2', text: p.methods.map((m) => METHOD[m] || m).join(', ') }) : null); } },
      { label: 'Если способ не подключён', opt: true, render: (p) => (p.action !== 'mfa' ? h('span', { class: 'faint', text: 'не применяется' }) : p.on_unavailable === 'allow' ? risk('Пропустить по паролю') : 'Запретить вход') },
    ],
    fields: ({ resources, zone }) => [
      { name: 'name', label: 'Название', required: true, placeholder: 'Подрядчики — только код' },
      { name: 'resource_ids', type: 'checks', label: 'Ресурсы', options: resources.map((r) => ({ value: r.id, label: r.name })), hint: 'Ничего не выбрано — правило действует для всех.', emptyText: 'Ресурсов пока нет — правило будет действовать для всех.' },
      { name: 'groups', type: 'tags', label: 'Только для групп', placeholder: 'VPN Users', hint: 'Пусто — для всех. Группы MFA Gate или каталога (CN либо DN).' },
      { name: 'action', type: 'choices', label: 'Действие', default: 'mfa', options: [
        { value: 'mfa', label: 'Второй фактор', icon: 'shield-check', hint: 'Пароль и подтверждение на телефоне, в мессенджере или код.' },
        { value: 'deny', label: 'Запретить', icon: 'ban', hint: 'Вход отклоняется даже с верным паролем.' },
        { value: 'allow', label: 'Только пароль', icon: 'shield-alert', risk: true, hint: 'Риск: достаточно одного пароля. Только для служебных сценариев.' },
      ] },
      { name: 'methods', type: 'checks', label: 'Разрешённые способы', default: ['push', 'telegram', 'max', 'totp', 'webauthn'], options: [
        { value: 'push', label: 'Уведомление на телефон', hint: 'Подтверждение одним нажатием в приложении MFA Gate.' },
        { value: 'totp', label: 'Код из приложения', hint: 'Шесть цифр из приложения на телефоне, работает без интернета.' },
        { value: 'telegram', label: 'Telegram', hint: 'Кнопка в сообщении бота, если он подключён в «Настройки → Мессенджеры».' },
        { value: 'max', label: 'MAX', hint: 'Кнопка в сообщении бота, если он подключён в «Настройки → Мессенджеры».' },
        { value: 'express', label: 'eXpress', hint: 'Кнопка в сообщении бота eXpress, если он подключён в «Настройки → Мессенджеры». Не входит в способы по умолчанию.' },
        { value: 'webauthn', label: 'Ключ безопасности', hint: 'USB-ключ, отпечаток или ПИН-код компьютера. Только там, где вход идёт в браузере: кабинет, сайты, панель.' },
        { value: 'sms', label: 'Код по SMS', hint: 'Слабее остальных: номер можно перевыпустить, а сообщение перехватить. Каждый код платный. Работает, если шлюз настроен в «Настройки → Код по SMS».' },
      ] },
      { type: 'more', label: 'Когда и откуда действует правило' },
      { name: 'networks', type: 'tags', mono: true, label: 'Только из сетей', placeholder: '192.0.2.0/24', hint: 'Адреса, с которых входит сотрудник. Пусто — любые. Если адрес неизвестен (шлюз его не прислал), выбирается более строгий вариант: запрет сработает, а вход по одному паролю — нет.' },
      { name: 'devices', type: 'tags', mono: true, label: 'Только устройства', placeholder: 'aa-bb-cc-dd-ee-ff', hint: 'MAC-адрес или имя устройства, как его присылает шлюз RADIUS (Calling-Station-Id). Пусто — любые. Шлюз присылает значение, и его можно подделать: надёжнее сеть. Если устройство неизвестно (вход не по RADIUS или шлюз его не прислал), выбирается более строгий вариант, как у сетей.' },
      { name: 'weekdays', type: 'checks', label: 'Дни недели', options: WEEKDAYS.map((label, i) => ({ value: String(i + 1), label })), hint: 'Ничего не выбрано — каждый день.' },
      { name: 'time_from', type: 'time', label: 'С', half: true, hint: `Часовой пояс: ${zone}.` },
      { name: 'time_to', type: 'time', label: 'До', half: true, hint: 'Можно через полночь: с 22:00 до 06:00. Оба поля пустые — круглосуточно.' },
      { name: 'remember_hours', type: 'number', label: 'Не спрашивать повторно, часов', half: true, min: 0, max: 720, default: 0, hint: '0 — подтверждать каждый вход. Иначе после подтверждения вход на тот же ресурс с того же адреса — только по паролю. У программ по LDAP адрес сотрудника неизвестен: в этот срок верный пароль примут из любого места. На кабинет и сайты не действует.' },
      { type: 'more', label: 'Дополнительно' },
      { name: 'exclude_groups', type: 'tags', label: 'Кроме групп', placeholder: 'Contractors', hint: 'На участников этих групп правило не действует.' },
      { name: 'on_unavailable', type: 'choices', label: 'Если у сотрудника не подключён ни один способ', default: 'deny', options: [
        { value: 'deny', label: 'Запретить вход', icon: 'lock', hint: 'Рекомендуется.' },
        { value: 'allow', label: 'Пропустить по паролю', icon: 'shield-alert', risk: true, hint: 'Риск: пользователь без привязанного телефона или кода входит только по паролю. Неотвеченный запрос на телефон всё равно отклоняется.' },
      ] },
      { name: 'require_both', type: 'switch', label: 'Код и подтверждение на телефоне', default: false, hint: 'Вход проходит, только когда верны и код из приложения, и подтверждение на телефоне. Нужны оба способа — «Уведомление на телефон» и «Код из приложения». Запасные коды, «не спрашивать повторно» и пропуск по паролю это правило не обходят. Сайты и рабочие столы в кабинете такой вход не пускают. Код вводят в поле пароля, как обычно.' },
      { name: 'priority', type: 'number', label: 'Номер по порядку', half: true, min: 0, max: 100000, default: 100, hint: 'Если подходит несколько правил, действует то, у которого номер меньше.' },
      { name: 'enabled', type: 'switch', label: 'Правило включено', default: true },
    ],
    onFormReady(f) {
      const sync = () => { const mfa = f.controls.action.getValue() === 'mfa'; f.show('methods', mfa); f.show('on_unavailable', mfa); f.show('remember_hours', mfa); f.show('require_both', mfa); };
      f.controls.action.addEventListener('change', sync);
      sync();
    },
    toBody(v, row, f) {
      if (v.action === 'mfa' && !v.methods?.length) { f.setErrors([{ field: 'methods', message: 'Выберите хотя бы один способ' }]); return false; }
      return { name: v.name, priority: v.priority ?? 100, enabled: v.enabled, resource_ids: v.resource_ids, groups: v.groups, exclude_groups: v.exclude_groups, action: v.action,
        methods: v.methods || row?.methods || ['push', 'telegram', 'max', 'totp', 'webauthn'], on_unavailable: v.on_unavailable || row?.on_unavailable || 'deny',
        networks: v.networks, devices: v.devices || [], weekdays: v.weekdays.map(Number), time_from: v.time_from || null, time_to: v.time_to || null, remember_hours: v.remember_hours ?? row?.remember_hours ?? 0, require_both: v.require_both ?? row?.require_both ?? false };
    },
  });
}

// ------------------------------------------------------------------ общий список с фильтрами и пагинацией
async function filteredList(ctx, { title, desc, endpoint, filters, columns, emptyState, caption }) {
  const { main, query, setQuery, signal } = ctx;
  const SIZE = 50;
  const st = { page: Number(query.get('page')) || 1 };
  for (const f of filters) st[f.name] = query.get(f.name) || '';
  const exportBtn = button('Скачать CSV', { iconName: 'download', href: '#' });
  exportBtn.setAttribute('download', '');
  const head = pageHead({ title, desc, actions: [exportBtn] });
  const results = h('div', { 'aria-live': 'polite' });
  const bar = h('form', { class: 'toolbar', role: 'search', novalidate: true });
  for (const f of filters) {
    const id = 'flt-' + f.name;
    let c;
    if (f.options) {
      c = h('select', { class: 'select', id }, f.options.map(([v, l]) => h('option', { value: v, text: l })));
      c.value = st[f.name];
      c.addEventListener('change', () => { st[f.name] = c.value; st.page = 1; load(); });
      bar.append(h('div', { class: `field ${f.span}` }, h('label', { for: id, text: f.label }), h('div', { class: 'select-wrap' }, c, icon('chevron-down'))));
    } else if (f.type === 'date') {
      c = h('input', { class: 'input', id, type: 'date', value: st[f.name] });
      c.addEventListener('change', () => { st[f.name] = c.value; st.page = 1; load(); });
      bar.append(h('div', { class: `field ${f.span}` }, h('label', { for: id, text: f.label }), c));
    } else {
      c = h('input', { class: 'input' + (f.mono ? ' mono' : ''), id, type: 'search', value: st[f.name], placeholder: f.placeholder || '', autocomplete: 'off' });
      let t = 0;
      c.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { st[f.name] = c.value.trim(); st.page = 1; load(); }, 300); });
      bar.append(h('div', { class: `field ${f.span}` }, h('label', { for: id, text: f.label }), h('div', { class: 'search' }, icon('search'), c)));
    }
  }
  bar.addEventListener('submit', (e) => e.preventDefault());
  // на телефоне фильтры свёрнуты, чтобы первый экран занимали записи
  const activeCount = () => filters.filter((f) => st[f.name]).length;
  const toggle = button('Фильтры', { kind: 'secondary', size: 'sm', iconName: 'search' });
  toggle.classList.add('filters-toggle');
  toggle.setAttribute('aria-expanded', 'false');
  bar.id = 'flt-' + Math.random().toString(36).slice(2, 7);
  toggle.setAttribute('aria-controls', bar.id);
  const syncToggle = () => { const n = activeCount(); toggle.lastChild.textContent = n ? `Фильтры: ${n}` : 'Фильтры'; };
  bar.classList.add('is-collapsed');
  toggle.addEventListener('click', () => { const open = bar.classList.toggle('is-collapsed') === false; toggle.setAttribute('aria-expanded', String(open)); });
  syncToggle();
  main.append(head, h('section', { class: 'panel' }, toggle, bar, results));

  async function load() {
    setQuery(st);
    syncToggle();
    const chosen = Object.fromEntries(filters.map((f) => [f.name, st[f.name]]).filter(([, v]) => v));
    exportBtn.href = `/api/v1${endpoint}/export.csv?${new URLSearchParams(chosen)}`;   // выгрузка повторяет фильтры
    fill(results, loadingRegion(6));
    const q = { page: st.page, size: SIZE, ...chosen };
    let data;
    try { data = await get(endpoint, q, signal); } catch (err) {
      if (err.name === 'AbortError') return;
      fill(results, errorState(err, load));
      return;
    }
    const h1 = head.querySelector('h1');
    h1.querySelector('.count')?.remove();
    h1.append(h('span', { class: 'count', text: num(data.total) }));
    if (!data.items.length) {
      const filtered = filters.some((f) => st[f.name]);
      fill(results, empty(filtered ? { iconName: 'search', title: 'Ничего не нашлось', text: 'Измените или сбросьте фильтры.' } : emptyState));
      return;
    }
    fill(results, table({ caption, columns, rows: data.items }),
      data.total > SIZE ? pager({ page: st.page, size: SIZE, total: data.total, onPage: (p) => { st.page = p; load(); window.scrollTo(0, 0); } }) : null);
  }
  await load();
}
const PERIOD = [{ name: 'date_from', label: 'С даты', type: 'date', span: 'tb-3' }, { name: 'date_to', label: 'По дату', type: 'date', span: 'tb-3' }];
const METHOD_FILTER = { name: 'method', label: 'Способ', span: 'tb-3', options: [['', 'Любой'], ...Object.entries(METHOD)] };

const reqStatus = (r) => { const [s, t] = REQUEST_STATUS[r.status] || ['neutral', r.status]; return h('div', { class: 'cell-main' }, statusBadge(s, t), r.reason_text ? h('span', { class: 't2', text: r.reason_text }) : null, r.policy ? h('span', { class: 't2', text: `Правило: ${r.policy}` }) : null); };

export function historyPage(ctx) {
  return filteredList(ctx, {
    title: 'История входов', caption: 'История входов', endpoint: '/auth-requests',
    desc: 'Каждая проверка входа через RADIUS, API и в эту панель: кто, куда, чем закончилось и почему.',
    filters: [
      { name: 'login', label: 'Пользователь', placeholder: 'Логин', span: 'tb-3', mono: true },
      { name: 'status', label: 'Результат', span: 'tb-3', options: [['', 'Любой'], ...Object.entries(REQUEST_STATUS).map(([k, [, l]]) => [k, l])] },
      { name: 'channel', label: 'Канал', span: 'tb-3', options: [['', 'Любой'], ...Object.entries(CHANNEL)] },
      { name: 'reason', label: 'Причина', span: 'tb-3', options: [['', 'Любая'], ...Object.entries(REASONS)] },
      { name: 'resource', label: 'Ресурс', placeholder: 'Часть названия', span: 'tb-3' }, METHOD_FILTER, ...PERIOD,
    ],
    emptyState: { iconName: 'history', title: 'Входов пока не было', text: 'Здесь появятся запросы от VPN-шлюзов, интеграций и входы в панель.' },
    columns: [
      { label: 'Пользователь', primary: true, render: (r) => cellMain(r.login, r.resource || r.client || '') },
      { label: 'Результат', render: (r) => [reqStatus(r), skipButton(ctx, r, ctx.reload)] },
      { label: 'Канал', render: (r) => [CHANNEL[r.channel] || r.channel, r.method ? METHOD[r.method] || r.method : null].filter(Boolean).join(', ') },
      { label: 'Адрес', opt: true, render: (r) => (r.source_ip ? h('span', { class: 'td-mono', text: r.source_ip }) : null) },
      { label: 'Время', render: (r) => h('div', { class: 'cell-main' }, h('span', { class: 't1 nowrap', text: fmtDate(r.created_at) }), r.latency_ms !== null ? h('span', { class: 't2', text: `ответ за ${num(r.latency_ms)} мс` }) : null) },
    ],
  });
}

// ------------------------------------------------------------------ проблемы входа
// [что сделать, куда перейти, подпись кнопки]; 'user' — поиск пользователя по логину
const FIX = {
  no_factor: ['Привяжите телефон или выпустите TOTP в карточке пользователя.', 'user', 'Найти пользователя'],
  locked: ['Снимите блокировку в карточке пользователя, если попытки были его.', 'user', 'Найти пользователя'],
  directory_unavailable: ['Запустите диагностику каталога: DNS, порт, TLS.', '#/ldap', 'К каталогам'],
  directory_denied: ['Учётная запись заблокирована в каталоге, пароль истёк или нет нужной группы.', '#/ldap', 'К каталогам'],
  password_expired: ['Пусть сотрудник сменит пароль на рабочем компьютере или в личном кабинете: это включается в настройках каталога.', '#/ldap', 'К каталогам'],
  ldap_password: ['Пароль в каталоге неверен или истёк — пусть пользователь проверит его в домене.', null],
  local_password: ['Неверный пароль. Задайте новый в карточке, если пользователь его забыл.', 'user', 'Найти пользователя'],
  unknown_user: ['Проверьте написание логина или заведите пользователя.', '#/users', 'К пользователям'],
  user_disabled: ['Учётная запись отключена. Включите её в карточке, если это ошибка.', 'user', 'Найти пользователя'],
  policy_deny: ['Вход запрещён правилом — его название видно в истории входов этого пользователя.', '#/policies', 'К правилам'],
  invalid_otp: ['Проверьте время на телефоне пользователя; при повторах выпустите TOTP заново.', 'user', 'Найти пользователя'],
  push_denied: ['Пользователь отклонил запрос. Если он не входил сам — его пароль, вероятно, известен постороннему: смените пароль.', 'user', 'Найти пользователя'],
  push_expired: ['Телефон не ответил: проверьте интернет на нём и доставку push в диагностике.', '#/diagnostics', 'К диагностике'],
  push_limited: ['Кто-то многократно запрашивал вход с верным паролем. Если это был не сам сотрудник — смените пароль; если телефон не получает запросы — проверьте доставку push.', 'user', 'Найти пользователя'],
  code_required: ['Программа не может спросить код. Пусть сотрудник вводит в поле пароля «пароль,код» или подключит телефон.', 'user', 'Найти пользователя'],
  radius_rejected: ['Пароль не принял RADIUS-сервер, указанный у шлюза: причина — в журнале того сервера.', '#/radius', 'К шлюзам'],
  radius_unavailable: ['Проверьте адрес и общий секрет RADIUS-сервера у шлюза и добавлен ли MFA Gate в список клиентов того сервера.', '#/radius', 'К шлюзам'],
  radius_identity: ['Имя входящего и имя, для которого проверяли пароль, разные. Проверьте настройку подключения; если она верна, кто-то входит с чужим паролем.', 'user', 'Найти пользователя'],
  resource_disabled: ['Ресурс выключен — включите его, если доступ нужен.', '#/resources', 'К ресурсам'],
};

export async function problemsPage(ctx) {
  const { main, query, setQuery, signal, can } = ctx;
  let days = Number(query.get('days')) || 7;
  const head = pageHead({ title: 'Проблемы входа', desc: 'Отказы и истёкшие запросы, сгруппированные по пользователю и причине. С этого списка удобно начинать разбор обращений «не могу войти».' });
  const results = h('div', { 'aria-live': 'polite' });
  const bar = h('div', { class: 'panel-head' }, h('h2', { text: 'За период' }),
    segmented([1, 7, 30, 90].map((d) => ({ value: d, label: d === 1 ? 'Сутки' : `${d} ${plural(d, ['день', 'дня', 'дней'])}` })), days, (v) => { days = v; load(); }, 'Период'));
  main.append(head, h('section', { class: 'panel' }, bar, results));
  async function load() {
    setQuery({ days: days === 7 ? '' : days });
    fill(results, loadingRegion(5));
    let data;
    try { data = await get('/auth-requests/problems', { days }, signal); } catch (err) {
      if (err.name === 'AbortError') return;
      fill(results, errorState(err, load));
      return;
    }
    // отклонённый на телефоне push — признак утечки пароля: такие строки первыми
    data.items.sort((x, y) => (y.reason === 'push_denied') - (x.reason === 'push_denied'));
    if (!data.items.length) { fill(results, empty({ iconName: 'shield-check', title: 'Проблем не найдено', text: 'За выбранный период не было отказов и истёкших запросов.' })); return; }
    fill(results, table({
      caption: 'Проблемы входа',
      columns: [
        { label: 'Пользователь', primary: true, render: (r) => h('div', { class: 'cell-main' }, h('span', null, h('a', { class: 't1', href: `#/history?login=${encodeURIComponent(r.login)}${r.reason ? '&reason=' + encodeURIComponent(r.reason) : ''}`, text: r.login }))) },
        { label: 'Причина', render: (r) => h('div', { class: 'cell-main' }, r.reason === 'push_denied' ? risk('Возможна утечка пароля') : null, h('span', { class: 't1', text: r.reason_text || REASONS[r.reason] || 'Без причины' }), FIX[r.reason] ? h('span', { class: 'fix', text: FIX[r.reason][0] }) : null) },
        { label: 'Попыток', cls: 'num', render: (r) => num(r.count) },
        { label: 'Последняя', render: (r) => timeEl(r.last) },
        { cls: 'act', render: (r) => { const [, href, label] = FIX[r.reason] || []; if (!href) return null; if (href === 'user') return can('users:read') ? button(label, { size: 'sm', kind: 'secondary', href: `#/users?q=${encodeURIComponent(r.login)}`, ariaLabel: `${label}: ${r.login}` }) : null; return button(label, { size: 'sm', kind: 'secondary', href }); } },
      ],
      rows: data.items,
    }));
  }
  await load();
}

// ------------------------------------------------------------------ журнал
export async function auditPage(ctx) {
  await filteredList(ctx, {
    title: 'Действия администраторов', caption: 'Журнал событий', endpoint: '/audit',
    desc: 'Все действия администраторов и важные события системы. Записи не редактируются и не удаляются из панели; по истечении срока хранения (по умолчанию 365 дней) удаляются автоматически.',
    filters: [
      { name: 'event', label: 'Событие', span: 'tb-3', options: AUDIT_GROUPS },
      { name: 'actor', label: 'Кто', placeholder: 'Логин или ключ', span: 'tb-3', mono: true },
      { name: 'severity', label: 'Важность', span: 'tb-3', options: [['', 'Любая'], ...Object.entries(SEVERITY).map(([k, [, l]]) => [k, l])] },
      { name: 'result', label: 'Результат', span: 'tb-3', options: [['', 'Любой'], ['ok', 'Успешно'], ['fail', 'Ошибка']] },
      { name: 'resource', label: 'Объект или ресурс', placeholder: 'Часть названия', span: 'tb-3' }, METHOD_FILTER, ...PERIOD,
    ],
    emptyState: { iconName: 'scroll-text', title: 'Записей пока нет', text: 'Журнал заполняется при входах в панель и изменениях настроек.' },
    columns: [
      { label: 'Событие', primary: true, render: (a) => cellMain(AUDIT_EVENT[a.event] || a.event, a.event, { mono: true }) },
      { label: 'Важность', render: (a) => { const [s, t] = SEVERITY[a.severity] || ['neutral', a.severity]; return statusBadge(s, t); } },
      { label: 'Кто', render: (a) => h('div', { class: 'cell-main who' }, h('span', { class: 't1', text: a.actor || 'система' }), a.ip ? h('span', { class: 't2 mono', text: a.ip }) : null) },
      { label: 'Объект', render: (a) => (a.target ? h('span', { class: 'break', text: a.target }) : null) },
      { label: 'Итог', opt: true, render: (a) => (a.result === 'ok' ? statusBadge('ok', 'Успешно', 'plain') : statusBadge('error', 'Ошибка', 'plain')) },
      { label: 'Подробности', opt: true, render: (a) => details(a.details) },
      { label: 'Время', render: (a) => { const [d, t] = fmtDate(a.at).split(', '); return h('div', { class: 'cell-main' }, h('span', { class: 'nowrap', text: d }), h('span', { class: 't2', text: t })); } },
    ],
  });
}
function details(d) {
  if (!d || typeof d !== 'object') return null;
  const entries = Object.entries(d).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length));
  if (!entries.length) return null;
  return h('div', { class: 'details' }, entries.slice(0, 4).map(([k, v]) => h('div', { text: `${k}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v}` })));
}

// ------------------------------------------------------------------ диагностика
export async function diagnosticsPage(ctx) {
  const { main, signal } = ctx;
  const again = button('Проверить снова', { iconName: 'refresh-cw' });
  const head = pageHead({ title: 'Проверка системы', desc: 'Состояние компонентов MFA Gate: база данных, миграции, ключ шифрования, RADIUS, доставка push, каталоги.', actions: [again] });
  const out = h('div', { class: 'stack', 'aria-live': 'polite' }, h('div', { class: 'panel' }, loadingRegion(6)));
  main.append(head, out);
  async function load() {
    let r;
    try { r = await get('/system/diagnostics', null, signal); } catch (err) {
      if (err.name === 'AbortError') return;
      fill(out, h('div', { class: 'panel' }, errorState(err, () => busy(again, load))));
      return;
    }
    const counts = { ok: 0, warning: 0, error: 0 };
    r.checks.forEach((c) => { counts[c.status] = (counts[c.status] || 0) + 1; });
    const order = { error: 0, warning: 1, ok: 2 };
    const checks = [...r.checks].sort((a, b) => order[a.status] - order[b.status]);
    fill(out, 
      notice(r.status, h('span', null, h('strong', { text: r.status === 'ok' ? 'Все проверки пройдены. ' : r.status === 'warning' ? 'Есть предупреждения. ' : 'Есть ошибки. ' }),
        `В порядке: ${counts.ok}, предупреждений: ${counts.warning}, ошибок: ${counts.error}. Версия ${r.version}, проверено ${fmtDate(r.checked_at)}.`)),
      panel({
        title: 'Проверки', count: r.checks.length,
        body: h('ul', { class: 'checklist' }, checks.map((c) => h('li', null,
          h('span', { class: 'ck-ic', 'data-s': c.status }, statusIcon(c.status), h('span', { class: 'sr-only', text: DIAG[c.status] || c.status })),
          h('span', { class: 'ck-title', text: c.name }),
          c.status !== 'ok' && c.name.startsWith('Каталог') && ctx.can('ldap:read') ? button('Открыть каталог', { size: 'sm', kind: 'secondary', href: '#/ldap' }) : h('span'),
          h('p', { class: 'ck-msg', text: c.message }),
          c.action ? h('p', { class: 'ck-act' }, icon('chevron-right'), h('span', { text: c.action })) : null))),
      }));
  }
  again.addEventListener('click', () => busy(again, load));
  await load();
}
