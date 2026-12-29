// Раздел «Интеграции»: ресурсы, RADIUS-клиенты, API-клиенты, каталоги LDAP/AD.
import { get, post, put, del } from '../api.js';
import {
  h, icon, pageHead, panel, button, busy, statusBadge, statusIcon, chip, risk, cellMain, timeEl, empty, errorState, loadingRegion, actionMenu,
  toast, toastError, formDialog, confirmDialog, secretDialog, notice, modal, form, num, plural, clear, fill } from '../ui.js';
import { crudPage } from './crud.js';
import { openCatalog, siteParams, ssoFields, ssoBody, ssoReady } from './catalog.js';
import { AREA, RESOURCE_KIND, RESOURCE_PROTOCOL, ENCRYPTION } from '../labels.js';

const enabledBadge = (on) => (on ? statusBadge('ok', 'Включён') : statusBadge('neutral', 'Выключен'));
export const switchBadge = (on) => (on ? chip('Включён') : statusBadge('neutral', 'Выключен'));
export const resourceOptions = (items, none) => [...(none ? [{ value: '', label: none }] : []), ...items.map((r) => ({ value: r.id, label: r.name + (r.enabled ? '' : ' (выключен)') }))];
export const loadResources = async (ctx) => (ctx.can('resources:read') ? (await get('/resources')).items : []);

// Секрет генерируется в браузере криптостойким генератором и передаётся серверу один раз
function randomSecret() {
  const b = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const CIDR_RE = /^[0-9a-fA-F:.]+(\/\d{1,3})?$/;
export const cidrCheck = (v) => (CIDR_RE.test(v) ? null : `«${v}» — не IP-адрес и не сеть`);

// ------------------------------------------------------------------ ресурсы
const SSO_KIND = { rdp: 'Рабочий стол Windows', ssh: 'Терминал Linux' };
const inBrowser = (r) => ['web', 'rdp', 'ssh'].includes(r.sso?.protocol);
export function resourcesPage(ctx) {
  return crudPage(ctx, {
    area: 'resources', endpoint: '/resources', title: 'Что защищаем',
    desc: 'Всё, куда сотрудники входят через MFA Gate: сайты, VPN, серверы. Кому и как можно входить, задают правила входа.',
    createLabel: 'Добавить ресурс', createTitle: 'Новый ресурс', createdText: 'Ресурс создан',
    name: (r) => r.name,
    empty: { iconName: 'server', title: 'Ресурсов пока нет', text: 'Выберите сайт, VPN или сервер — панель подскажет, что настроить на его стороне.' },
    onCreate: openCatalog,
    columns: () => [
      { label: 'Ресурс', primary: true, render: (r) => cellMain(r.name, r.description) },
      { label: 'Тип', render: (r) => (r.sso ? cellMain(SSO_KIND[r.sso.protocol] || 'Сайт', RESOURCE_PROTOCOL[r.sso.protocol]) : RESOURCE_KIND[r.kind] || r.kind) },
      { label: 'Кому', opt: true, render: (r) => (r.sso?.groups.length ? r.sso.groups.join(', ') : 'по правилам входа') },
      { label: 'Статус', render: (r) => switchBadge(r.enabled) },
      { label: 'Создан', opt: true, render: (r) => timeEl(r.created_at) },
    ],
    formSize: 'lg',
    fields: (_, row) => (row?.sso ? ssoFields(row.sso.protocol, row) : [
      { name: 'name', label: 'Название', required: true, placeholder: 'VPN головного офиса' },
      { name: 'kind', type: 'choices', label: 'Тип', default: 'vpn', options: [
        { value: 'vpn', label: 'VPN', icon: 'router', hint: 'Шлюз проверяет вход по RADIUS.' },
        { value: 'server', label: 'Сервер', icon: 'monitor', hint: 'Вход на Linux по SSH или на Windows по RDP.' },
        { value: 'app', label: 'Приложение', icon: 'server', hint: 'Сервис проверяет вход через REST API.' },
        { value: 'other', label: 'Другое', icon: 'circle-dashed', hint: 'Любая другая система.' },
      ] },
      { name: 'description', label: 'Описание', type: 'textarea', rows: 2 },
      { name: 'enabled', type: 'switch', label: 'Ресурс включён', default: true, hint: 'Выключенный ресурс отклоняет все входы с причиной «Ресурс отключён».' },
    ]),
    toForm: (r) => ({ ...r.sso, ...r.sso?.gateway, ...r.sso?.desk, ...r, attributes: Object.entries(r.sso?.attributes || {}).map(([k, v]) => `${k}=${v}`) }),
    onFormReady: ssoReady,
    toBody: (v, row) => (row?.sso ? ssoBody(v, row.sso.protocol) : { name: v.name, kind: v.kind, description: v.description || '', enabled: v.enabled }),
    afterSave: (res) => { if (res.secret) siteParams(res, res.secret); },   // сайт снова стал «с секретом»
    rowMenu: (r, { reload, writable }) => (r.sso ? [
      inBrowser(r) ? (r.sso.site_url ? { label: 'Открыть', icon: 'external-link', onSelect: () => window.open(r.sso.site_url, '_blank', 'noopener') } : null)
        : { label: 'Настройки для сайта', icon: 'book-open-text', onSelect: () => siteParams(r) },
      writable && r.sso.protocol === 'oidc' && !r.sso.public ? { label: 'Выпустить новый секрет', icon: 'refresh-cw', onSelect: async () => {
        const res = await confirmDialog({ title: `Новый секрет для «${r.name}»?`, confirmLabel: 'Выпустить', danger: true, action: () => post(`/resources/${r.id}/sso-secret`),
          text: 'Старый секрет перестанет действовать сразу. Вход на сайт не заработает, пока вы не впишете новый в его настройки.' });
        if (res) { siteParams(res, res.secret); reload(); }
      } } : null,
    ].filter(Boolean) : []),
    deleteText: (r) => r.sso ? 'Сотрудники больше не смогут открыть его через MFA Gate. Если другого входа на нём нет, сначала включите его.' : 'Связанные VPN-шлюзы перестанут работать.',
  });
}

// ------------------------------------------------------------------ RADIUS
// общие с каталогом ресурсов (views/catalog.js)
export const radiusFields = ({ resources }, row) => [
  { name: 'name', label: 'Название', required: true, placeholder: 'Шлюз VPN в офисе', half: true },
  { name: 'address', label: 'Адрес шлюза', required: true, mono: true, half: true, placeholder: '192.0.2.10', hint: 'IP-адрес или сеть, например 198.51.100.0/28. Адрес, с которого шлюз обращается к MFA Gate.' },
  { name: 'first_factor', type: 'choices', label: 'Кто проверяет доменный пароль', default: 'mfa_gate', options: [
    { value: 'mfa_gate', label: 'MFA Gate', icon: 'shield-check', hint: 'Шлюз передаёт логин и пароль (PAP), MFA Gate проверяет их в каталоге и запрашивает второй фактор.' },
    { value: 'gateway', label: 'Сам шлюз', icon: 'router', risk: true, hint: 'Шлюз уже проверил пароль и присылает только логин или логин и OTP-код. MFA Gate доверяет в этом только этому шлюзу.' },
    { value: 'radius', label: 'Другой RADIUS-сервер', icon: 'server', hint: 'NPS или другой сервер, как сейчас. MFA Gate передаст ему запрос, а после его согласия запросит второй фактор. Подходит для MS-CHAPv2 и EAP.' },
  ] },
  { name: 'host', label: 'RADIUS-сервер', required: true, mono: true, half: true, placeholder: 'nps.example.org', hint: 'Имя или IP-адрес. На нём добавьте MFA Gate как клиента RADIUS.' },
  { name: 'shared_secret', label: 'Общий секрет с этим сервером', type: 'password', autocomplete: 'new-password', mono: true, trim: false, half: true, required: !row?.upstream,
    hint: row?.upstream ? 'Оставьте пустым, чтобы не менять.' : 'Тот, что задан на сервере для MFA Gate. От 8 символов.' },
  { name: 'port', type: 'number', label: 'Порт', half: true, default: 1812, min: 1, max: 65535, required: true },
  { name: 'timeout', type: 'number', label: 'Ждать ответа, секунд', half: true, default: 5, min: 1, max: 30, required: true },
  { name: 'backup', label: 'Запасной сервер', mono: true, hint: 'Необязательно. Спросим его, если основной не ответил. Порт и секрет — те же.' },
  { type: 'node', node: h('p', { class: 'hint', 'data-upstream': '', text: 'При MS-CHAPv2 и EAP код ввести негде: сотруднику нужен телефон или мессенджер. При PAP код можно дописать к паролю через запятую. В PEAP имя внутри туннеля MFA Gate не видит: запретите на клиентах анонимное внешнее имя или настройте сервер возвращать User-Name.' }) },
  { type: 'more', label: 'Дополнительно' },
  { name: 'secret', label: row ? 'Новый общий секрет' : 'Общий секрет', type: 'password', autocomplete: 'new-password', mono: true, trim: false,
    hint: row ? 'Оставьте пустым, чтобы не менять. Или используйте «Сменить секрет» в меню — MFA Gate сгенерирует новый.' : 'Оставьте пустым — MFA Gate сгенерирует надёжный секрет и покажет его один раз. Свой — от 16 символов.' },
  { name: 'resource_id', type: 'select', label: 'Ресурс', half: true, options: resourceOptions(resources, 'Создать автоматически'), hint: 'Для правил входа. Не выбран — ресурс с названием шлюза создастся сам.' },
  { name: 'ask_method', type: 'switch', label: 'Спрашивать способ подтверждения', default: false,
    hint: 'Если у сотрудника есть и телефон, и код, шлюз спросит, чем подтвердить вход. Он же покажет число, если включена сверка числа. Включайте, только если шлюз умеет показывать дополнительный запрос (Access-Challenge): иначе такие сотрудники не войдут.' },
  { name: 'offer_setup', type: 'switch', label: 'Подсказывать, где подключить телефон', default: false,
    hint: 'У сотрудника ещё нет ни одного способа подтверждения — вместо отказа окно VPN покажет адрес личного кабинета. Он подключит телефон, нажмёт ОК и войдёт. Действуют обычные ограничения первой настройки (сеть и группы). Шлюз должен уметь показывать дополнительный запрос.' },
  { name: 'nas_identifier', label: 'NAS-Identifier', mono: true, half: true, hint: 'Необязательно. Если задан, должен совпадать с атрибутом в запросе. Шлюзы за одним адресом различаются по нему.' },
  { name: 'reject_delay', type: 'number', label: 'Пауза перед отказом, секунд', half: true, default: 0, min: 0, max: 10, hint: 'Замедляет перебор паролей. Шлюз должен ждать ответа дольше этой паузы.' },
  { name: 'enabled', type: 'switch', label: 'Шлюз включён', default: true },
];
export const radiusBody = (v) => ({ name: v.name, resource_id: v.resource_id || null, address: v.address, nas_identifier: v.nas_identifier || null, first_factor: v.first_factor, ask_method: Boolean(v.ask_method), offer_setup: Boolean(v.offer_setup), secret: v.secret || null, reject_delay: v.reject_delay ?? 0, enabled: v.enabled,
  upstream: v.first_factor === 'radius' ? { host: v.host, port: v.port, backup: v.backup, timeout: v.timeout, shared_secret: v.shared_secret || null } : null });
export const radiusReady = (f) => {
  const sync = () => {
    const on = f.controls.first_factor.getValue() === 'radius';
    ['host', 'shared_secret', 'port', 'timeout', 'backup'].forEach((n) => f.show(n, on));
    f.el.querySelector('[data-upstream]').hidden = !on;
  };
  f.controls.first_factor.addEventListener('change', sync);
  sync();
};

export function radiusPage(ctx) {
  const showSecret = (c, secret) => secretDialog({
    title: `Секрет шлюза «${c.name}»`,
    intro: `Укажите этот общий секрет (shared secret) в настройках RADIUS на шлюзе ${c.address}. Запросы с другим секретом сервер отбрасывает.`,
    items: [{ label: 'Общий секрет', value: secret }],
  });
  return crudPage(ctx, {
    area: 'radius', endpoint: '/radius-clients', title: 'VPN-шлюзы',
    desc: 'VPN-шлюзы и другие устройства, которые проверяют вход через RADIUS. Запросы принимаются только с адресов из этого списка.',
    createLabel: 'Добавить шлюз', createTitle: 'Новый VPN-шлюз', createdText: 'Шлюз добавлен',
    name: (c) => c.name,
    extras: async (c) => ({ resources: await loadResources(c) }),
    empty: { iconName: 'router', title: 'Шлюзов пока нет', text: 'Добавьте VPN-шлюз: укажите его название и адрес. Общий секрет MFA Gate придумает сам и покажет после создания.' },
    columns: ({ resources }) => [
      { label: 'Шлюз', primary: true, render: (c) => cellMain(c.name, [c.first_factor === 'gateway' ? 'пароль проверяет шлюз' : null, c.upstream ? `пароль проверяет ${c.upstream.host}` : null, c.ask_method ? 'спрашивает способ' : null, c.offer_setup ? 'подсказывает настройку' : null, c.nas_identifier ? `NAS-Identifier: ${c.nas_identifier}` : null].filter(Boolean).join(' · ') || null) },
      { label: 'Адрес', render: (c) => h('span', { class: 'td-mono', text: c.address }) },
      { label: 'Ресурс', render: (c) => resources.find((r) => r.id === c.resource_id)?.name || h('span', { class: 'faint', text: 'нет доступа' }) },
      { label: 'Статус', render: (c) => switchBadge(c.enabled) },
      { label: 'Последний запрос', opt: true, render: (c) => timeEl(c.last_seen_at) },
    ],
    fields: radiusFields,
    toForm: (c) => ({ ...c, ...c.upstream }),
    onFormReady: radiusReady,
    toBody: radiusBody,
    afterSave: (res) => { if (res.secret) showSecret(res, res.secret); },
    rowMenu: (c, { reload, writable }) => (writable ? [{ label: 'Сменить секрет', icon: 'refresh-cw', onSelect: async () => {
      const secret = randomSecret();
      const res = await confirmDialog({
        title: `Сменить секрет «${c.name}»?`, confirmLabel: 'Сменить секрет', danger: true,
        text: 'Старый секрет перестанет действовать сразу. Пока вы не укажете новый на шлюзе, MFA Gate будет молча отбрасывать его запросы: шлюз увидит таймаут, в истории входов записей не будет.',
        action: () => put(`/radius-clients/${c.id}`, { resource_id: c.resource_id, name: c.name, address: c.address, nas_identifier: c.nas_identifier, first_factor: c.first_factor, ask_method: c.ask_method, offer_setup: c.offer_setup, reject_delay: c.reject_delay, enabled: c.enabled, upstream: c.upstream, secret }),
      });
      if (res) { showSecret(c, secret); reload(); }
    } }] : []),
    deleteText: (c) => `Запросы с адреса ${c.address} перестанут приниматься.`,
  });
}

// ------------------------------------------------------------------ API-клиенты
const scopeLabel = (s) => { const [a, m] = s.split(':'); return `${AREA[a] || a}: ${m === 'write' ? 'изменение' : 'чтение'}`; };

export function apiClientsPage(ctx) {
  const showSecret = (c, secret) => secretDialog({
    title: `Ключ API «${c.name}»`,
    intro: 'Интеграция передаёт ключ в заголовке Authorization: Basic base64(key_id:secret).',
    items: [{ label: 'Идентификатор ключа (key_id)', value: c.key_id }, { label: 'Секрет', value: secret }],
  });
  return crudPage(ctx, {
    area: 'apiclients', endpoint: '/api-clients', title: 'Ключи API',
    desc: 'Ключи для интеграций через REST API: проверка входа в приложениях, автоматизация, выгрузка журнала. Права ключа ограничены выбранными областями.',
    headActions: () => [button('Документация API', { kind: 'secondary', iconName: 'book-open', href: '/api/docs', target: '_blank' })],
    createLabel: 'Создать ключ', createTitle: 'Новый API-клиент', createdText: 'Ключ создан', formSize: 'lg',
    name: (c) => c.name,
    extras: async (c) => ({ resources: await loadResources(c) }),
    empty: { iconName: 'key-round', title: 'Ключей API пока нет', text: 'Создайте ключ для приложения, которое будет проверять вход через MFA Gate. Секрет покажем один раз.' },
    columns: ({ resources }) => [
      { label: 'Клиент', primary: true, render: (c) => cellMain(c.name, c.key_id, { mono: true }) },
      { label: 'Права', render: (c) => h('div', { class: 'chips' }, c.scopes.slice(0, 3).map((s) => h('span', { class: 'chip mono', text: s, title: scopeLabel(s) })), c.scopes.length > 3 ? chip(`+${c.scopes.length - 3}`) : null) },
      { label: 'Ресурс', opt: true, render: (c) => (c.resource_id ? resources.find((r) => r.id === c.resource_id)?.name || '—' : h('span', { class: 'faint', text: 'любой' })) },
      { label: 'Адреса', opt: true, render: (c) => (c.allowed_cidrs.length ? h('div', { class: 'chips' }, c.allowed_cidrs.map((x) => h('span', { class: 'chip mono', text: x }))) : statusBadge('warning', 'Любые', 'plain')) },
      { label: 'Статус', render: (c) => switchBadge(c.enabled) },
      { label: 'Использован', opt: true, render: (c) => timeEl(c.last_used_at) },
    ],
    fields: ({ resources }, row, data) => [
      { name: 'name', label: 'Название', required: true, placeholder: 'Портал самообслуживания' },
      { name: 'scopes', type: 'checks', label: 'Права ключа', default: ['auth:write'],
        options: (data?.scopes || ['auth:write']).map((s) => ({ value: s, label: scopeLabel(s), hint: s, risk: s.endsWith(':write') && s !== 'auth:write' })),
        hint: 'Выдавайте минимум. Для проверки входа достаточно «Запросы доступа: изменение» (auth:write).' },
      { name: 'resource_id', type: 'select', label: 'Ресурс по умолчанию', half: true, options: resourceOptions(resources, 'Не задан — указывается в запросе') },
      { name: 'allowed_cidrs', type: 'tags', label: 'Разрешённые адреса', mono: true, half: true, placeholder: '203.0.113.0/24', validate: cidrCheck, hint: 'Пусто — с любого адреса. Enter или запятая добавляют значение.' },
      { name: 'enabled', type: 'switch', label: 'Ключ действует', default: true },
    ],
    toForm: (c) => ({ ...c, resource_id: c.resource_id || '' }),
    toBody: (v) => ({ name: v.name, scopes: v.scopes, resource_id: v.resource_id || null, allowed_cidrs: v.allowed_cidrs || [], enabled: v.enabled }),
    afterSave: (res, isNew) => { if (isNew && res.secret) showSecret(res, res.secret); },
    rowMenu: (c, { reload, writable }) => (writable ? [{ label: 'Сменить секрет', icon: 'refresh-cw', onSelect: async () => {
      const res = await confirmDialog({
        title: `Сменить секрет «${c.name}»?`, confirmLabel: 'Сменить секрет', danger: true,
        text: 'Старый секрет перестанет действовать сразу — интеграция будет получать ошибку 401, пока вы не укажете новый.',
        action: () => post(`/api-clients/${c.id}/rotate`),
      });
      if (res) { showSecret(res, res.secret); reload(); }
    } }] : []),
    deleteText: () => 'Интеграции с этим ключом сразу перестанут работать.',
  });
}

// ------------------------------------------------------------------ LDAP / AD
const KIND_DEFAULTS = {
  ad: { user_filter: '(&(objectClass=user)(objectCategory=person))', login_attribute: 'sAMAccountName', id_attribute: 'objectGUID', name_attribute: 'displayName', email_attribute: 'mail', phone_attribute: 'mobile' },
  openldap: { user_filter: '(objectClass=inetOrgPerson)', login_attribute: 'uid', id_attribute: 'entryUUID', name_attribute: 'cn', email_attribute: 'mail', phone_attribute: 'mobile' },
};
const STEP = { dns: 'Имя контроллера (DNS)', tcp: 'Соединение с портом', tls: 'Шифрование (TLS)', bind: 'Сервисная учётная запись', base_dn: 'База поиска (Base DN)', user_search: 'Поиск пользователя', user_bind: 'Пароль пользователя', groups: 'Группы пользователя' };

export async function ldapPage(ctx) {
  const { main, can, signal } = ctx;
  const writable = can('ldap:write');
  const head = pageHead({
    title: 'Домен (AD)',
    desc: 'Каталоги, в которых MFA Gate проверяет доменный пароль, профиль и группы. Каталоги опрашиваются по возрастанию приоритета.',
    actions: [writable ? button('Подключить домен', { kind: 'primary', iconName: 'plus', onClick: () => ldapForm(ctx, null, load, diagnoseNow) }) : null],
  });
  const list = h('div', { class: 'stack', 'aria-live': 'polite' });
  main.append(head, list);

  const diagnoseNow = (d) => diagnose(d, true);

  async function load() {
    fill(list, h('div', { class: 'panel' }, loadingRegion(3)));
    let data;
    try { data = await get('/ldap', null, signal); } catch (err) {
      if (err.name === 'AbortError') return;
      fill(list, h('div', { class: 'panel' }, errorState(err, load)));
      return;
    }
    const h1 = head.querySelector('h1');
    h1.querySelector('.count')?.remove();
    h1.append(h('span', { class: 'count', text: num(data.total) }));
    if (!data.items.length) {
      fill(list, h('div', { class: 'panel' }, empty({
        iconName: 'network', title: 'Домен не подключён',
        text: 'Подключите Active Directory или OpenLDAP, чтобы сотрудники входили доменным паролем, а правила входа учитывали группы домена. Без каталога работают только локальные пользователи.',
        action: writable ? button('Подключить домен', { kind: 'primary', iconName: 'plus', onClick: () => ldapForm(ctx, null, load, diagnoseNow) }) : null,
      })));
      return;
    }
    fill(list, data.items.map((d) => dirCard(d)));
    if (can('system:read')) loadHealth(data.items);
  }

  // связь с контроллерами — из общей диагностики (TCP-проверка каждого включённого каталога)
  const health = {};
  async function loadHealth(items) {
    try {
      const r = await get('/system/diagnostics', null, signal);
      for (const d of items) {
        const c = r.checks.find((x) => x.name === `Каталог «${d.name}»`);
        if (c && health[d.id]) fill(health[d.id], statusBadge(c.status, c.status === 'ok' ? 'Контроллеры доступны' : c.status === 'warning' ? 'Часть контроллеров недоступна' : 'Каталог недоступен'));
        if (c && c.status !== 'ok' && health[d.id + 'm']) fill(health[d.id + 'm'], notice(c.status, c.message, writable ? button('Запустить диагностику', { size: 'sm', iconName: 'stethoscope', onClick: () => diagnose(d) }) : null));
      }
    } catch (err) {
      if (err.name !== 'AbortError') items.forEach((d) => health[d.id] && fill(health[d.id], statusBadge('neutral', 'Связь не проверена')));
    }
  }

  function dirCard(d) {
    health[d.id] = h('span', null, d.enabled ? (can('system:read') ? statusBadge('pending', 'Проверяем связь…') : chip('Включён')) : statusBadge('neutral', 'Выключен'));
    health[d.id + 'm'] = h('div');
    const insecure = d.encryption === 'none' || !d.verify_tls;
    const fact = (k, v) => h('div', null, h('dt', { text: k }), h('dd', null, v));
    return panel({
      cls: 'dir-card',
      title: h('span', null, d.name),
      actions: [
        h('div', { class: 'chips' }, health[d.id], chip(d.kind === 'ad' ? 'Active Directory' : 'OpenLDAP'), chip(`приоритет ${d.priority}`)),
        writable ? button('Проверить', { size: 'sm', iconName: 'stethoscope', onClick: () => diagnose(d) }) : null,
        writable ? actionMenu([
          { label: 'Изменить', icon: 'pencil', onSelect: () => ldapForm(ctx, d, load) },
          { label: 'Синхронизация', icon: 'refresh-cw', onSelect: () => syncDialog(d, load) },
          '-',
          { label: 'Удалить', icon: 'trash-2', danger: true, onSelect: async () => {
            const ok = await confirmDialog({ title: `Отключить каталог «${d.name}»?`, danger: true, confirmLabel: 'Удалить', text: 'Доменные пользователи этого каталога не смогут войти, пока каталог не будет подключён снова. Программы по LDAP, которые им пользуются, удалятся из списка.', action: () => del(`/ldap/${d.id}`) });
            if (ok) { toast('Каталог удалён'); load(); }
          } },
        ], `Действия: ${d.name}`) : null,
      ],
      body: h('div', { class: 'panel-body' },
        health[d.id + 'm'],
        d.sync_hours && d.sync_result?.error ? notice('error', `Синхронизация: ${d.sync_result.error}`) : null,
        insecure ? notice('warning', d.encryption === 'none' ? 'Шифрование выключено: пароли пользователей передаются в каталог открытым текстом. Включите LDAPS.' : 'Сертификат контроллера не проверяется: возможен перехват паролей. Включите проверку и укажите корневой сертификат.') : null,
        h('dl', { class: 'facts' },
          fact('Контроллеры', h('div', { class: 'chips' }, d.hosts.map((x) => h('span', { class: 'chip mono', text: `${x}:${d.port}` })))),
          fact('Шифрование', d.encryption === 'none' ? risk('Без шифрования') : h('span', null, ENCRYPTION[d.encryption], d.verify_tls ? ', сертификат проверяется' : '')),
          fact('Base DN', h('span', { class: 'mono', text: d.base_dn })),
          fact('Сервисная запись', d.bind_dn ? h('span', { class: 'mono', text: d.bind_dn }) : h('span', { class: 'muted', text: 'нет — поиск от имени пользователя' })),
          fact('Вход по атрибуту', h('span', { class: 'mono', text: d.login_attribute })),
          fact('Кому можно входить', d.allowed_groups.length ? h('div', { class: 'chips' }, d.allowed_groups.map((g) => chip(g))) : h('span', { class: 'muted', text: 'всем сотрудникам домена' })),
          fact('Вложенные группы', d.nested_groups ? 'учитываются' : 'только прямые'),
          fact('Тайм-аут', `${d.timeout} с`),
          fact('Пароль в личном кабинете', [d.password_change ? 'можно сменить' : null, d.password_reset ? 'можно сбросить забытый' : null].filter(Boolean).join(', ') || 'не меняется'),
          fact('Вход по Windows', d.kerberos ? `Kerberos, область ${d.kerberos_realm || '—'}${d.has_kerberos_keytab ? '' : ', keytab не загружен'}` : 'выключен'),
          fact('Синхронизация', !d.sync_hours ? 'выключена' : h('span', null, `раз в ${d.sync_hours} ч`, d.sync_result ? [', последняя ', timeEl(d.sync_result.at),
            d.sync_result.present === undefined ? '' : `: сотрудников ${num(d.sync_result.present)}, новых ${num(d.sync_result.created)}, отключено ${num(d.sync_result.disabled)}, включено ${num(d.sync_result.enabled)}`] : ', скоро начнётся')))),
    });
  }

  function diagnose(d, now = false) {
    const f = form([
      { name: 'login', label: 'Логин для проверки', half: true, autocomplete: 'off', hint: 'Необязательно. Без логина проверяются сеть, TLS и сервисная запись.' },
      { name: 'password', label: 'Пароль', type: 'password', half: true, autocomplete: 'new-password', trim: false, hint: 'Пароль никуда не сохраняется и не пишется в журнал.' },
    ]);
    const out = h('div', { 'aria-live': 'polite' });
    const run = button('Запустить проверку', { kind: 'primary', type: 'submit', iconName: 'play' });
    const close = button('Закрыть', { kind: 'ghost' });
    const frm = h('form', { id: 'diag-form', novalidate: true, class: 'stack' }, f.el, out);
    run.setAttribute('form', 'diag-form');
    const m = modal({ title: `Проверка «${d.name}»`, subtitle: 'Пошаговая проверка: связь, шифрование, учётная запись, поиск, пароль, группы. Останавливается на первой ошибке.', size: 'lg', body: frm, actions: [close, run] });
    close.addEventListener('click', () => m.close());
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      busy(run, async () => {
        fill(out, h('div', { role: 'status', class: 'hint', text: 'Проверяем… Это может занять до ' + (d.timeout * d.hosts.length + 2) + ' с.' }));
        try {
          const v = f.values();
          const r = await post(`/ldap/${d.id}/diagnose`, { login: v.login || null, password: v.password || null });
          fill(out, 
            notice(r.ok ? (r.steps.some((x) => x.warn) ? 'warning' : 'ok') : 'error', r.ok
              ? (r.steps.some((x) => x.warn) ? 'Все шаги пройдены, но соединение с каталогом не защищено — для эксплуатации включите LDAPS и проверку сертификата'
                : 'Все шаги пройдены — каталог готов к входу пользователей')
              : `Есть ошибки: ${r.steps.filter((x) => !x.ok).length} из ${r.steps.length} шагов. Подробности — в шагах с крестиком.`),
            h('ol', { class: 'checklist inset' }, r.steps.map((s) => h('li', null,
              h('span', { class: 'ck-ic', 'data-s': s.warn ? 'warning' : (s.ok ? 'ok' : 'error') }, statusIcon(s.warn ? 'warning' : (s.ok ? 'ok' : 'error')),
                h('span', { class: 'sr-only', text: s.warn ? 'Предупреждение' : (s.ok ? 'Успешно' : 'Ошибка') })),
              h('span', { class: 'ck-title', text: STEP[s.step] || s.step }),
              h('span', { class: 'ck-meta', text: [s.host, `${s.ms} мс`].filter(Boolean).join(', ') }),
              h('p', { class: 'ck-msg', text: s.detail })))));
        } catch (err) {
          fill(out, notice('error', err.message));
        }
      });
    });
    if (now) run.click();
  }

  await load();
}

// Расписание и пробный просмотр. Просмотр берёт значения из формы, поэтому увидеть последствия можно до сохранения.
function syncDialog(d, reload) {
  const f = form([
    { name: 'groups', type: 'tags', label: 'Группы домена', placeholder: 'VPN Users', hint: 'Сотрудники этих групп появятся в MFA Gate сами, до первого входа. Вложенные группы учитываются. Группа «Пользователи домена» (Domain Users) не подходит.' },
    { name: 'hours', type: 'number', label: 'Запускать раз в столько часов', half: true, min: 0, max: 720, hint: '0 — синхронизация выключена. Обычно хватает 4 часов.' },
    { name: 'max_loss', type: 'number', label: 'Предохранитель, %', half: true, min: 1, max: 100, hint: 'Если пропала большая доля сотрудников, никто не отключится, а здесь появится ошибка.' },
    { name: 'disable', type: 'switch', label: 'Отключать ушедших', hint: 'Кого больше нет в этих группах или кто отключён в домене, тот не сможет войти. Вернётся — включится сам. Главных администраторов и отдельные записи синхронизация не отключает.' },
  ], { groups: d.sync_groups, hours: d.sync_hours, max_loss: d.sync_max_loss, disable: d.sync_disable });
  const out = h('div', { 'aria-live': 'polite' });
  const check = button('Показать, что изменится', { kind: 'secondary', iconName: 'eye' });
  const save = button('Сохранить', { kind: 'primary', type: 'submit' });
  const frm = h('form', { id: 'sync-form', novalidate: true, class: 'stack' }, f.el, out);
  save.setAttribute('form', 'sync-form');
  const m = modal({ title: `Синхронизация: ${d.name}`, size: 'lg', body: frm, actions: [check, save] });
  const send = (btn, fn) => busy(btn, async () => {
    f.clearErrors();
    clear(out);
    try { await fn(f.values()); } catch (err) {
      const rest = err.fields?.length ? f.setErrors(err.fields) : [err.message];
      if (rest.length) fill(out, notice('error', rest.join('. ')));
    }
  });
  const people = (title, x) => (x.total ? h('details', { open: x.total <= 10 }, h('summary', { text: `${title}: ${num(x.total)}` }),
    h('p', { class: 'muted', text: x.items.map((u) => (u.display_name && u.display_name !== u.login ? `${u.display_name} (${u.login})` : u.login)).join(', ') + (x.total > x.items.length ? ' и другие' : '') })) : null);
  check.addEventListener('click', () => send(check, async (v) => {
    fill(out, h('p', { class: 'hint', role: 'status', text: 'Читаем группы домена…' }));
    const r = await post(`/ldap/${d.id}/sync/preview`, v);
    const changes = r.create.total + r.enable.total + r.disable.total;
    fill(out, h('div', { class: 'stack-s' },
      r.error ? notice('error', r.error) : notice(r.disable.total ? 'warning' : 'ok', `В группах ${num(r.present)} ${plural(r.present, ['сотрудник', 'сотрудника', 'сотрудников'])}. ${changes ? 'Вот что сделает запуск, пока ничего не изменено.' : 'Менять ничего не нужно.'}`),
      people('Появятся', r.create), people('Включатся снова', r.enable), people('Отключатся', r.disable),
      r.conflicts.length ? notice('warning', `Не заведены, потому что логин занят другой записью: ${r.conflicts.join(', ')}`) : null));
  }));
  frm.addEventListener('submit', (e) => {
    e.preventDefault();
    send(save, async (v) => {
      await put(`/ldap/${d.id}/sync`, v);
      m.close();
      toast(v.hours ? 'Сохранено. Синхронизация начнётся в течение минуты' : 'Сохранено. Синхронизация выключена');
      reload();
    });
  });
}

const fileBase64 = (file) => new Promise((resolve, reject) => {
  const r = new FileReader();
  r.onload = () => resolve(r.result.split(',')[1] || '');
  r.onerror = () => reject(r.error);
  r.readAsDataURL(file);
});

function ldapForm(ctx, d, reload, diagnose) {
  const isNew = !d;
  const keytab = h('input', { type: 'file', class: 'input', id: 'ldap-keytab', accept: '.keytab,application/octet-stream' });
  const keytabField = h('div', { class: 'field' }, h('label', { for: 'ldap-keytab', text: 'Keytab службы HTTP' }), keytab,
    h('p', { class: 'hint', text: d?.has_kerberos_keytab ? 'Keytab сохранён. Выберите файл, чтобы заменить его.' : 'Файл .keytab для службы HTTP/<имя сервиса>. Хранится зашифрованным и никогда не показывается.' }));
  const fields = [
    { name: 'hosts', type: 'tags', label: 'Контроллер домена', required: true, mono: true, placeholder: 'dc1.corp.example.org', hint: 'Полное имя сервера, не IP-адрес. Если контроллеров несколько, добавьте все: при сбое первого спросим следующий.' },
    { name: 'bind_dn', label: 'Учётная запись домена', half: true, placeholder: 'svc-mfa@corp.example.org', hint: 'Обычный пользователь без особых прав: от его имени MFA Gate ищет сотрудников и группы.' },
    { name: 'bind_password', label: 'Пароль', type: 'password', half: true, autocomplete: 'new-password', trim: false,
      hint: d?.has_bind_password ? 'Пароль сохранён. Оставьте пустым, чтобы не менять. При смене контроллера, порта, шифрования, сертификата или учётной записи введите заново.' : 'Хранится зашифрованным и никогда не показывается.' },
    { name: 'ca_cert', type: 'textarea', label: 'Корневой сертификат домена', mono: true, rows: 3, placeholder: '-----BEGIN CERTIFICATE-----', hint: 'Чтобы убедиться, что отвечает настоящий контроллер. На контроллере выполните certutil -ca.cert ca.cer и certutil -encode ca.cer ca.txt, откройте ca.txt в Блокноте и вставьте весь текст сюда.' },
    { name: 'allowed_groups', type: 'tags', label: 'Кому можно входить', placeholder: 'VPN Users', hint: 'Группы домена. Пусто — всем сотрудникам. Группа «Пользователи домена» (Domain Users) не подходит: возьмите обычную.' },
    { type: 'more', label: 'Дополнительно' },
    { name: 'name', label: 'Название', required: true, half: true, placeholder: 'Домен corp.example.org' },
    { name: 'kind', type: 'select', label: 'Тип каталога', half: true, options: [{ value: 'ad', label: 'Active Directory' }, { value: 'openldap', label: 'OpenLDAP и совместимые' }] },
    { name: 'base_dn', label: 'Где искать сотрудников (Base DN)', required: true, mono: true, placeholder: 'DC=corp,DC=example,DC=org', hint: isNew ? 'Заполняется само по имени контроллера или учётной записи.' : null },
    { name: 'encryption', type: 'choices', label: 'Шифрование', default: 'ldaps', options: [
      { value: 'ldaps', label: 'LDAPS', icon: 'lock', hint: 'Рекомендуется. Порт 636.' },
      { value: 'starttls', label: 'StartTLS', icon: 'lock', hint: 'Шифрование поверх порта 389.' },
      { value: 'none', label: 'Без шифрования', icon: 'shield-alert', risk: true, hint: 'Пароли идут по сети открытым текстом. Только для изолированной тестовой сети.' },
    ] },
    { name: 'verify_tls', type: 'switch', label: 'Проверять сертификат контроллера', default: true, hint: 'Выключайте только для диагностики: без проверки пароли можно перехватить.' },
    { name: 'port', type: 'number', label: 'Порт', half: true, min: 1, max: 65535, default: 636 },
    { name: 'timeout', type: 'number', label: 'Тайм-аут, с', half: true, min: 1, max: 60, default: 5 },
    { name: 'user_filter', label: 'Фильтр пользователей', mono: true },
    { name: 'login_attribute', label: 'Атрибут логина', mono: true, half: true },
    { name: 'id_attribute', label: 'Атрибут идентификатора', mono: true, half: true },
    { name: 'name_attribute', label: 'Атрибут имени', mono: true, half: true },
    { name: 'email_attribute', label: 'Атрибут почты', mono: true, half: true },
    { name: 'phone_attribute', label: 'Атрибут телефона', mono: true, half: true },
    { name: 'radius_map', type: 'tags', label: 'Атрибуты RADIUS из каталога', mono: true, placeholder: 'ipHostNumber=Framed-IP-Address',
      hint: 'Пары «атрибут каталога=атрибут RADIUS», до 8. Значение сотрудника из каталога уходит в ответ шлюзу, например статический адрес в Framed-IP-Address. Значение, заданное вручную в карточке сотрудника, важнее.' },
    { name: 'priority', type: 'number', label: 'Приоритет', half: true, min: 0, max: 1000, default: 10, hint: 'Меньше — раньше опрашивается.' },
    { name: 'nested_groups', type: 'switch', label: 'Учитывать вложенные группы', default: true },
    { name: 'password_change', type: 'switch', label: 'Смена пароля в личном кабинете', hint: 'Сотрудник после подтверждения входа меняет свой доменный пароль, в том числе истёкший. Нужно шифрование.' },
    { name: 'password_reset', type: 'switch', label: 'Сброс забытого пароля', hint: 'На странице входа появится «Не помню пароль»: сотрудник подтверждает себя телефоном или кодом и задаёт новый пароль. Учётной записи домена нужны права «Сброс пароля» и запись lockoutTime. Для администраторов сброс всегда закрыт.' },
    { name: 'netbios', label: 'Краткое имя домена', mono: true, half: true, placeholder: 'CORP', hint: 'То, что пишут перед обратной чертой: ДОМЕН\\логин. Пусто — первая часть Base DN. Нужно для почты ActiveSync.' },
    { name: 'kerberos', type: 'switch', label: 'Вход в кабинет по учётной записи Windows', hint: 'Сотрудник на доменном компьютере входит без пароля; второй фактор спрашивается как обычно. Нужен keytab ниже. Настройка службы — в вики, раздел «Вход по Kerberos».' },
    { name: 'kerberos_realm', label: 'Область Kerberos (realm)', mono: true, half: true, placeholder: 'CORP.EXAMPLE.ORG', hint: 'Обычно имя домена прописными буквами. Билеты из других областей отклоняются.' },
    { type: 'node', node: keytabField },
    { name: 'enabled', type: 'switch', label: 'Каталог включён', default: true },
  ];
  formDialog({
    title: isNew ? 'Подключить домен' : `Изменить: ${d.name}`, size: 'lg', fields, submitLabel: isNew ? 'Подключить' : 'Сохранить',
    values: d ? { ...d, ca_cert: d.ca_cert || '' } : { kind: 'ad', ...KIND_DEFAULTS.ad },
    onReady(f) {
      const c = f.controls;
      // имя домена известно из имени контроллера (dc1.corp.example.org) или учётной записи (svc@corp.example.org)
      let auto = null;
      const guess = () => {
        const fqdn = c.hosts.getValue().find((x) => /[a-z]/i.test(x) && x.split('.').length > 2);
        const domain = (fqdn ? fqdn.split('.').slice(1).join('.') : c.bind_dn.value.split('@')[1] || '').trim().toLowerCase();
        if (!domain) return;
        const next = { base_dn: domain.split('.').map((x) => `DC=${x}`).join(','), name: `Домен ${domain}` };
        for (const k of Object.keys(next)) if (!c[k].value || c[k].value === auto?.[k]) c[k].value = next[k];
        auto = next;
      };
      if (isNew) for (const x of [c.hosts, c.bind_dn]) x.addEventListener('focusout', guess);
      c.encryption.addEventListener('change', () => {
        const enc = c.encryption.getValue();
        if (['636', '389', ''].includes(c.port.value)) c.port.value = enc === 'ldaps' ? '636' : '389';
      });
      c.kind.addEventListener('change', () => {
        const next = KIND_DEFAULTS[c.kind.value], prev = KIND_DEFAULTS[c.kind.value === 'ad' ? 'openldap' : 'ad'];
        for (const [k, v] of Object.entries(next)) if (!c[k].value || c[k].value === prev[k]) c[k].value = v;
      });
    },
    async onSubmit(v) {
      const body = { ...v, ca_cert: v.ca_cert || null };
      if (!v.bind_password) delete body.bind_password;
      body.kerberos_keytab = keytab.files[0] ? await fileBase64(keytab.files[0]) : null;
      const res = isNew ? await post('/ldap', body) : await put(`/ldap/${d.id}`, body);
      if (isNew) setTimeout(() => diagnose(res)); else toast('Изменения сохранены');   // проверяем сразу: форма закроется, и откроется окно с шагами
      reload();
      return res;
    },
  });
}
