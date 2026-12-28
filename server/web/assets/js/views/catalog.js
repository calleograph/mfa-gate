// «Добавить ресурс»: каталог того, что можно защитить. Плитка сразу открывает нужную форму — знать про RADIUS и ключи API заранее не надо.
import { get, post } from '../api.js';
import { h, icon, button, modal, formDialog, secretDialog, secretBox, notice, toast, toastError } from '../ui.js';
import { radiusFields, radiusBody, radiusReady } from './integrations.js';
import { connectServer } from './servers.js';
import { RESOURCE_PROTOCOL } from '../labels.js';

const WIKI = 'https://github.com/calleograph/mfa-gate/wiki/';
const VPN_GUIDE = 'Подключение-VPN';

const SITES = [
  { icon: 'fingerprint', title: 'OpenID Connect', text: 'В настройках сайта есть «OpenID Connect», «OIDC» или «OAuth 2.0».', open: (d) => ssoForm(d, 'oidc') },
  { icon: 'key-round', title: 'SAML 2.0', text: 'В настройках сайта есть «SAML», «IdP» или «единый вход (SSO)».', open: (d) => ssoForm(d, 'saml') },
  { icon: 'braces', title: 'Своё приложение', text: 'Разработчики добавят проверку входа по REST API.', perm: 'apiclients:write', open: apiForm },
];
// через веб-шлюз: сотрудник открывает их из интернета в обычном браузере
const PUBLISHED = [
  { icon: 'app-window', title: 'Внутренний сайт', text: 'Портал, Вики, 1С: откроется из интернета после входа со вторым фактором.', open: (d) => ssoForm(d, 'web') },
  { icon: 'send', title: 'Почта Outlook (OWA)', text: 'Веб-почта Exchange: наружу открыты только её разделы.', open: (d) => ssoForm(d, 'web', { name: 'Почта', launch_url: '/owa/', paths: ['/owa/*', '/ecp/*'], category: 'Почта' }) },
  { icon: 'monitor', title: 'Windows в браузере', text: 'Удалённый рабочий стол без программ и VPN.', open: (d) => ssoForm(d, 'rdp') },
  { icon: 'terminal', title: 'Linux в браузере', text: 'Терминал SSH без программ и VPN.', open: (d) => ssoForm(d, 'ssh') },
];
const gateway = (title, text, guide = VPN_GUIDE) => ({ icon: 'router', title, text, perm: 'radius:write', open: (d) => radiusForm(d, title, guide) });
const VPN = [
  { icon: 'globe-lock', title: 'VPN этого сервера', text: 'Своя программа для Windows, macOS, Linux и Android. Отдельный шлюз не нужен.', open: () => { location.hash = '#/vpn'; } },
  gateway('MikroTik', 'L2TP, SSTP и OpenVPN на RouterOS 7.', 'Подключение-MikroTik'),
  gateway('Cisco ASA', 'AnyConnect и IPsec.', 'VPN-Cisco-ASA'),
  gateway('FortiGate', 'SSL VPN и IPsec.', 'VPN-FortiGate'),
  gateway('Check Point', 'Remote Access VPN.', 'VPN-Check-Point'),
  gateway('UserGate', 'VPN и портал.', 'VPN-UserGate'),
  gateway('NGate', 'TLS VPN.', 'VPN-NGate'),
  gateway('С-Терра', 'IPsec-шлюз.', 'VPN-С-Терра'),
  gateway('Huawei USG', 'SSL VPN и L2TP.', 'VPN-Huawei-USG'),
  { icon: 'terminal', title: 'OpenVPN', text: 'Готовый скрипт для своего сервера OpenVPN.', perm: 'apiclients:write', open: (d) => apiForm(d, 'OpenVPN', 'Подключение-OpenVPN', 'vpn') },
  gateway('Windows Server', 'VPN службы маршрутизации и удалённого доступа (RRAS).', 'VPN-Windows-Server-RRAS'),
  gateway('VMware Horizon', 'Виртуальные рабочие столы.', 'VPN-VMware-Horizon'),
  gateway('Citrix Gateway', 'Приложения и рабочие столы.', 'VPN-Citrix-Gateway'),
  gateway('Другой шлюз', 'Любое устройство с RADIUS.', 'VPN-Другой-шлюз'),
];
const SERVERS = [
  { icon: 'terminal', title: 'Linux', text: 'Вход по SSH.', perm: 'apiclients:write', open: (d) => connectServer(d.reload, 'linux') },
  { icon: 'monitor', title: 'Windows', text: 'Удалённый рабочий стол (RDP) и вход за самим компьютером.', perm: 'apiclients:write', open: (d) => connectServer(d.reload, 'windows') },
  { icon: 'network', title: 'Программа по LDAP', text: 'Умеет проверять вход только в домене по LDAP.', perm: 'ldap:write', open: () => { location.hash = '#/ldap-proxy'; } },
  { icon: 'circle-dashed', title: 'Только название', text: 'Чтобы задать правила заранее: подключите к нему что-нибудь позже.', open: (d) => d.openForm() },
];

// d: { ctx, reload, openForm }
export function openCatalog(d) {
  const tile = (x) => h('button', { type: 'button', class: 'choice method', on: { click: () => { m.close(); x.open(d); } } },
    h('span', { class: 'c-title' }, icon(x.icon), x.title), h('span', { class: 'c-text', text: x.text }));
  const group = (title, hint, items, n) => {
    const shown = items.filter((x) => !x.perm || d.ctx.can(x.perm));
    return shown.length ? h('section', { class: 'stack-s' }, h('div', { class: 'form-section' }, h('h3', { text: title }), h('p', { text: hint })), h('div', { class: 'choices', dataset: n ? { n } : {} }, shown.map(tile))) : null;
  };
  const m = modal({ title: 'Что защищаем?', subtitle: 'Выберите — откроется нужная форма и подсказки', size: 'lg', body: h('div', { class: 'stack' },
    group('Сайты', 'Сотрудник входит на сайт через личный кабинет: один вход на все сайты.', SITES),
    group('Открыть из интернета', 'Сотрудник входит в кабинет, выбирает плитку и работает в браузере. В интернет смотрит только MFA Gate.', PUBLISHED, '2'),
    group('VPN и сеть', 'Шлюз спрашивает MFA Gate, пускать ли сотрудника.', VPN),
    group('Серверы и прочее', 'Второй фактор после пароля сервера.', SERVERS)) });
}

const guideLink = (page) => h('p', { class: 'hint' }, 'Пошаговая инструкция: ', h('a', { href: WIKI + encodeURIComponent(page), target: '_blank', rel: 'noopener noreferrer', text: 'открыть в новой вкладке' }), '.');

// ------------------------------------------------------------------ шлюз с RADIUS
async function radiusForm({ reload }, title, guide) {
  let resources = [];
  try { resources = (await get('/resources')).items; } catch (err) { toastError(err); return; }
  formDialog({
    title: title === 'Другой шлюз' ? 'Подключить шлюз' : `Подключить ${title}`, submitLabel: 'Подключить',
    fields: [{ type: 'node', node: guideLink(guide) }, ...radiusFields({ resources })],
    values: title === 'Другой шлюз' ? {} : { name: title }, onReady: radiusReady,
    async onSubmit(v) {
      const res = await post('/radius-clients', radiusBody(v));
      const { hostname } = new URL(await publicUrl());
      const port = await get('/system/publication').then((p) => p.items.find((x) => x.id === 'radius').address).catch(() => 'UDP 1812');
      secretDialog({ title: `«${res.name}»: настройте шлюз`, intro: `Укажите на шлюзе сервер RADIUS с этими параметрами. ${res.upstream ? 'Способ проверки пароля оставьте прежний' : 'Способ проверки пароля — PAP'}, время ожидания ответа — не меньше 60 секунд.`,
        items: [{ label: 'Сервер RADIUS', value: hostname }, { label: 'Порт (UDP)', value: port.replace(/\D/g, '') }, res.secret ? { label: 'Общий секрет (shared secret)', value: res.secret } : null].filter(Boolean) });
      reload();
    },
  });
}

// ------------------------------------------------------------------ REST API
function apiForm({ reload }, preset = '', guide = 'Интеграция-по-REST-API', kind = 'app') {
  formDialog({
    title: preset ? `Подключить ${preset}` : 'Подключить своё приложение', submitLabel: 'Создать ключ', values: { name: preset },
    fields: [{ type: 'node', node: guideLink(guide) }, { name: 'name', label: 'Название', required: true, placeholder: 'Портал заявок', hint: 'Его увидит сотрудник в запросе на вход.' }],
    async onSubmit(v) {
      const res = await post('/resources', { name: v.name, kind, description: '', enabled: true });
      const key = await post('/api-clients', { name: v.name, scopes: ['auth:write'], resource_id: res.id, allowed_cidrs: [], enabled: true });
      secretDialog({ title: `Ключ для «${v.name}»`, intro: 'Ключ разрешает только проверять вход и привязан к этому ресурсу.', items: [
        // скрипту OpenVPN нужен адрес без /api/v1: путь он добавляет сам
        preset === 'OpenVPN' ? { label: 'MFA_GATE_URL', value: await publicUrl() } : { label: 'Адрес API', value: `${await publicUrl()}/api/v1` }, { label: 'Идентификатор ключа (key_id)', value: key.key_id }, { label: 'Секрет', value: key.secret }] });
      reload();
    },
  });
}

// ------------------------------------------------------------------ единый вход на сайты
// Адреса берём у сервера: панель могут открыть по внутреннему имени, а сайту нужен тот, что записан в токенах
async function discovery() {
  try {
    const res = await fetch('/.well-known/openid-configuration');
    if (res.ok) return await res.json();
  } catch { /* ниже — адрес, с которого открыта панель */ }
  return { issuer: location.origin };
}
const publicUrl = async () => (await discovery()).issuer;

const urlCheck = (v) => (/^https?:\/\/[^\s#]+$/.test(v) ? null : `«${v}» — не адрес вида https://portal.example.org/path`);

const SAML_FIELDS = ['login', 'name', 'first_name', 'last_name', 'email', 'phone', 'groups', 'id'];
const attributeCheck = (v) => { const i = v.indexOf('='), to = v.slice(i + 1).trim(); return i > 0 && (to.startsWith('=') || SAML_FIELDS.includes(to)) ? null : `«${v}» — не вида mail=email`; };
const LAYOUTS = [['en-us-qwerty', 'Английская (США)'], ['ru-ru-qwerty', 'Русская'], ['en-gb-qwerty', 'Английская (Великобритания)'], ['de-de-qwertz', 'Немецкая'], ['failsafe', 'Любая: отправлять символы']];
const pathCheck = (v) => (/^\/\S*$/.test(v) ? null : `«${v}» — не раздел сайта вида /owa/*`);

const webFields = () => [
  { name: 'client_id', label: 'Внешнее имя', required: true, mono: true, half: true, placeholder: 'mail.example.org', hint: 'Запись DNS с этим именем должна вести на веб-шлюз.' },
  { name: 'upstream', label: 'Внутренний адрес', required: true, mono: true, half: true, placeholder: 'https://192.0.2.10', hint: 'Как сайт открывается внутри сети, без пути.' },
  { name: 'launch_url', label: 'Начальная страница', mono: true, half: true, default: '/', hint: 'Откроется по плитке.' },
  { name: 'session_hours', label: 'Войти заново через, часов', type: 'number', min: 1, max: 168, half: true, default: 8 },
];
const webMore = () => [
  { name: 'paths', type: 'tags', label: 'Доступны только разделы', mono: true, validate: pathCheck, placeholder: '/owa/*', hint: 'Пусто — весь сайт.' },
  { name: 'open_paths', type: 'tags', label: 'Разделы без входа', mono: true, validate: pathCheck, placeholder: '/webhook/*', hint: 'Их откроет кто угодно из интернета. Нужны только для запросов от других программ.' },
  { name: 'activesync', type: 'switch', label: 'Почта ActiveSync (телефоны и Outlook)', default: false, hint: 'Путь /Microsoft-Server-ActiveSync открывается без входа в браузере, но пускает только устройства, которые сотрудник одобрил в личном кабинете. Пароль проверяет сам Exchange.' },
  { name: 'send_user', type: 'switch', label: 'Передавать сайту, кто вошёл', default: false, hint: 'Заголовки X-Remote-User, X-Remote-Name, X-Remote-Email, X-Remote-Groups. Сайт должен принимать их только от этого сервера.' },
  { name: 'inner_host', type: 'switch', label: 'Обращаться к сайту по внутреннему имени', default: false, hint: 'Включите, если сайт не отвечает на внешнее имя.' },
  { name: 'verify_tls', type: 'switch', label: 'Проверять сертификат внутреннего сайта', default: true },
  { name: 'ca_cert', type: 'textarea', label: 'Сертификат своего центра сертификации', mono: true, rows: 3, placeholder: '-----BEGIN CERTIFICATE-----', hint: 'Нужен, если сертификат сайта выпустила сама компания.' },
];
const deskFields = (rdp, saved) => [
  { name: 'host', label: 'Адрес компьютера', required: true, mono: true, half: true, placeholder: rdp ? 'pc-12.example.org' : '192.0.2.15' },
  { name: 'port', label: 'Порт', type: 'number', min: 1, max: 65535, half: true, default: rdp ? 3389 : 22 },
  { name: 'login_mode', type: 'choices', label: 'Чей логин и пароль', default: 'ask', options: [
    { value: 'ask', label: 'Вводит сотрудник', icon: 'user-round', hint: 'Каждый входит под своей записью.' }, { value: 'saved', label: 'Одна запись на всех', icon: 'key-round', hint: 'Пароль хранится здесь, сотрудник его не видит.' }] },
  { name: 'username', label: 'Логин', mono: true, half: true },
  rdp ? { name: 'secret', label: 'Пароль', type: 'password', autocomplete: 'new-password', trim: false, half: true, hint: saved ? 'Пусто — оставить прежний.' : null }
    : { name: 'secret', label: 'Пароль или закрытый ключ', type: 'textarea', mono: true, rows: 3, trim: false, hint: saved ? 'Пусто — оставить прежний.' : 'Ключ — целиком, вместе со строками BEGIN и END.' },
];
const deskMore = (rdp) => [
  { name: 'paste_in', type: 'switch', label: 'Можно вставлять текст на компьютер', default: true },
  { name: 'copy_out', type: 'switch', label: 'Можно копировать текст с компьютера', default: false, hint: 'Данные компании попадут на устройство сотрудника.' },
  ...(rdp ? [
    { name: 'sound', type: 'switch', label: 'Звук', default: false },
    { name: 'domain', label: 'Домен', mono: true, half: true, placeholder: 'EXAMPLE', hint: 'Если его нет в логине.' },
    { name: 'layout', type: 'select', label: 'Раскладка клавиатуры', half: true, default: 'en-us-qwerty', options: LAYOUTS.map(([value, label]) => ({ value, label })) },
    { name: 'fingerprint', label: 'Отпечаток сертификата', mono: true, hint: 'SHA-1 или SHA-256, двоеточия не обязательны. Пусто — подлинность компьютера не проверяется.' },
  ] : [{ name: 'host_key', type: 'textarea', label: 'Открытый ключ сервера', mono: true, rows: 2, placeholder: 'ecdsa-sha2-nistp256 AAAA…', hint: 'Вставьте вывод команды ssh-keyscan -t ecdsa,rsa адрес. Пусто — подлинность сервера не проверяется.' }]),
  { name: 'session_hours', label: 'Закрыть сеанс через, часов', type: 'number', min: 1, max: 24, default: 8 },
];

// protocol: oidc | saml | web | rdp | ssh; groups — названия групп для подсказки
export const ssoFields = (protocol, row) => {
  const own = { web: webFields, rdp: () => deskFields(true, row?.sso.desk.has_secret), ssh: () => deskFields(false, row?.sso.desk.has_secret) }[protocol];
  const more = { web: webMore, rdp: () => deskMore(true), ssh: () => deskMore(false) }[protocol];
  return [
    { name: 'name', label: 'Название', required: true, placeholder: { rdp: 'Компьютер бухгалтера', ssh: 'Сервер отчётов', web: 'Внутренний портал' }[protocol] || 'Портал заявок', hint: 'Его увидит сотрудник на странице входа и в личном кабинете.' },
    ...(own ? own() : [
      protocol === 'saml' ? { name: 'client_id', label: 'Entity ID сайта', required: true, mono: true, placeholder: 'https://portal.example.org/saml/metadata', hint: 'Другие названия: Audience, SP Entity ID, идентификатор поставщика услуг. Скопируйте из настроек сайта без изменений.' } : null,
      { name: 'redirect_uris', type: 'tags', label: protocol === 'saml' ? 'Адрес ACS' : 'Адрес возврата (redirect URI)', required: true, mono: true, validate: urlCheck,
        placeholder: protocol === 'saml' ? 'https://portal.example.org/saml/acs' : 'https://portal.example.org/oauth/callback',
        hint: 'Скопируйте из настроек сайта: сверяется буква в букву. Enter добавляет ещё один.' },
      { name: 'launch_url', label: 'Адрес сайта', mono: true, placeholder: 'https://portal.example.org/', hint: 'Необязательно. С ним в личном кабинете сотрудника появится плитка сайта.' },
      protocol === 'saml' ? { name: 'name_id', type: 'choices', label: 'Как сайт узнаёт сотрудника', default: 'login', options: [
        { value: 'login', label: 'По логину', icon: 'user-round', hint: 'ivanov' }, { value: 'email', label: 'По почте', icon: 'send', hint: 'ivanov@example.org. Без почты в профиле вход не пройдёт.' },
        { value: 'id', label: 'По номеру', icon: 'key', hint: 'Постоянный: не меняется при смене логина и почты.' }] }
        : { name: 'public', type: 'switch', label: 'Сайт без серверной части', default: false, hint: 'Для приложений, которые целиком работают в браузере или на телефоне: вместо секрета — PKCE.' },
    ]),
    { name: 'groups', type: 'tags', label: 'Кому доступен', placeholder: 'Бухгалтерия', hint: 'Группы MFA Gate или домена. Остальные не увидят плитку и не войдут. Пусто — всем сотрудникам.' },
    { name: 'category', label: 'Раздел в кабинете', half: true, placeholder: 'Почта и документы', hint: 'Плитки одного раздела стоят рядом.' },
    { name: 'description', label: 'Описание', half: true },
    { name: 'enabled', type: 'switch', label: 'Вход разрешён', default: true },
    ...(protocol === 'saml' ? [{ type: 'more', label: 'Дополнительно' },
      { name: 'attributes', type: 'tags', label: 'Свои имена атрибутов', mono: true, validate: attributeCheck, placeholder: 'mail=email', hint: `Имя у сайта=поле, Enter после каждого. Поля: ${SAML_FIELDS.join(', ')}. Постоянное значение — со вторым знаком равенства: role==user. Пусто — обычные login, name, email, groups.` },
      { name: 'logout_url', label: 'Адрес выхода (SLO)', mono: true, placeholder: 'https://portal.example.org/saml/slo', hint: 'Необязательно: чтобы выход на сайте закрывал и личный кабинет.' }] : []),
    ...(more ? [{ type: 'more', label: 'Дополнительно' }, ...more()] : []),
  ].filter(Boolean);
};

const pick = (v, names) => Object.fromEntries(names.filter((n) => v[n] !== undefined).map((n) => [n, v[n]]));
export const ssoBody = (v, protocol) => {
  const base = { name: v.name, kind: ['rdp', 'ssh'].includes(protocol) ? 'server' : 'app', description: v.description || '', enabled: v.enabled };
  const sso = { protocol, groups: v.groups, category: v.category };
  if (protocol === 'web') return { ...base, sso: { ...sso, client_id: v.client_id, launch_url: v.launch_url, gateway: pick(v, ['upstream', 'session_hours', 'paths', 'open_paths', 'activesync', 'send_user', 'inner_host', 'verify_tls', 'ca_cert']) } };
  if (protocol === 'rdp' || protocol === 'ssh') {
    return { ...base, sso: { ...sso, desk: { ...pick(v, ['host', 'login_mode', 'username', 'paste_in', 'copy_out', 'sound', 'domain', 'layout', 'fingerprint', 'host_key', 'session_hours']), port: v.port || 0, secret: v.secret || null } } };
  }
  return { ...base, sso: { ...sso, client_id: v.client_id || '', redirect_uris: v.redirect_uris, launch_url: v.launch_url || '', public: Boolean(v.public), name_id: v.name_id || 'login',
    attributes: Object.fromEntries((v.attributes || []).map((x) => { const i = x.indexOf('='); return [x.slice(0, i).trim(), x.slice(i + 1).trim()]; })), logout_url: v.logout_url || '' } };
};
// логин и пароль нужны, только когда запись одна на всех
export const ssoReady = (f) => {
  const mode = f.controls.login_mode;
  if (!mode) return;
  const sync = () => ['username', 'secret'].forEach((n) => f.show(n, mode.getValue() === 'saved'));
  mode.addEventListener('change', sync);
  sync();
};

async function ssoForm({ reload }, protocol, values = {}) {
  const published = ['web', 'rdp', 'ssh'].includes(protocol);
  let off = null;
  if (published) {
    try {
      const g = await get('/gateway');
      if (!g.web_url) off = ['Веб-шлюз ещё не включён. Ресурс можно добавить сейчас, а откроется он после команды на сервере:', 'sudo mfagatectl web on gate.example.org'];
      else if (protocol !== 'web' && !g.desktops) off = ['Рабочие столы в браузере ещё не включены. Выполните на сервере:', 'sudo mfagatectl desktops on'];
    } catch (err) { toastError(err); return; }
  }
  let dialog = null;
  const file = protocol === 'saml' ? h('input', { type: 'file', accept: '.xml,text/xml,application/xml', hidden: true, on: { change: async () => {
    try {
      const got = await post('/resources/saml-metadata', { xml: await file.files[0].text() });
      dialog.close();
      ssoForm({ reload }, 'saml', { ...dialog.form.values(), ...got });
      toast('Метаданные прочитаны: проверьте поля');
    } catch (err) { toastError(err); }
    file.value = '';
  } } }) : null;
  dialog = formDialog({
    title: published ? { web: 'Открыть внутренний сайт', rdp: 'Открыть рабочий стол Windows', ssh: 'Открыть терминал Linux' }[protocol] : `Подключить сайт по ${RESOURCE_PROTOCOL[protocol]}`, submitLabel: 'Подключить', size: published ? 'lg' : '',
    fields: [off ? { type: 'node', node: h('div', { class: 'stack-s' }, notice('warning', off[0]), secretBox(off[1], 'Скопировать команду')) } : null,
      { type: 'node', node: guideLink({ web: 'Внутренние-сайты', rdp: 'Рабочий-стол-в-браузере', ssh: 'Рабочий-стол-в-браузере' }[protocol] || 'Единый-вход-на-сайты') },
      file ? { type: 'node', node: h('div', { class: 'stack-s' }, h('div', { class: 'btn-row' }, button('Заполнить из файла метаданных', { size: 'sm', iconName: 'folder-tree', onClick: () => file.click() }), file), h('p', { class: 'hint', text: 'Если сайт даёт скачать метаданные (metadata.xml), вписывать адреса вручную не нужно.' })) } : null,
      ...ssoFields(protocol)].filter(Boolean),
    values, onReady: ssoReady,
    async onSubmit(v) {
      const res = await post('/resources', ssoBody(v, protocol));
      toast(published ? 'Готово: плитка появится в кабинете сотрудников' : 'Сайт подключён');
      if (!published) siteParams(res, res.secret);
      reload();
    },
  });
}

// Что вписать в настройки сайта. secret — только сразу после выпуска
export async function siteParams(r, secret) {
  const d = await discovery();
  const me = d.issuer;
  const row = (label, value) => h('div', { class: 'field' }, h('span', { class: 'label', text: label }), secretBox(value, `Скопировать: ${label}`));
  const done = button('Готово', { kind: 'primary' });
  const m = modal({ title: `Настройки для «${r.name}»`, subtitle: r.sso.protocol === 'saml' ? 'SAML 2.0' : 'OpenID Connect', size: 'lg', dismissible: !secret, actions: [done], body: h('div', { class: 'stack-s' },
    me.startsWith('https:') ? null : notice('warning', 'MFA Gate работает без HTTPS. Многие сайты откажутся от такого входа, а перехватить его в сети легко: сначала настройте HTTPS.'),
    h('p', { class: 'muted', text: 'Перенесите эти значения в настройки входа на самом сайте.' }),
    r.sso.protocol === 'saml' ? [
      row('Адрес метаданных (если сайт умеет их читать, остальное не нужно)', `${me}/sso/saml/metadata`), row('Entity ID (Issuer, издатель)', me), row('Адрес входа (SSO URL)', `${me}/sso/saml`), row('Адрес выхода (SLO URL)', `${me}/sso/saml/logout`),
      h('div', { class: 'btn-row' }, button('Скачать сертификат', { size: 'sm', iconName: 'download', href: '/sso/saml/certificate' }), button('Скачать метаданные', { size: 'sm', iconName: 'download', href: '/sso/saml/metadata' })),
      h('p', { class: 'hint', text: `Атрибуты сотрудника: ${Object.keys(r.sso.attributes || {}).join(', ') || 'login, name, email, groups'}.` }),
    ] : [
      row('Издатель (Issuer, Discovery URL)', me), row('Идентификатор клиента (Client ID)', r.sso.client_id),
      secret ? [row('Секрет клиента (Client Secret)', secret), notice('warning', 'Секрет показывается один раз. Потеряли — выпустите новый в меню сайта.')]
        : h('p', { class: 'hint', text: r.sso.public ? 'Секрета нет: сайт должен использовать PKCE (S256).' : 'Секрет был показан при подключении. Потерян — выпустите новый в меню сайта.' }),
      h('details', null, h('summary', { text: 'Сайт просит каждый адрес отдельно' }), h('div', { class: 'stack-s' },
        row('Адрес входа (Authorization)', `${me}/sso/authorize`), row('Адрес токена (Token)', `${me}/sso/token`), row('Сведения о сотруднике (UserInfo)', `${me}/sso/userinfo`), row('Ключи подписи (JWKS)', `${me}/sso/jwks.json`), row('Адрес выхода (End session)', `${me}/sso/logout`))),
      h('p', { class: 'hint', text: 'Области (scope): openid profile email groups. Логин приходит в preferred_username, группы — в groups.' }),
    ]) });
  done.addEventListener('click', () => m.close());
}
