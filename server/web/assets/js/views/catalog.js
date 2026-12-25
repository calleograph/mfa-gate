// «Добавить ресурс»: каталог того, что можно защитить. Плитка сразу открывает нужную форму — знать про RADIUS и ключи API заранее не надо.
import { get, post } from '../api.js';
import { h, icon, button, modal, formDialog, secretDialog, secretBox, notice, toast, toastError } from '../ui.js';
import { radiusFields, radiusBody } from './integrations.js';
import { connectServer } from './servers.js';

const WIKI = 'https://github.com/calleograph/mfa-gate/wiki/';
const VPN_GUIDE = 'Подключение-VPN';

const SITES = [
  { icon: 'fingerprint', title: 'OpenID Connect', text: 'В настройках сайта есть «OpenID Connect», «OIDC» или «OAuth 2.0».', open: (d) => ssoForm(d, 'oidc') },
  { icon: 'key-round', title: 'SAML 2.0', text: 'В настройках сайта есть «SAML», «IdP» или «единый вход (SSO)».', open: (d) => ssoForm(d, 'saml') },
  { icon: 'braces', title: 'Своё приложение', text: 'Разработчики добавят проверку входа по REST API.', perm: 'apiclients:write', open: apiForm },
];
const gateway = (title, text, guide = VPN_GUIDE) => ({ icon: 'router', title, text, perm: 'radius:write', open: (d) => radiusForm(d, title, guide) });
const VPN = [
  { icon: 'globe-lock', title: 'VPN этого сервера', text: 'Своя программа для Windows, macOS, Linux и Android. Отдельный шлюз не нужен.', open: () => { location.hash = '#/vpn'; } },
  gateway('MikroTik', 'L2TP, SSTP и OpenVPN на RouterOS 7.', 'Подключение-MikroTik'),
  gateway('Cisco ASA', 'AnyConnect и IPsec.'),
  gateway('FortiGate', 'SSL VPN и IPsec.'),
  gateway('Check Point', 'Remote Access VPN.'),
  gateway('UserGate', 'VPN и портал.'),
  gateway('NGate', 'TLS VPN.'),
  gateway('С-Терра', 'IPsec-шлюз.'),
  gateway('Huawei USG', 'SSL VPN и L2TP.'),
  { icon: 'terminal', title: 'OpenVPN', text: 'Готовый скрипт для своего сервера OpenVPN.', perm: 'apiclients:write', open: (d) => apiForm(d, 'OpenVPN', 'Подключение-OpenVPN', 'vpn') },
  gateway('Windows Server', 'Служба RRAS, если клиенты передают пароль по PAP.'),
  gateway('VMware Horizon', 'Виртуальные рабочие столы.'),
  gateway('Citrix Gateway', 'Приложения и рабочие столы.'),
  gateway('Другой шлюз', 'Любое устройство с RADIUS и способом PAP.'),
];
const SERVERS = [
  { icon: 'terminal', title: 'Linux', text: 'Вход по SSH.', perm: 'apiclients:write', open: (d) => connectServer(d.reload, 'linux') },
  { icon: 'monitor', title: 'Windows', text: 'Удалённый рабочий стол (RDP) и вход за самим компьютером.', perm: 'apiclients:write', open: (d) => connectServer(d.reload, 'windows') },
  { icon: 'circle-dashed', title: 'Только название', text: 'Чтобы задать правила заранее: подключите к нему что-нибудь позже.', open: (d) => d.openForm() },
];

// d: { ctx, reload, openForm }
export function openCatalog(d) {
  const tile = (x) => h('button', { type: 'button', class: 'choice method', on: { click: () => { m.close(); x.open(d); } } },
    h('span', { class: 'c-title' }, icon(x.icon), x.title), h('span', { class: 'c-text', text: x.text }));
  const group = (title, hint, items) => {
    const shown = items.filter((x) => !x.perm || d.ctx.can(x.perm));
    return shown.length ? h('section', { class: 'stack-s' }, h('div', { class: 'form-section' }, h('h3', { text: title }), h('p', { text: hint })), h('div', { class: 'choices' }, shown.map(tile))) : null;
  };
  const m = modal({ title: 'Что защищаем?', subtitle: 'Выберите — откроется нужная форма и подсказки', size: 'lg', body: h('div', { class: 'stack' },
    group('Сайты', 'Сотрудник входит на сайт через личный кабинет: один вход на все сайты.', SITES),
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
    values: title === 'Другой шлюз' ? {} : { name: title },
    async onSubmit(v) {
      const res = await post('/radius-clients', radiusBody(v));
      const { hostname } = new URL(await publicUrl());
      const port = await get('/system/publication').then((p) => p.items.find((x) => x.id === 'radius').address).catch(() => 'UDP 1812');
      secretDialog({ title: `«${res.name}»: настройте шлюз`, intro: 'Укажите на шлюзе сервер RADIUS с этими параметрами. Способ проверки пароля — PAP, время ожидания ответа — не меньше 60 секунд.',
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
        { label: 'Адрес API', value: `${await publicUrl()}/api/v1` }, { label: 'Идентификатор ключа (key_id)', value: key.key_id }, { label: 'Секрет', value: key.secret }] });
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

export const ssoFields = (protocol) => [
  { name: 'name', label: 'Название', required: true, placeholder: 'Портал заявок', hint: 'Его увидит сотрудник на странице входа и в личном кабинете.' },
  protocol === 'saml' ? { name: 'client_id', label: 'Entity ID сайта', required: true, mono: true, placeholder: 'https://portal.example.org/saml/metadata', hint: 'Другие названия: Audience, SP Entity ID, идентификатор поставщика услуг. Скопируйте из настроек сайта без изменений.' } : null,
  { name: 'redirect_uris', type: 'tags', label: protocol === 'saml' ? 'Адрес ACS' : 'Адрес возврата (redirect URI)', required: true, mono: true, validate: urlCheck,
    placeholder: protocol === 'saml' ? 'https://portal.example.org/saml/acs' : 'https://portal.example.org/oauth/callback',
    hint: 'Скопируйте из настроек сайта: сверяется буква в букву. Enter добавляет ещё один.' },
  { name: 'launch_url', label: 'Адрес сайта', mono: true, placeholder: 'https://portal.example.org/', hint: 'Необязательно. С ним в личном кабинете сотрудника появится плитка сайта.' },
  protocol === 'saml' ? { name: 'name_id', type: 'choices', label: 'Как сайт узнаёт сотрудника', default: 'login', options: [
    { value: 'login', label: 'По логину', icon: 'user-round', hint: 'ivanov' }, { value: 'email', label: 'По почте', icon: 'send', hint: 'ivanov@example.org. Без почты в профиле вход не пройдёт.' }] }
    : { name: 'public', type: 'switch', label: 'Сайт без серверной части', default: false, hint: 'Для приложений, которые целиком работают в браузере или на телефоне: вместо секрета — PKCE.' },
  { name: 'description', label: 'Описание', type: 'textarea', rows: 2 },
  { name: 'enabled', type: 'switch', label: 'Вход разрешён', default: true },
].filter(Boolean);

export const ssoBody = (v, protocol) => ({ name: v.name, kind: 'app', description: v.description || '', enabled: v.enabled,
  sso: { protocol, client_id: v.client_id || '', redirect_uris: v.redirect_uris, launch_url: v.launch_url || '', public: Boolean(v.public), name_id: v.name_id || 'login' } });

function ssoForm({ reload }, protocol) {
  formDialog({
    title: protocol === 'saml' ? 'Подключить сайт по SAML' : 'Подключить сайт по OpenID Connect', submitLabel: 'Подключить',
    fields: [{ type: 'node', node: guideLink('Единый-вход-на-сайты') }, ...ssoFields(protocol)],
    async onSubmit(v) {
      const res = await post('/resources', ssoBody(v, protocol));
      toast('Сайт подключён');
      siteParams(res, res.secret);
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
      row('Адрес метаданных (если сайт умеет их читать, остальное не нужно)', `${me}/sso/saml/metadata`), row('Entity ID (Issuer, издатель)', me), row('Адрес входа (SSO URL)', `${me}/sso/saml`),
      h('div', { class: 'btn-row' }, button('Скачать сертификат', { size: 'sm', iconName: 'download', href: '/sso/saml/certificate' }), button('Скачать метаданные', { size: 'sm', iconName: 'download', href: '/sso/saml/metadata' })),
      h('p', { class: 'hint', text: 'Атрибуты сотрудника: login, name, email, groups.' }),
    ] : [
      row('Издатель (Issuer, Discovery URL)', me), row('Идентификатор клиента (Client ID)', r.sso.client_id),
      secret ? [row('Секрет клиента (Client Secret)', secret), notice('warning', 'Секрет показывается один раз. Потеряли — выпустите новый в меню сайта.')]
        : h('p', { class: 'hint', text: r.sso.public ? 'Секрета нет: сайт должен использовать PKCE (S256).' : 'Секрет был показан при подключении. Потерян — выпустите новый в меню сайта.' }),
      h('details', null, h('summary', { text: 'Сайт просит каждый адрес отдельно' }), h('div', { class: 'stack-s' },
        row('Адрес входа (Authorization)', `${me}/sso/authorize`), row('Адрес токена (Token)', `${me}/sso/token`), row('Сведения о сотруднике (UserInfo)', `${me}/sso/userinfo`), row('Ключи подписи (JWKS)', `${me}/sso/jwks.json`))),
      h('p', { class: 'hint', text: 'Области (scope): openid profile email groups. Логин приходит в preferred_username, группы — в groups.' }),
    ]) });
  done.addEventListener('click', () => m.close());
}
