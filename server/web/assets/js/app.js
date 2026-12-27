// Точка входа: сессия, оболочка, хэш-роутинг (#/users/<id>), права разделов.
import { get, post, setCsrf, onSessionLost } from './api.js';
import { h, icon, brandMark, iconButton, button, empty, themeSwitch, errorState, clear, toast, fill, actionMenu, formDialog, PASSWORD_FIELDS, passwordErrors, changePassword } from './ui.js';
import { renderLogin } from './views/login.js';
import { overview } from './views/overview.js';
import { usersList, userCard } from './views/users.js';
import { groupsPage, devicesPage } from './views/access.js';
import { resourcesPage, radiusPage, apiClientsPage, ldapPage } from './views/integrations.js';
import { ldapProxyPage } from './views/ldapproxy.js';
import { vpnPage } from './views/vpn.js';
import { gatewayPage } from './views/gateway.js';
import { serversPage } from './views/servers.js';
import { messengersPage } from './views/messengers.js';
import { smsPage } from './views/sms.js';
import { notificationsPage } from './views/notifications.js';
import { publicationPage } from './views/publication.js';
import { rolesPage } from './views/roles.js';
import { brandingPage } from './views/branding.js';
import { policiesPage, historyPage, problemsPage, auditPage, diagnosticsPage } from './views/control.js';

const app = document.getElementById('app');
const state = { me: null, perms: new Set() };
export const can = (perm) => state.perms.has('*') || state.perms.has(perm);

// Шесть разделов по задачам администратора; внутри раздела — вкладки. Видны только разрешённые роли.
const NAV = [
  { label: 'Обзор', icon: 'layout-dashboard', tabs: [{ path: '/', perm: 'system:read' }] },
  { label: 'Сотрудники', icon: 'users', tabs: [
    { path: '/users', label: 'Пользователи', perm: 'users:read' },
    { path: '/groups', label: 'Группы', perm: 'groups:read' },
    { path: '/devices', label: 'Телефоны', perm: 'devices:read' },
    { path: '/roles', label: 'Роли администраторов', perm: 'admins:read' },
  ] },
  { label: 'Что защищаем', icon: 'shield-check', tabs: [
    { path: '/resources', label: 'Все ресурсы', perm: 'resources:read' },
    { path: '/gateway', label: 'Веб-шлюз', perm: 'resources:read', whole: true },
    { path: '/vpn', label: 'Встроенный VPN', perm: 'resources:read', whole: true },
    { path: '/radius', label: 'VPN-шлюзы', perm: 'radius:read' },
    { path: '/ldap-proxy', label: 'Программы по LDAP', perm: 'ldap:read', whole: true },
    { path: '/servers', label: 'Серверы', perm: 'resources:read', whole: true },
    { path: '/api-clients', label: 'Ключи API', perm: 'apiclients:read' },
  ] },
  { label: 'Правила входа', icon: 'list-checks', tabs: [{ path: '/policies', perm: 'policies:read' }] },
  { label: 'История', icon: 'history', tabs: [
    { path: '/history', label: 'Входы', perm: 'requests:read' },
    { path: '/problems', label: 'Проблемы входа', perm: 'requests:read' },
    { path: '/audit', label: 'Действия администраторов', perm: 'audit:read' },
  ] },
  { label: 'Настройки', icon: 'waypoints', tabs: [
    { path: '/ldap', label: 'Домен (AD)', perm: 'ldap:read' },
    { path: '/messengers', label: 'Telegram и MAX', perm: 'resources:read', whole: true },
    { path: '/sms', label: 'Код по SMS', perm: 'resources:read', whole: true },
    { path: '/notifications', label: 'Уведомления', perm: 'system:read' },
    { path: '/branding', label: 'Вид страниц входа', perm: 'system:read' },
    { path: '/publication', label: 'Адреса', perm: 'system:read' },
    { path: '/diagnostics', label: 'Проверка системы', perm: 'system:read' },
  ] },
];
// whole — раздел про всю организацию: роли, ограниченной группами, сервер его не отдаёт
const allowedTabs = (s) => s.tabs.filter((x) => can(x.perm) && !(x.whole && state.me.group_scope));
const firstAllowed = () => NAV.map((s) => ({ label: s.label, path: allowedTabs(s)[0]?.path })).find((s) => s.path);

const ROUTES = [
  ['/', overview, 'system:read'],
  ['/users', usersList, 'users:read'],
  ['/users/:id', userCard, 'users:read'],
  ['/groups', groupsPage, 'groups:read'],
  ['/devices', devicesPage, 'devices:read'],
  ['/roles', rolesPage, 'admins:read'],
  ['/branding', brandingPage, 'system:read'],
  ['/resources', resourcesPage, 'resources:read'],
  ['/gateway', gatewayPage, 'resources:read'],
  ['/vpn', vpnPage, 'resources:read'],
  ['/servers', serversPage, 'resources:read'],
  ['/messengers', messengersPage, 'resources:read'],
  ['/sms', smsPage, 'resources:read'],
  ['/notifications', notificationsPage, 'system:read'],
  ['/radius', radiusPage, 'radius:read'],
  ['/ldap-proxy', ldapProxyPage, 'ldap:read'],
  ['/api-clients', apiClientsPage, 'apiclients:read'],
  ['/ldap', ldapPage, 'ldap:read'],
  ['/publication', publicationPage, 'system:read'],
  ['/policies', policiesPage, 'policies:read'],
  ['/history', historyPage, 'requests:read'],
  ['/problems', problemsPage, 'requests:read'],
  ['/audit', auditPage, 'audit:read'],
  ['/diagnostics', diagnosticsPage, 'system:read'],
];

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [path, qs = ''] = raw.split('?');
  return { path: path || '/', query: new URLSearchParams(qs) };
}
function match(path) {
  for (const [pattern, view, perm] of ROUTES) {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '/?$');
    const m = path.match(re);
    if (m) return { view, perm, pattern, params: Object.fromEntries(keys.map((k, i) => [k, decodeURIComponent(m[i + 1])])) };
  }
  return null;
}

// ------------------------------------------------------------------ оболочка
let shell, mainEl, navLinks = [], menuBtn, firstRender = true, routeAbort = null, prevHash = '', curHash = '';

function buildShell() {
  const me = state.me;
  const initials = (me.display_name || me.login).split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase();
  navLinks = [];
  const nav = h('nav', { class: 'nav', 'aria-label': 'Разделы' });
  nav.append(h('ul', null, NAV.filter((s) => allowedTabs(s).length).map((s) => {
    const a = h('a', { href: '#' + allowedTabs(s)[0].path }, icon(s.icon), s.label);
    navLinks.push([s, a]);
    return h('li', null, a);
  })));
  const closeBtn = iconButton('x', 'Закрыть меню', () => toggleNav(false));
  const sidebar = h('aside', { class: 'sidebar', id: 'sidebar', 'aria-label': 'Навигация' },
    h('div', { class: 'side-head' }, h('a', { class: 'brand', href: '#/' }, brandMark(), 'MFA Gate'), closeBtn),
    nav,
    h('div', { class: 'side-foot' },
      insecureHttp() ? h('a', { class: 'http-note', href: HTTPS_DOCS, target: '_blank', rel: 'noopener noreferrer' }, icon('lock-open'),
        h('span', { text: 'Соединение без HTTPS — только для изолированной сети' }), h('span', { class: 'hn-more', text: 'Как включить HTTPS' })) : null,
      actionMenu([
        me.source === 'local' ? { label: 'Сменить пароль', icon: 'key-round', onSelect: passwordDialog } : null,
        me.source === 'local' ? '-' : null,
        { label: 'Выйти', icon: 'log-out', onSelect: logout },
      ], 'Меню профиля', h('button', { class: 'who who-btn', title: `${me.display_name || me.login} (${me.login}) — меню профиля` },
        h('span', { class: 'avatar', 'aria-hidden': 'true', text: initials }),
        h('span', { class: 'who-text' }, h('span', { class: 'who-name', text: me.display_name || me.login }), h('span', { class: 'who-role', text: me.role_label || me.role })),
        icon('chevron-down'))),
      h('div', { class: 'side-row' }, themeSwitch(),
        h('a', { class: 'icon-btn', href: '/api/docs', target: '_blank', rel: 'noopener noreferrer', 'aria-label': 'Документация API для интеграторов (откроется в новой вкладке)', title: 'Документация API (Swagger)' }, icon('book-open')))));
  menuBtn = iconButton('menu', 'Открыть меню', () => toggleNav(true), { 'aria-controls': 'sidebar', 'aria-expanded': 'false' });
  mainEl = h('main', { class: 'content', id: 'main', tabindex: '-1' });
  const skip = h('a', { class: 'skip', href: '#main', text: 'Перейти к содержимому', on: { click: (e) => { e.preventDefault(); mainEl.focus(); } } });
  shell = h('div', { class: 'shell' }, skip, sidebar,
    h('div', { class: 'scrim', on: { click: () => toggleNav(false) } }),
    h('div', { class: 'main' }, h('header', { class: 'topbar' }, menuBtn, h('a', { class: 'brand', href: '#/' }, brandMark(), 'MFA Gate')), mainEl));
  shell.addEventListener('keydown', (e) => { if (e.key === 'Escape' && shell.classList.contains('nav-open')) { toggleNav(false); } });
  fill(app, shell);
  app.removeAttribute('aria-busy');
}

// Первичная установка открывается по http://IP:порт. Петлевой адрес (SSH-туннель) не предупреждаем: трафик не выходит в сеть.
const HTTPS_DOCS = 'https://github.com/calleograph/mfa-gate#https';
const insecureHttp = () => location.protocol === 'http:' && !/^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(location.hostname);

function passwordDialog() {
  formDialog({
    title: 'Смена пароля', subtitle: 'Остальные сеансы этой учётной записи завершатся. Текущий останется открытым.',
    fields: PASSWORD_FIELDS, submitLabel: 'Сменить пароль', size: 'sm',
    async onSubmit(v, f) {
      const bad = passwordErrors(v);
      if (bad.length) { f.setErrors(bad); return false; }
      await changePassword(v);
      toast('Пароль изменён. Другие сеансы этой учётной записи завершены.');
    },
  });
}

function toggleNav(open) {
  const wasOpen = shell.classList.contains('nav-open');
  if (open === wasOpen) return;
  shell.classList.toggle('nav-open', open);
  menuBtn.setAttribute('aria-expanded', String(open));
  if (open) shell.querySelector('#sidebar .icon-btn').focus();
  else if (window.matchMedia('(max-width: 1023px)').matches) menuBtn.focus();
}

async function render() {
  if (!state.me) return;
  const { path, query } = parseHash();
  if (location.hash !== curHash) { prevHash = curHash; curHash = location.hash; }
  routeAbort?.abort();
  routeAbort = new AbortController();
  const here = '/' + (path.split('/')[1] || '');
  const section = NAV.find((s) => s.tabs.some((x) => x.path === here));
  navLinks.forEach(([s, a]) => (s === section ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  if (shell.classList.contains('nav-open')) { shell.classList.remove('nav-open'); menuBtn.setAttribute('aria-expanded', 'false'); }
  const tabs = section ? allowedTabs(section) : [];
  const view = h('div', { class: 'view' });
  fill(mainEl, tabs.length > 1 ? h('nav', { class: 'tabs', 'aria-label': section.label }, tabs.map((x) => h('a', { href: '#' + x.path, 'aria-current': x.path === here ? 'page' : null, text: x.label }))) : null, view);
  mainEl.querySelector('.tabs [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  const m = match(path);
  const ctx = {
    main: view, query, params: m?.params || {}, signal: routeAbort.signal, can, me: state.me, prev: prevHash,
    navigate: (hash) => { location.hash = hash; },
    // фильтры и страница — в адресе без новой записи истории; «назад» ведёт на предыдущий раздел
    setQuery(obj) {
      const qs = new URLSearchParams(Object.entries(obj).filter(([, v]) => v !== '' && v !== null && v !== undefined && v !== 1 && v !== '1'));
      history.replaceState(null, '', '#' + path + ([...qs].length ? '?' + qs : ''));
      curHash = location.hash;
    },
    reload: render,
  };
  if (!m) {
    setTitle('Не найдено');
    view.append(empty({ iconName: 'circle-alert', title: 'Такой страницы нет', text: 'Проверьте адрес или вернитесь на обзор.', action: button('На обзор', { href: '#/' }) }));
  } else if (m.perm && !can(m.perm)) {
    setTitle('Нет доступа');
    const first = firstAllowed();
    view.append(empty({ iconName: 'lock', title: 'Раздел недоступен для вашей роли', text: `Нужно право ${m.perm}. Его выдаёт главный администратор.`, action: first ? button(first.label, { href: '#' + first.path }) : null }));
  } else {
    try { await m.view(ctx); } catch (err) {
      if (err?.name === 'AbortError') return;
      console.error(err);
      if (err?.status === 401) return;
      clear(view).append(errorState(err, render));
    }
  }
  if (!firstRender) { const h1 = mainEl.querySelector('h1'); if (h1) { h1.tabIndex = -1; h1.focus({ preventScroll: true }); } window.scrollTo(0, 0); }
  firstRender = false;
}
export const setTitle = (t) => { document.title = `${t} — MFA Gate`; };

async function logout() {
  try { await post('/auth/logout'); } catch { /* сессия уже закрыта */ }
  state.me = null;
  setCsrf('');
  showLogin();
}

function showLogin(message) {
  state.me = null;
  setTitle('Вход');
  renderLogin(app, { onDone: start, message, themeSwitch });
  app.removeAttribute('aria-busy');
}

function start(me) {
  state.me = me;
  state.perms = new Set(me.permissions || []);
  setCsrf(me.csrf);
  buildShell();
  firstRender = true;
  // администратор без права на обзор попадает в первый доступный раздел
  if (!location.hash || location.hash === '#/' || location.hash === '#') {
    if (!can('system:read')) { const first = firstAllowed(); if (first) { location.replace('#' + first.path); return; } }
  }
  render();
}

onSessionLost(() => {
  if (!state.me) return;
  toast('Сессия завершилась — войдите снова', 'warning');
  showLogin();
});
window.addEventListener('hashchange', render);

(async function boot() {
  try {
    const me = await get('/auth/me');
    if (me.mfa_passed) start(me); else showLogin();
  } catch (err) {
    if (err.status === 401) showLogin();
    else { app.removeAttribute('aria-busy'); fill(app, h('main', { class: 'content' }, errorState(err, () => location.reload()))); }
  }
})();
