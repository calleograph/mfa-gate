const $ = (id) => document.getElementById(id);
const view = $('view');
let S = { profiles: [], status: { state: 'disconnected' }, online: false };
let current = null;      // выбранный профиль
let codeStep = false;    // сотрудник выбрал «код»
let logLines = null;
let timer;

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'on') for (const [e, f] of Object.entries(v)) el.addEventListener(e, f);
    else if (k === 'text') el.textContent = v;
    else if (v !== undefined && v !== false) el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.filter(Boolean));
  return el;
}
function icon(name, cls = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', `ic ${cls}`);
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `assets/icons/sprite.svg#${name}`);
  svg.append(use);
  return svg;
}
const btn = (text, kind, click, ic) => h('button', { type: click ? 'button' : 'submit', class: `btn ${kind}`, on: click ? { click } : {} }, ic && icon(ic), text);
const field = (label, input) => h('div', { class: 'field' }, h('label', { for: input.id, text: label }), input);
const alertBox = (text) => text && h('div', { class: 'alert', role: 'alert' }, icon('circle-alert'), h('span', { text }));
const state = (kind, ic, title, text) => h('div', { class: 'state' }, h('div', { class: 'orb', 'data-s': kind }, icon(ic)), h('h1', { text: title }), text && h('p', { text }));
const size = (n = 0) => (n < 1048576 ? `${Math.round(n / 1024)} КБ` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} МБ` : `${(n / 1073741824).toFixed(2)} ГБ`).replace('.', ',');
const clock = (since) => { const s = Math.max(0, Math.floor(Date.now() / 1000 - since)); return [s / 3600, (s / 60) % 60, s % 60].map((x) => String(Math.floor(x)).padStart(2, '0')).join(':'); };
const fact = (k, v, id) => h('div', { class: 'facts-row' }, h('dt', { text: k }), h('dd', { text: v, id }));

let fault = '';
async function add(source) {
  try {
    const r = await source();
    if (!r) return;
    fault = '';
    S.profiles = r.profiles;
    current = r.added;
  } catch (e) { fault = e.message.replace(/^Error invoking remote method '\w+': Error: /, ''); }
  render();
}
const choose = () => add(() => vpn.choose());

function noService() {
  return [state('busy', 'server', 'Запускаем службу VPN', 'Если это длится дольше минуты, перезагрузите компьютер или переустановите программу.')];
}
function noProfile() {
  return [state('off', 'globe-lock', 'Добавьте профиль', 'Файл .ovpn скачивается в личном кабинете MFA Gate. Перетащите его сюда или выберите на компьютере.'), alertBox(fault), btn('Выбрать файл профиля', 'primary', choose, 'plus')];
}
function loginForm() {
  const p = S.profiles.find((x) => x.id === current) ?? S.profiles[0];
  current = p.id;
  const pick = h('select', { class: 'select', id: 'profile', on: { change: () => { current = pick.value; fault = ''; render(); } } }, ...S.profiles.map((x) => h('option', { value: x.id, text: S.profiles.some((y) => y !== x && y.name === x.name) ? `${x.name} — ${x.host}` : x.name, selected: x.id === current })));
  const login = h('input', { class: 'input', id: 'login', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true, maxlength: 256, value: p.login });
  const password = h('input', { class: 'input', id: 'password', type: 'password', autocomplete: 'current-password', required: true, maxlength: 256 });
  const eye = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Показать пароль', on: { click: () => { const open = password.type === 'password'; password.type = open ? 'text' : 'password'; eye.setAttribute('aria-label', open ? 'Скрыть пароль' : 'Показать пароль'); eye.replaceChildren(icon(open ? 'eye-off' : 'eye')); } } }, icon('eye'));
  const drop = async () => { S.profiles = (await vpn.remove(current)).profiles; current = null; render(); };
  const f = h('form', { class: 'panel card', on: { submit: (e) => {
    e.preventDefault();
    p.login = login.value.trim();
    fault = '';
    vpn.connect({ id: current, login: p.login, password: password.value });
  } } },
    h('div', { class: 'field' }, h('label', { for: 'profile', text: 'Подключение' }), h('div', { class: 'row' }, pick,
      h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Добавить профиль', title: 'Добавить профиль', on: { click: choose } }, icon('plus')),
      h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Удалить профиль', title: 'Удалить профиль', on: { click: drop } }, icon('trash-2')))),
    field('Логин', login), h('div', { class: 'field' }, h('label', { for: 'password', text: 'Пароль' }), h('div', { class: 'secret' }, password, eye)),
    alertBox(fault || S.status.error), btn('Подключиться', 'primary'));
  queueMicrotask(() => (p.login ? password : login).focus());
  return [state('off', 'globe-lock', 'Не подключено', 'Логин и пароль — как на рабочем компьютере'), f];
}
const ASK = {
  push: ['smartphone', 'Запрос на телефон', 'Одно касание в приложении MFA Gate'],
  telegram: ['send', 'Telegram', 'Кнопка в сообщении бота компании'],
  max: ['message-circle', 'MAX', 'Кнопка в сообщении бота компании'],
  sms: ['message-circle', 'Код по SMS', 'Придёт на номер, который знает администратор'],
};
function challenge() {
  const m = S.status.methods ?? ['totp'];
  const asks = m.filter((x) => ASK[x]);
  if (!codeStep && asks.length) {
    const opt = (ic, title, text, click) => h('button', { type: 'button', class: 'pick', on: { click } }, icon(ic), h('span', {}, h('strong', { text: title }), h('span', { text })));
    return [state('off', 'shield-check', 'Подтвердите, что это вы', 'Пароль верный. Выберите второй фактор.'),
      h('div', { class: 'panel card' }, ...asks.map((x) => opt(...ASK[x], () => vpn.answer(x))), m.includes('totp') && opt('key-round', 'Код из приложения', 'Шесть цифр из аутентификатора', () => { codeStep = true; render(); })),
      btn('Отмена', 'ghost', () => vpn.disconnect())];
  }
  const code = h('input', { class: 'input code', id: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, pattern: '[0-9]{6}', required: true, title: 'Шесть цифр' });
  code.addEventListener('input', () => { code.value = code.value.replace(/\D/g, ''); if (code.value.length === 6) f.requestSubmit(); });
  const f = h('form', { class: 'panel card', on: { submit: (e) => { e.preventDefault(); if (/^\d{6}$/.test(code.value)) vpn.answer(code.value); } } }, field('Код из шести цифр', code), btn('Подтвердить', 'primary'));
  queueMicrotask(() => code.focus());
  return [state('off', 'key-round', 'Введите код', m.includes('sms_code') ? S.status.text : 'Откройте приложение-аутентификатор на телефоне'), f, asks.length ? btn('Другой способ', 'ghost', () => { codeStep = false; render(); }, 'arrow-left') : btn('Отмена', 'ghost', () => vpn.disconnect())];
}
function connected() {
  const s = S.status;
  const p = S.profiles.find((x) => x.id === s.profile);
  return [state('connected', 'shield-check', 'Подключено', p?.name), alertBox(s.error),
    h('dl', { class: 'panel card' }, fact('Логин', s.login), fact('Ваш адрес', s.ip), fact('Время', clock(s.since), 'time'), fact('Получено', size(s.in), 'in'), fact('Отправлено', size(s.out), 'out')),
    btn('Отключиться', 'secondary', () => vpn.disconnect(), 'log-out')];
}

function parts() {
  if (logLines) return [h('h1', { text: 'Журнал подключения' }), h('div', { class: 'panel card' }, h('div', { class: 'log', tabindex: '0', text: logLines.join('\n') || 'Подключений ещё не было.' })), btn('Скопировать', 'primary', () => navigator.clipboard.writeText(logLines.join('\n')), 'copy'), btn('Назад', 'ghost', () => { logLines = null; render(); }, 'arrow-left')];
  if (!S.online) return noService();
  const s = S.status;
  if (s.state === 'challenge') return challenge();
  if (s.state === 'connected') return connected();
  if (s.state === 'waiting') return [state('busy', 'shield-check', 'Ждём подтверждения', s.text), btn('Отмена', 'secondary', () => vpn.disconnect())];
  if (s.state === 'connecting') return [state('busy', 'globe-lock', 'Подключаемся', s.text), btn('Отмена', 'secondary', () => vpn.disconnect())];
  return S.profiles.length ? loginForm() : noProfile();
}
function render() {
  clearInterval(timer);
  view.replaceChildren(...parts().filter(Boolean), h('div', { class: 'foot' }, h('span', { text: `Версия ${S.version}` }), !logLines && S.online && btn('Журнал', 'ghost sm', () => vpn.log(), 'scroll-text')));
  if (S.status.state === 'connected' && !logLines) timer = setInterval(() => { if ($('time')) $('time').textContent = clock(S.status.since); }, 1000);
}

vpn.on('status', (s) => {
  const same = s.state === S.status.state && s.text === S.status.text && s.error === S.status.error;
  if (s.state !== 'challenge') codeStep = false;
  S.status = s;
  if (same && s.state === 'connected') { if ($('in')) { $('in').textContent = size(s.in); $('out').textContent = size(s.out); } return; }   // только счётчики
  if (same) return;
  render();
  $('live').textContent = view.querySelector('h1')?.textContent ?? '';
});
vpn.on('service', (on) => { S.online = on; render(); });
vpn.on('profiles', (r) => add(async () => r));
vpn.on('log', (lines) => { logLines = lines; render(); });

const dark = matchMedia('(prefers-color-scheme: dark)');   // следует за nativeTheme
function theme() {
  document.documentElement.dataset.theme = dark.matches ? 'dark' : 'light';
  $('theme').setAttribute('aria-label', dark.matches ? 'Включить светлую тему' : 'Включить тёмную тему');
}
dark.addEventListener('change', theme);
$('theme').addEventListener('click', () => vpn.theme(dark.matches ? 'light' : 'dark'));
theme();

addEventListener('dragover', (e) => { e.preventDefault(); document.body.classList.add('over'); });
addEventListener('dragleave', () => document.body.classList.remove('over'));
addEventListener('drop', (e) => { e.preventDefault(); document.body.classList.remove('over'); const file = e.dataTransfer.files[0]; if (file) add(async () => vpn.import(await file.text())); });

S = await vpn.start();
render();
