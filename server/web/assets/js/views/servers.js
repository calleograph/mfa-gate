// Серверы Linux и Windows: второй фактор при входе. Сервер — это ресурс и ключ API, выданный только ему.
import { get, post, del } from '../api.js';
import { h, pageHead, table, button, notice, empty, cellMain, timeEl, loadingRegion, formDialog, confirmDialog, modal, secretBox, segmented, toast, toastError, actionMenu, statusBadge, num, fill } from '../ui.js';

const OS = [{ value: 'linux', label: 'Linux .deb', title: 'Debian, Ubuntu, Astra Linux' }, { value: 'rpm', label: 'Linux .rpm', title: 'РЕД ОС, RHEL, Rocky, Fedora, ALT' }, { value: 'windows', label: 'Windows' }];

// Где спрашивать второй фактор: значение, название, пояснение, отмечено ли сразу
const LINUX = [
  ['ssh', 'SSH', 'Вход с паролем. По ключу SSH — как раньше.', true],
  ['sudo', 'sudo', 'После пароля. Команды с NOPASSWD не спрашивают ничего.'],
  ['su', 'su', 'Подтверждает тот, кто запустил команду.'],
  ['console', 'Консоль сервера', 'Вход за клавиатурой или в окне гипервизора.'],
  ['desktop', 'Графический вход', 'Экран входа рабочего стола на самом сервере.'],
  ['xrdp', 'Удалённый стол xrdp', 'Только запрос на телефон, в Telegram или MAX: код ввести негде.'],
  ['root', 'Запасной вход: root без второго фактора', 'Чтобы попасть на сервер, если MFA Gate не отвечает. Действует и по SSH, если root разрешено входить с паролем.'],
];
const WINDOWS = [
  ['--console mfa', 'Вход с консоли', 'За клавиатурой сервера или в окне гипервизора, а не только по удалённому столу.'],
  ['--uac mfa', 'Запрос пароля администратора (UAC)', 'Пробная возможность: сначала проверьте на тестовом компьютере.'],
  ['--allow-smartcard', 'Оставить вход по смарт-карте', 'Он идёт без второго фактора MFA Gate.'],
];

// key — «key_id:секрет»; без него ключ уже показан и в команде остаётся место для него
export async function installGuide(name, key, os = 'linux') {
  let info;
  try { info = await get('/portal/app'); } catch (err) { return toastError(err); }
  const url = `${location.origin}`;
  const file = (os) => info.server.find((x) => x.os === os).url;
  // архитектуру (amd64 или arm64) подставляет сам сервер
  const pack = { linux: ['$(dpkg --print-architecture).deb', 'apt'], rpm: ['$(uname -m).rpm', '$(command -v dnf || command -v apt-get)'] };
  const picked = new Set(LINUX.filter((x) => x[3]).map((x) => x[0]));
  const args = `--url ${url} --key ${key || 'КЛЮЧ'}`;
  const step = (title, ...kids) => h('li', null, h('strong', { text: title }), ...kids);
  const cmd = (text, label) => secretBox(text, `Скопировать: ${label}`);
  const setup = () => {
    const services = LINUX.map((x) => x[0]).filter((x) => x !== 'root' && picked.has(x));
    return services.length ? cmd(`sudo mfa-gate-login setup ${args} --services ${services.join(',')}${picked.has('root') ? ' --skip-users root' : ''}`, 'команда настройки') : notice('warning', 'Отметьте выше хотя бы одно место, где спрашивать второй фактор.');
  };
  const linux = (os) => {
    const url = file('linux').replace(/amd64\.deb$/, pack[os][0]);
    return [
      step('Скачайте пакет на сервер и установите', cmd(`curl -fLO "${url}" && sudo ${pack[os][1]} install "./${url.split('/').pop()}"`, 'команда установки'), h('p', { class: 'muted', text: `Пакет для ${OS.find((x) => x.value === os).title}.` })),
      step('Включите второй фактор', setup(), h('p', { class: 'muted', text: 'Программа сначала проверит связь и ключ. Если что-то не так, вход на сервер останется прежним.' })),
      step('Проверьте вход во втором окне', h('p', { class: 'muted', text: 'Не закрывая первое: в нём должен остаться открытым root (sudo -i). После пароля сервер предложит способ подтверждения. Не пускает — в первом окне: mfa-gate-login remove' })),
    ];
  };
  const guides = {
    linux: () => linux('linux'),
    rpm: () => linux('rpm'),
    windows: () => [
      step('Скачайте программу на сервер', h('div', { class: 'btn-row' }, button('mfa-gate-login.exe', { size: 'sm', iconName: 'download', href: file('windows') }))),
      step('Откройте PowerShell от имени администратора в папке с файлом и выполните', cmd(`.\\${file('windows').split('/').pop()} setup ${[args, ...WINDOWS.map((x) => x[0]).filter((x) => picked.has(x))].join(' ')}`, 'команда настройки'), h('p', { class: 'muted', text: 'Программа сначала проверит связь и ключ. Если что-то не так, вход останется прежним.' })),
      step('Подключитесь ещё раз с другого компьютера', h('p', { class: 'muted', text: 'Не закрывая текущий сеанс. После пароля появится экран MFA Gate. Не пускает — в открытом сеансе: & "$env:ProgramFiles\\MFA Gate\\mfa-gate-login.exe" remove' })),
    ],
  };
  const list = h('ol', { class: 'steps' });
  const options = h('div', { class: 'checks', role: 'group', 'aria-label': 'Где спрашивать второй фактор' });
  const show = (os) => {
    fill(options, ...(os === 'windows' ? WINDOWS : LINUX).map(([value, label, sub]) => {
      const box = h('input', { type: 'checkbox', checked: picked.has(value) });
      box.addEventListener('change', () => { picked[box.checked ? 'add' : 'delete'](value); fill(list, ...guides[os]()); });
      return h('label', { class: 'check' }, box, h('span', null, label, h('span', { class: 'sub', text: sub })));
    }));
    fill(list, ...guides[os]());
  };
  show(os);
  const done = button('Готово', { kind: 'primary' });
  const m = modal({ title: `Установка на «${name}»`, size: 'lg', dismissible: !key, body: h('div', { class: 'stack-s' },
    key ? notice('warning', 'В команде — ключ этого сервера. Он показывается один раз: выполните команду сейчас или сохраните её в надёжном месте.') : notice('info', 'Вместо слова КЛЮЧ подставьте ключ, выданный при подключении. Потерян — выпустите новый в меню сервера.'),
    location.protocol === 'https:' ? null : notice('warning', 'Панель открыта без HTTPS: ключ и коды пойдут по сети открытым текстом. Подходит только для проверки.'),
    segmented(OS, os, show, 'Система сервера'), h('h3', { text: 'Где спрашивать второй фактор' }), options, list), actions: [done] });
  done.addEventListener('click', () => m.close());
}

export const connectServer = (reload, os) => formDialog({
  title: 'Подключить сервер', submitLabel: 'Далее',
  fields: [{ name: 'name', label: 'Название', required: true, placeholder: 'Файловый сервер', hint: 'Его увидит сотрудник в запросе на вход. По этому же названию сервер выбирают в правилах входа.' }],
  async onSubmit(v) {
    const res = await post('/resources', { name: v.name, kind: 'server', description: '', enabled: true });
    const key = await post('/api-clients', { name: v.name, scopes: ['auth:write'], resource_id: res.id, allowed_cidrs: [], enabled: true });
    installGuide(v.name, `${key.key_id}:${key.secret}`, os);
    reload();
  },
});

export async function serversPage(ctx) {
  const { main, can, signal, reload } = ctx;
  const writable = can('resources:write') && can('apiclients:write');
  const add = () => (writable ? button('Подключить сервер', { kind: 'primary', iconName: 'plus', onClick: () => connectServer(load) }) : null);
  const results = h('section', { class: 'panel' }, loadingRegion(4));
  main.append(pageHead({ title: 'Серверы', desc: 'Второй фактор при входе на Linux (SSH, sudo, консоль, рабочий стол) и на Windows (удалённый рабочий стол, консоль). Пароль, доменный или местный, по-прежнему проверяет сам сервер.', actions: [add()] }), results);

  async function load() {
    const [resources, clients] = await Promise.all([get('/resources', null, signal), can('apiclients:read') ? get('/api-clients', null, signal) : { items: [] }]);
    const rows = resources.items.filter((r) => r.kind === 'server').map((r) => ({ ...r, client: clients.items.find((c) => c.resource_id === r.id) }));
    if (!rows.length) {
      fill(results, empty({ iconName: 'server', title: 'Серверов пока нет', text: 'Подключение занимает несколько минут: панель выдаст готовую команду, её выполняют на сервере.', action: add() }));
      return;
    }
    fill(results, table({
      caption: `Серверы: ${num(rows.length)}`, rows,
      columns: [
        { label: 'Сервер', primary: true, render: (r) => cellMain(r.name, r.description) },
        { label: 'Состояние', render: (r) => (!r.enabled ? statusBadge('error', 'Вход закрыт') : r.client?.last_used_at ? statusBadge('ok', 'Подключён') : statusBadge('pending', 'Ждёт установки')) },
        { label: 'На связи', render: (r) => (r.client?.last_used_at ? timeEl(r.client.last_used_at) : h('span', { class: 'faint', text: 'ещё не обращался' })) },
        { cls: 'act', srLabel: 'Действия', render: (r) => actionMenu([
          { label: 'Как установить', icon: 'book-open-text', onSelect: () => installGuide(r.name) },
          { label: 'История входов', icon: 'history', onSelect: () => { location.hash = '#/history'; } },
          writable && r.client ? { label: 'Выпустить новый ключ', icon: 'refresh-cw', onSelect: () => rotate(r) } : null,
          writable ? '-' : null,
          writable ? { label: 'Удалить', icon: 'trash-2', danger: true, onSelect: () => remove(r) } : null,
        ].filter(Boolean), `Действия: ${r.name}`) },
      ],
    }));
  }
  async function rotate(r) {
    const res = await confirmDialog({ title: `Новый ключ для «${r.name}»?`, danger: true, confirmLabel: 'Выпустить', action: () => post(`/api-clients/${r.client.id}/rotate`),
      text: 'Старый ключ сразу перестанет действовать. Пока на сервере не выполнена новая команда, вход со вторым фактором на него не пройдёт.' });
    if (res) installGuide(r.name, `${res.key_id}:${res.secret}`);
  }
  async function remove(r) {
    const ok = await confirmDialog({ title: `Удалить «${r.name}»?`, danger: true, confirmLabel: 'Удалить',
      text: 'Сначала выполните на самом сервере mfa-gate-login remove. Иначе он продолжит требовать второй фактор, а получить его будет негде — войти не сможет никто.',
      action: () => del(`/resources/${r.id}`) });
    if (ok) { toast('Сервер удалён'); reload(); }
  }
  await load();
}
