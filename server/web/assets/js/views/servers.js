// Серверы Linux и Windows: второй фактор при входе по SSH и RDP. Сервер — это ресурс и ключ API, выданный только ему.
import { get, post, del } from '../api.js';
import { h, pageHead, table, button, notice, empty, cellMain, timeEl, loadingRegion, formDialog, confirmDialog, modal, secretBox, segmented, toast, toastError, actionMenu, statusBadge, num, fill } from '../ui.js';

const OS = [{ value: 'linux', label: 'Linux (SSH)', icon: 'terminal' }, { value: 'windows', label: 'Windows (RDP)', icon: 'monitor' }];

// key — «key_id:секрет»; без него ключ уже показан и в команде остаётся место для него
export async function installGuide(name, key, os = 'linux') {
  let info;
  try { info = await get('/portal/app'); } catch (err) { return toastError(err); }
  const url = `${location.origin}`;
  const file = (os) => info.server.find((x) => x.os === os).url;
  const args = `--url ${url} --key ${key || 'КЛЮЧ'}`;
  const step = (title, ...kids) => h('li', null, h('strong', { text: title }), ...kids);
  const cmd = (text, label) => secretBox(text, `Скопировать: ${label}`);
  const guides = {
    linux: () => [
      step('Скачайте пакет на сервер и установите', cmd(`curl -fLO ${file('linux')} && sudo apt install ./${file('linux').split('/').pop()}`, 'команда установки')),
      step('Включите второй фактор', cmd(`sudo mfa-gate-login setup ${args}`, 'команда настройки'), h('p', { class: 'muted', text: 'Программа сначала проверит связь и ключ. Если что-то не так, вход на сервер останется прежним.' })),
      step('Проверьте вход во втором окне', h('p', { class: 'muted', text: 'Не закрывая первое. После пароля сервер предложит способ подтверждения. Не пускает — в первом окне: sudo mfa-gate-login remove' })),
    ],
    windows: () => [
      step('Скачайте программу на сервер', h('div', { class: 'btn-row' }, button('mfa-gate-login.exe', { size: 'sm', iconName: 'download', href: file('windows') }))),
      step('Откройте PowerShell от имени администратора в папке с файлом и выполните', cmd(`.\\${file('windows').split('/').pop()} setup ${args}`, 'команда настройки'), h('p', { class: 'muted', text: 'Программа сначала проверит связь и ключ. Если что-то не так, вход останется прежним.' })),
      step('Подключитесь ещё раз с другого компьютера', h('p', { class: 'muted', text: 'Не закрывая текущий сеанс. После пароля появится экран MFA Gate. Не пускает — в открытом сеансе: & "$env:ProgramFiles\\MFA Gate\\mfa-gate-login.exe" remove' })),
    ],
  };
  const list = h('ol', { class: 'steps' });
  const show = (os) => fill(list, ...guides[os]());
  show(os);
  const done = button('Готово', { kind: 'primary' });
  const m = modal({ title: `Установка на «${name}»`, size: 'lg', dismissible: !key, body: h('div', { class: 'stack-s' },
    key ? notice('warning', 'В команде — ключ этого сервера. Он показывается один раз: выполните команду сейчас или сохраните её в надёжном месте.') : notice('info', 'Вместо слова КЛЮЧ подставьте ключ, выданный при подключении. Потерян — выпустите новый в меню сервера.'),
    location.protocol === 'https:' ? null : notice('warning', 'Панель открыта без HTTPS: ключ и коды пойдут по сети открытым текстом. Подходит только для проверки.'),
    segmented(OS, os, show, 'Система сервера'), list), actions: [done] });
  done.addEventListener('click', () => m.close());
}

export const connectServer = (reload, os) => formDialog({
  title: 'Подключить сервер', submitLabel: 'Далее',
  fields: [{ name: 'name', label: 'Название', required: true, placeholder: 'Файловый сервер', hint: 'Его увидит сотрудник в запросе на вход. По этому же названию сервер выбирают в политиках.' }],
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
  main.append(pageHead({ title: 'Серверы', desc: 'Второй фактор при входе на Linux по SSH и на Windows по удалённому рабочему столу. Пароль, доменный или местный, по-прежнему проверяет сам сервер.', actions: [add()] }), results);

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
      action: async () => { if (r.client) await del(`/api-clients/${r.client.id}`); await del(`/resources/${r.id}`); } });
    if (ok) { toast('Сервер удалён'); reload(); }
  }
  await load();
}
