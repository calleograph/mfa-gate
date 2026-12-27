// Веб-шлюз: внешний адрес и открытые через него сайты, рабочие столы и терминалы.
import { get, del } from '../api.js';
import { h, pageHead, button, table, cellMain, timeEl, empty, errorState, loadingRegion, notice, secretBox, confirmDialog, toast, num, fill } from '../ui.js';

const KIND = { web: 'Сайт', rdp: 'Рабочий стол Windows', ssh: 'Терминал Linux' };

export async function gatewayPage({ main, can, signal }) {
  const head = pageHead({ title: 'Веб-шлюз', desc: 'Внутренние сайты, рабочие столы и терминалы, которые сотрудники открывают из интернета в браузере.',
    actions: [button('Обновить', { iconName: 'refresh-cw', onClick: () => load() })] });
  const box = h('div', { class: 'stack' }, loadingRegion(4));
  main.append(head, box);
  async function load() {
    let d;
    try { d = await get('/gateway', null, signal); } catch (err) { if (err.name !== 'AbortError') fill(box, errorState(err, load)); return; }
    if (!d.web_url) {
      fill(box, h('section', { class: 'panel' }, h('div', { class: 'panel-body stack-s' }, h('h2', { text: 'Веб-шлюз выключен' }),
        h('p', { class: 'muted', text: 'Нужны имя в DNS, которое ведёт на этот сервер, и открытые из интернета порты 443 и 80. Затем выполните на сервере:' }), secretBox('sudo mfagatectl web on gate.example.org', 'Скопировать команду'))));
      return;
    }
    const close = async (s) => {
      if (await confirmDialog({ title: `Отключить ${s.login} от «${s.resource}»?`, danger: true, confirmLabel: 'Отключить',
        text: 'Доступ закроется в течение 15 секунд. Чтобы сотрудник не вошёл снова, заблокируйте его или измените правила входа.', action: () => del(`/gateway/sessions/${s.id}`) })) { toast('Сеанс закрыт'); load(); }
    };
    fill(box, h('section', { class: 'panel' }, h('div', { class: 'panel-body stack-s' }, h('div', { class: 'field' }, h('span', { class: 'label', text: 'Адрес кабинета из интернета' }), secretBox(d.web_url, 'Скопировать адрес')),
      d.desktops ? null : [notice('info', 'Рабочие столы и терминалы в браузере выключены. Включить на сервере:'), secretBox('sudo mfagatectl desktops on', 'Скопировать команду')])),
    h('section', { class: 'panel', 'aria-live': 'polite' }, h('div', { class: 'panel-head' }, h('h2', { text: 'Открыто сейчас' }), h('span', { class: 'count', text: num(d.total) })), d.items.length ? table({
      caption: 'Открытые сеансы',
      columns: [
        { label: 'Сотрудник', primary: true, render: (s) => cellMain(s.display_name || s.login, s.login) },
        { label: 'Что открыто', render: (s) => cellMain(s.resource, KIND[s.kind]) },
        { label: 'Адрес', opt: true, render: (s) => h('span', { class: 'td-mono', text: s.ip || '—' }) },
        { label: 'Открыто', render: (s) => timeEl(s.created_at) },
        { cls: 'act', render: (s) => (can('resources:write') ? button('Отключить', { kind: 'danger-ghost', size: 'sm', ariaLabel: `Отключить ${s.login} от ${s.resource}`, onClick: () => close(s) }) : null) },
      ],
      rows: d.items,
    }) : empty({ iconName: 'app-window', title: 'Сейчас ничего не открыто', compact: true })));
  }
  await load();
}
