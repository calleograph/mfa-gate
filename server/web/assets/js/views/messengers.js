// Telegram, MAX и eXpress: боты организации, которые присылают сотруднику запрос на вход с кнопками.
import { get, put, del } from '../api.js';
import { h, icon, pageHead, panel, button, notice, statusBadge, loadingRegion, formDialog, confirmDialog, toast, num, plural } from '../ui.js';
import { MESSENGER_ICON } from '../labels.js';

const link = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', text });
const STEPS = {
  telegram: [
    ['Откройте в Telegram бота ', link('https://t.me/BotFather', '@BotFather'), ' и отправьте ему команду /newbot.'],
    ['Придумайте название и имя бота. BotFather пришлёт токен — длинную строку с двоеточием.'],
    ['Нажмите «Подключить» и вставьте токен.'],
  ],
  max: [
    ['Зарегистрируйте организацию на ', link('https://business.max.ru', 'платформе MAX для партнёров'), ': боты доступны юридическим лицам, ИП и самозанятым после проверки.'],
    ['Создайте чат-бота и дождитесь модерации. Токен — в разделе «Чат-боты» → «Интеграция».'],
    ['Нажмите «Подключить» и вставьте токен.'],
  ],
  express: [
    ['Создайте бота на сервере eXpress (CTS). Запишите его идентификатор и секретный ключ.'],
    ['Укажите адрес сервера CTS, идентификатор бота и секретный ключ, затем нажмите «Подключить».'],
    ['eXpress присылает события только на адрес сервера по HTTPS: без него способ не включится.'],
  ],
};

export async function messengersPage(ctx) {
  const { main, can, signal, reload } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const d = await get('/messengers', null, signal);
  const writable = can('resources:write');
  const connect = (m) => formDialog({
    title: `${m.username ? 'Новый токен' : 'Подключить'}: ${m.title}`, subtitle: 'Токен хранится зашифрованным и больше нигде не показывается.', submitLabel: 'Подключить',
    fields: [
      ...(m.kind === 'express' ? [
        { name: 'host', label: 'Адрес сервера CTS', mono: true, required: true, placeholder: 'cts.example.org', hint: 'Только имя сервера, без https://.' },
        { name: 'bot_id', label: 'Идентификатор бота', mono: true, required: true, hint: 'UUID бота на сервере eXpress.' },
      ] : []),
      { name: 'token', label: m.kind === 'express' ? 'Секретный ключ бота' : 'Токен бота', type: 'password', autocomplete: 'off', mono: true, required: true, hint: 'MFA Gate сразу проверит его, обратившись к мессенджеру.' },
    ],
    async onSubmit(v) {
      const res = await put(`/messengers/${m.kind}`, { token: v.token.trim(), host: (v.host || '').trim(), bot_id: (v.bot_id || '').trim() });
      toast(`Бот @${res.username} подключён`);
      reload();
    },
  });
  const disconnect = async (m) => {
    const ok = await confirmDialog({ title: `Отключить ${m.title}?`, target: `@${m.username}`, danger: true, confirmLabel: 'Отключить',
      text: `${m.linked ? `${num(m.linked)} ${plural(m.linked, ['сотрудник больше не сможет', 'сотрудника больше не смогут', 'сотрудников больше не смогут'])} подтверждать вход этим способом. ` : ''}Привязки сохранятся: если подключить того же бота снова, они заработают.`,
      action: () => del(`/messengers/${m.kind}`) });
    if (ok) { toast(`${m.title} отключён`); reload(); }
  };
  const card = (m) => panel({
    title: m.title, cls: 'messenger',
    actions: m.username ? statusBadge(m.error ? 'error' : 'ok', m.error ? 'Не отвечает' : 'Работает') : statusBadge('neutral', 'Не подключён'),
    body: h('div', { class: 'panel-body stack-s' }, ...(m.username ? [
      m.error ? notice('error', m.error) : null,
      h('dl', { class: 'facts' },
        h('div', null, h('dt', { text: 'Бот' }), h('dd', null, m.kind === 'express' ? h('span', { class: 'td-mono', text: m.username }) : link(m.kind === 'telegram' ? `https://t.me/${m.username}` : `https://max.ru/${m.username}`, `@${m.username}`))),
        h('div', null, h('dt', { text: 'Подключили' }), h('dd', { text: `${num(m.linked)} ${plural(m.linked, ['сотрудник', 'сотрудника', 'сотрудников'])}` })),
        h('div', null, h('dt', { text: 'Как приходят ответы' }), h('dd', { text: m.kind === 'express' ? 'eXpress сам присылает события на адрес сервера' : m.webhook ? 'MAX сам обращается к внешнему адресу' : 'сервер опрашивает мессенджер' }))),
      m.kind === 'max' && !m.webhook ? notice('warning', 'MAX разрешает опрос только для проверки. Для работы опубликуйте внешний адрес для телефонов по HTTPS на порту 443 — раздел «Настройки → Адреса».') : null,
      writable ? h('div', { class: 'btn-row' }, button('Сменить токен', { iconName: 'key', onClick: () => connect(m) }), button('Отключить', { kind: 'danger-ghost', onClick: () => disconnect(m) })) : null,
    ] : [
      h('ol', { class: 'steps' }, STEPS[m.kind].map((s) => h('li', null, h('span', null, ...s)))),
      writable ? h('div', { class: 'btn-row' }, button('Подключить', { kind: 'primary', iconName: MESSENGER_ICON[m.kind], onClick: () => connect(m) })) : null,
    ])),
  });
  main.replaceChildren(
    pageHead({ title: 'Мессенджеры', desc: 'Сотрудник подтверждает вход кнопкой в Telegram, MAX или eXpress. Бот свой у каждой организации, отдельное приложение ставить не нужно.' }),
    h('div', { class: 'grid stretch' },
      ...d.items.map((m) => h('div', { class: 'c-6' }, card(m))),
      h('div', { class: 'c-12' }, panel({ title: 'Что важно знать', body: h('ul', { class: 'panel-body notes' },
        h('li', null, icon('user-round'), h('span', { text: 'Сотрудник подключает мессенджер сам: личный кабинет → «Добавить ещё» → «Telegram», «MAX» или «eXpress».' })),
        h('li', null, icon('shield'), h('span', null, 'Кому какой способ разрешён, решают ', h('a', { href: '#/policies', text: 'правила входа' }), '. В уже созданных правилах мессенджеры выключены.')),
        h('li', null, icon('lock'), h('span', { text: 'В панель управления мессенджер не пускает: администратору нужен телефон с MFA Gate или код. Мессенджер защищён слабее — его могут увести вместе с номером.' })),
        h('li', null, icon('wifi-off'), h('span', { text: 'Нет прямого доступа к мессенджеру с сервера? Укажите прокси: MFA_GATE_MESSENGER_PROXY в deploy/.env.' })))}))));
}
