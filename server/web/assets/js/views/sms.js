// Код по SMS: HTTP-запрос к шлюзу, который выбрала организация.
import { get, put, post } from '../api.js';
import { h, icon, pageHead, panel, button, notice, statusBadge, loadingRegion, formDialog, modal, toast, num } from '../ui.js';

const fact = (k, v) => h('div', null, h('dt', { text: k }), h('dd', null, v));

export async function smsPage(ctx) {
  const { main, can, signal, reload } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const d = await get('/sms', null, signal);
  const edit = () => formDialog({
    title: 'SMS-шлюз', size: 'lg', subtitle: 'Адрес и вид запроса указаны в описании HTTP API вашего поставщика SMS.', values: { ...d, success_code: d.success_code ?? '' },
    fields: [
      { name: 'enabled', type: 'switch', label: 'Отправлять коды по SMS', hint: 'Коды получат только те, кому способ «Код по SMS» разрешён правилом входа.' },
      { name: 'url', label: 'Адрес', mono: true, placeholder: 'https://sms.example.org/send', hint: 'Только https. Перенаправления не выполняются.' },
      { name: 'method', type: 'select', label: 'Метод', half: true, options: ['POST', 'GET', 'PUT'].map((x) => ({ value: x, label: x })) },
      { name: 'format', type: 'select', label: 'Вид тела', half: true, options: [{ value: 'form', label: 'Форма' }, { value: 'json', label: 'JSON' }], hint: 'У GET — «Форма»: параметры уйдут в адресе.' },
      { name: 'body', type: 'textarea', mono: true, rows: 5, label: 'Тело запроса', required: true,
        hint: 'Форма — по одному параметру на строку: to={phone}. JSON — целиком: {"to": "{phone}", "text": "{text}"}. {phone} — номер цифрами с кодом страны, {text} — сообщение, {secret} — ключ шлюза.' },
      { name: 'headers', type: 'textarea', mono: true, rows: 3, label: 'Заголовки', placeholder: 'Authorization: Bearer {secret}', hint: 'По одному на строку. Можно оставить пустым.' },
      { name: 'secret', type: 'password', autocomplete: 'new-password', trim: false, label: 'Ключ шлюза', hint: d.has_secret ? 'Сохранён. Введите, если меняете его или адрес шлюза.' : 'Хранится зашифрованным и больше нигде не показывается. В запрос попадёт вместо {secret}.' },
      { type: 'section', label: 'Когда считать сообщение принятым' },
      { name: 'success_code', type: 'number', min: 200, max: 299, half: true, label: 'Код ответа', placeholder: '200–299', hint: 'Пусто — любой из 200–299.' },
      { name: 'success_text', half: true, mono: true, label: 'Ответ содержит', placeholder: '"status":"ok"', hint: 'Нужно, если шлюз сообщает об ошибках с кодом 200.' },
      { type: 'section', label: 'Пределы', hint: 'Каждое SMS платное. Кроме этих пределов, одному человеку и на один номер уходит не больше трёх сообщений за 10 минут.' },
      { name: 'person_limit', type: 'number', min: 1, max: 100, required: true, half: true, label: 'В сутки одному сотруднику' },
      { name: 'address_limit', type: 'number', min: 1, max: 10000, required: true, half: true, label: 'В час с одного адреса', hint: 'Офис за одним адресом входит весь сразу: оставьте запас.' },
      { type: 'more', label: 'Дополнительно' },
      { name: 'panel', type: 'switch', label: 'Пускать по SMS в панель управления', hint: 'Не советуем: перехваченное сообщение вместе с паролем откроет все настройки.' },
      { name: 'ca_cert', type: 'textarea', mono: true, rows: 4, label: 'Сертификат своего центра сертификации', placeholder: '-----BEGIN CERTIFICATE-----', hint: 'Нужен, если сертификат шлюза выпустила сама компания.' },
    ],
    async onSubmit(v) {
      await put('/sms', { ...v, success_code: v.success_code || null, secret: v.secret || null });
      toast('Настройки сохранены');
      reload();
    },
  });
  const test = () => formDialog({
    title: 'Проверочное сообщение', submitLabel: 'Отправить', size: 'sm',
    fields: [{ name: 'phone', label: 'Номер', type: 'tel', required: true, placeholder: '+7 900 000-00-00', hint: 'Уйдёт одно настоящее SMS по сохранённым настройкам.' }],
    async onSubmit(v, f) {
      const r = await post('/sms/test', v);
      if (!r.ok) { f.setErrors([{ field: 'phone', message: r.error }]); return false; }
      modal({ title: 'Шлюз принял сообщение', body: h('div', { class: 'stack-s' }, h('p', { text: `Код ответа ${r.status}. Проверьте, что SMS пришло: шлюз мог принять его и не доставить.` }),
        r.answer ? h('div', { class: 'letter', text: r.answer }) : null), onClose: reload });
      return true;
    },
  });
  main.replaceChildren(
    pageHead({ title: 'Код по SMS', desc: 'Сотрудник вводит шесть цифр из сообщения. Подходит как запасной путь для тех, у кого нет смартфона.' }),
    h('div', { class: 'grid stretch' },
      h('div', { class: 'c-12' }, notice('warning', 'SMS слабее остальных способов: номер могут перевыпустить, а сообщение — перехватить. Там, где можно, оставьте телефон с MFA Gate, код из приложения или ключ безопасности.')),
      h('div', { class: 'c-6' }, panel({ title: 'SMS-шлюз', cls: 'messenger',
        actions: d.enabled ? statusBadge(d.error ? 'error' : 'ok', d.error ? 'Не отправляется' : 'Включено') : statusBadge('neutral', 'Выключено'),
        body: h('div', { class: 'panel-body stack-s' },
          d.error ? notice('error', d.error) : null,
          d.enabled && !d.rules.length ? notice('info', 'Коды пока никому не отправляются: отметьте «Код по SMS» в нужном правиле входа.') : null,
          d.url ? h('dl', { class: 'facts' }, fact('Шлюз', new URL(d.url).host), fact('Запрос', `${d.method}, ${d.format === 'json' ? 'JSON' : 'форма'}`),
            fact('Правила', d.rules.join(', ') || 'нет'), fact('Номер подходит', `у ${num(d.with_phone)} из ${num(d.total)}`),
            fact('Предел в сутки', `${num(d.person_limit)} на сотрудника`), fact('Вход в панель', d.panel ? 'разрешён' : 'запрещён'))
            : h('p', { class: 'muted', text: 'Подойдёт любой поставщик SMS, у которого есть HTTP API, или свой шлюз внутри сети.' }),
          can('resources:write') ? h('div', { class: 'btn-row' }, button('Настроить', { kind: d.enabled ? 'secondary' : 'primary', iconName: 'pencil', onClick: edit }),
            d.url ? button('Отправить проверочное сообщение', { iconName: 'send', onClick: test }) : null) : null) })),
      h('div', { class: 'c-6' }, panel({ title: 'Что важно знать', body: h('ul', { class: 'panel-body notes' },
        h('li', null, icon('shield'), h('span', null, 'Сам способ не появится ни у кого: его отмечают в ', h('a', { href: '#/policies', text: 'правилах входа' }), '. Чтобы входить с ним в личный кабинет, нужно правило без выбранных ресурсов.')),
        h('li', null, icon('message-circle'), h('span', { text: 'Номер берётся из карточки сотрудника или из домена. В MFA Gate сотрудник его не меняет. В Active Directory по умолчанию меняет: проверьте права на атрибут «mobile».' })),
        h('li', null, icon('key'), h('span', { text: 'Код действует 5 минут, на ввод три попытки. Новый можно запросить через минуту.' })),
        h('li', null, icon('lock'), h('span', { text: 'Тот, у кого есть способ надёжнее, войдя по SMS, не сможет подключить себе новый: иначе перехваченное сообщение заменило бы телефон.' })))}))));
}
