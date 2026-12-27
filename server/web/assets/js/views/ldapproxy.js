// Программы по LDAP: кто подключается к посреднику LDAP вместо домена, его адрес и сертификат.
import { get, put, del } from '../api.js';
import { h, pageHead, panel, button, notice, empty, cellMain, timeEl, chip, statusBadge, secretBox, formDialog, confirmDialog, toast, fmtDate } from '../ui.js';
import { crudPage } from './crud.js';
import { resourceOptions, loadResources, cidrCheck, switchBadge } from './integrations.js';

const TITLE = 'Программы по LDAP';
const DESC = 'Для программ, которые проверяют пароль в домене и не умеют второй фактор. Программа подключается к MFA Gate вместо контроллера домена, а вход сотрудник подтверждает телефоном.';

const FIELDS = ({ resources, directories }) => [
  { name: 'name', label: 'Название', required: true, half: true, placeholder: 'Система мониторинга', hint: 'Его увидит сотрудник в запросе на вход.' },
  { name: 'directory_id', type: 'select', label: 'Домен', half: true, options: directories.map((d) => ({ value: d.id, label: d.name + (d.enabled ? '' : ' (выключен)') })), hint: 'Сюда уходят запросы программы, здесь проверяется пароль.' },
  { name: 'addresses', type: 'tags', label: 'Адреса программы', required: true, mono: true, placeholder: '192.0.2.10', validate: cidrCheck, hint: 'IP-адреса или сети серверов, на которых она работает. Остальным посредник не отвечает.' },
  { name: 'service_accounts', type: 'tags', label: 'Служебные записи без второго фактора', mono: true, placeholder: 'svc-monitoring', hint: 'Запись, под которой программа сама ищет сотрудников в домене. Логин; нажмите Enter после каждого. Записи сотрудников сюда не добавляйте: их вход останется без подтверждения.' },
  { type: 'more', label: 'Дополнительно' },
  { name: 'resource_id', type: 'select', label: 'Ресурс', options: resourceOptions(resources, 'Создать автоматически'), hint: 'Для правил входа. Не выбран — ресурс с названием программы создастся сам.' },
  { name: 'allow_plain', type: 'switch', label: 'Принимать пароль без шифрования', default: false, hint: 'Пароли пойдут по сети открыто. Включайте, только если программа не умеет ни LDAPS, ни StartTLS, а сеть до неё закрытая.' },
  { name: 'enabled', type: 'switch', label: 'Программа включена', default: true },
];

export async function ldapProxyPage(ctx) {
  const { main, can, signal, reload } = ctx;
  const d = await get('/ldap-proxy', null, signal);
  if (!d.enabled) {
    main.append(pageHead({ title: TITLE, desc: DESC }), h('div', { class: 'panel' }, empty({
      iconName: 'network', title: 'Посредник LDAP выключен',
      text: 'Включите его одной командой на сервере. Откроются порты 636 и 389; если они заняты, допишите свои: ldap-proxy on 1636 1389.',
      action: secretBox('sudo mfagatectl ldap-proxy on', 'Скопировать команду'),
    })));
    return;
  }
  const writable = can('ldap:write');
  const [tls, plain] = d.address.split(',').map((x) => x.split(':').pop());
  const fact = (k, v, mono) => h('div', null, h('dt', { text: k }), h('dd', { class: mono ? 'mono break' : '' }, v));
  const cert = d.certificate;
  const intro = h('div', { class: 'stack intro' },
    d.running ? null : notice('error', 'Посредник не отвечает. Проверьте на сервере: mfagatectl status и mfagatectl logs ldap-proxy'),
    panel({ title: 'Что указать в программе', actions: statusBadge(d.running ? 'ok' : 'error', d.running ? 'Работает' : 'Не отвечает'), body: h('div', { class: 'panel-body stack-s' },
      h('dl', { class: 'facts' },
        fact('Сервер', 'адрес этого сервера вместо контроллера домена'),
        fact('Порт', `${tls} — LDAPS, ${plain} — LDAP со StartTLS`),
        fact('Вход', 'простой (simple bind); базу поиска и фильтры не меняйте'),
        fact('Время ожидания', 'не меньше 60 секунд'),
        fact('Сертификат', cert.own ? `свой, до ${fmtDate(cert.expires_at)}` : 'создан автоматически: добавьте его в программе в доверенные или загрузите свой'),
        fact('Имена в сертификате', cert.names.join(', ') || cert.subject, true)),
      h('p', { class: 'hint', text: 'У кого нет телефона, вводит в поле пароля «пароль,код». Если программа проверяет пароль несколько раз подряд, задайте для неё в правилах входа «Не спрашивать повторно»: адрес сотрудника по LDAP неизвестен, поэтому подтверждение запоминается для всей программы, а условие «сеть сотрудника» не действует.' }),
      h('div', { class: 'btn-row' }, button('Сертификат', { size: 'sm', iconName: 'key-round', onClick: () => certificateDialog(cert, writable, reload) })))}));

  await crudPage(ctx, {
    area: 'ldap', endpoint: '/ldap-proxy', title: TITLE, desc: DESC, intro,
    createLabel: 'Добавить программу', createTitle: 'Новая программа', createdText: 'Программа добавлена. Посредник примет её в течение 10 секунд',
    name: (c) => c.name,
    extras: async (c) => ({ resources: await loadResources(c), directories: (await get('/ldap')).items }),
    empty: { iconName: 'network', title: 'Программ пока нет', text: 'Добавьте программу: её название, адрес и домен. Потом укажите в ней MFA Gate вместо контроллера домена.' },
    columns: ({ resources, directories }) => [
      { label: 'Программа', primary: true, render: (c) => cellMain(c.name, [c.service_accounts.length ? `без второго фактора: ${c.service_accounts.join('; ')}` : null, c.allow_plain ? 'пароль без шифрования' : null].filter(Boolean).join(' · ') || null) },
      { label: 'Адреса', render: (c) => h('div', { class: 'chips' }, c.addresses.map((x) => chip(x, 'mono'))) },
      { label: 'Домен', render: (c) => directories.find((x) => x.id === c.directory_id)?.name || '—' },
      { label: 'Ресурс', opt: true, render: (c) => resources.find((r) => r.id === c.resource_id)?.name || h('span', { class: 'faint', text: 'нет доступа' }) },
      { label: 'Статус', render: (c) => switchBadge(c.enabled) },
      { label: 'Подключалась', opt: true, render: (c) => timeEl(c.last_seen_at) },
    ],
    fields: FIELDS, formSize: 'lg',
    toBody: (v) => ({ ...v, directory_id: v.directory_id || null, resource_id: v.resource_id || null }),
    deleteText: () => 'Она сразу потеряет связь с доменом, и войти в неё не получится, пока вы не укажете в ней прежний контроллер.',
  });
}

function certificateDialog(cert, writable, reload) {
  const out = h('details', { class: 'form-more' }, h('summary', { text: 'Текст сертификата' }), secretBox(cert.pem.trim(), 'Скопировать сертификат'));
  const note = h('div', { class: 'stack-s' },
    h('p', { class: 'muted break', text: `${cert.own ? 'Свой' : 'Самоподписанный'}: ${cert.subject}, действует до ${fmtDate(cert.expires_at)}` }),
    h('p', { class: 'hint mono break', text: `SHA-256 ${cert.fingerprint}` }), out);
  const fields = [{ type: 'node', node: note }];
  if (writable) {
    fields.push({ type: 'section', label: 'Загрузить свой', hint: 'Имя, по которому программа обращается к MFA Gate, должно быть в сертификате. Заменится в течение 10 секунд.' },
      { name: 'certificate', type: 'textarea', label: 'Сертификат (PEM)', mono: true, rows: 5, required: true, placeholder: '-----BEGIN CERTIFICATE-----', hint: 'Сначала сертификат сервера, за ним промежуточные.' },
      { name: 'key', type: 'textarea', label: 'Закрытый ключ (PEM)', mono: true, rows: 4, required: true, hint: 'Без пароля. Хранится зашифрованным, обратно не показывается.' });
    if (cert.own) {
      fields.push({ type: 'node', node: button('Вернуть самоподписанный', { size: 'sm', iconName: 'refresh-cw', onClick: async () => {
        const ok = await confirmDialog({ title: 'Вернуть самоподписанный сертификат?', confirmLabel: 'Вернуть', danger: true, text: 'Программы, которые его не знают, перестанут подключаться, пока вы не добавите его в них в доверенные.', action: () => del('/ldap-proxy/certificate') });
        if (ok) { dialog.close(); toast('Создан новый самоподписанный сертификат'); reload(); }
      } }) });
    }
  }
  const dialog = formDialog({
    title: 'Сертификат посредника', size: 'lg', fields, values: {}, submitLabel: writable ? 'Загрузить' : 'Закрыть',
    async onSubmit(v) {
      if (!writable) return;
      await put('/ldap-proxy/certificate', v);
      toast('Сертификат загружен');
      reload();
    },
  });
}
