// Пользователи: список с поиском и фильтром источника, карточка с устройствами, TOTP и последними входами.
import { get, post, put, patch, del } from '../api.js';
import {
  h, icon, pageHead, panel, button, iconButton, busy, statusBadge, chip, table, cellMain, timeEl, empty, errorState, loadingRegion,
  pager, segmented, actionMenu, toast, toastError, formDialog, confirmDialog, modal, notice, qrImage, secretBox, fmtDate, num, plural, clear, fill, copyText } from '../ui.js';
import { REQUEST_STATUS, CHANNEL, METHOD, MESSENGER, SOURCE, ROLES } from '../labels.js';

const canRoles = (can) => can('admins:write');
const userStatus = (u) => (u.status === 'disabled' ? statusBadge('neutral', u.disabled_by_sync ? 'Отключён синхронизацией' : 'Отключён') : u.locked_until ? statusBadge('warning', 'Заблокирован') : statusBadge('ok', 'Активен'));
const factorsCell = (u) => {
  if (!u.devices && !u.totp && !u.messengers?.length) return statusBadge('warning', 'Нет фактора', 'plain');
  return h('div', { class: 'chips' }, u.devices ? chip(`Телефон ${u.devices}`) : null, u.totp ? chip(`Код ${u.totp}`) : null, (u.messengers || []).map((k) => chip(MESSENGER[k])));
};

// ------------------------------------------------------------------ приглашение
const letters = (n) => `${num(n)} ${plural(n, ['письмо', 'письма', 'писем'])}`;
// users — выбранные; без них — всем, у кого нет второго фактора. Почта не настроена — готовый текст, чтобы разослать самому
export async function inviteDialog(ctx, users = null, onDone = null) {
  const { can } = ctx;
  let info;
  try { info = await get('/notifications/invites'); } catch (err) { return toastError(err); }
  const canSend = info.mail && can('users:write');
  if (!canSend) {
    const copy = button('Скопировать письмо', { kind: 'primary', iconName: 'copy', onClick: () => copyText(info.letter, copy) });
    modal({ title: 'Пригласить сотрудников', body: h('div', { class: 'stack-s' },
      h('p', { class: 'muted', text: 'Отправьте это письмо сотрудникам. Каждый настроит вход сам, помощь администратора не нужна.' }), h('div', { class: 'letter', text: info.letter }),
      can('system:write') ? h('p', { class: 'hint' }, 'MFA Gate может отправлять письма сам: ', h('a', { href: '#/notifications', text: 'настройте почту' }), '.') : null), actions: [copy] });
    return;
  }
  const count = users ? users.filter((u) => u.email).length : info.with_email;
  const skipped = (users ? users.length : info.total) - count;
  if (!count) {
    toast(users || info.total ? 'Некому писать: у этих сотрудников не указана почта' : 'У всех сотрудников уже есть второй фактор', 'warning');
    return;
  }
  const who = users ? (users.length === 1 ? `${users[0].display_name || users[0].login}, ${users[0].email}` : `Выбранным сотрудникам: ${letters(count)}.`)
    : `Всем, у кого нет второго фактора: ${letters(count)}.`;
  formDialog({
    title: 'Пригласить по почте', subtitle: who, submitLabel: count === 1 ? 'Отправить письмо' : `Отправить ${letters(count)}`,
    fields: [
      skipped ? { type: 'node', node: notice('warning', `Без почты: ${num(skipped)}. Им письмо не уйдёт — адрес берётся из карточки сотрудника или из домена.`) } : null,
      { type: 'node', node: h('p', { class: 'muted', text: 'В письме — адрес личного кабинета и простые шаги. Войти по письму нельзя: нужен пароль сотрудника.' }) },
      can('devices:write') ? { name: 'reenroll', type: 'switch', label: 'Разрешить настроить вход заново', hint: 'Для тех, кто потерял телефон: 24 часа новый способ можно подключить по одному паролю из сети компании. Тем, кто ещё не настраивал вход, разрешение не нужно.' } : null,
    ].filter(Boolean),
    async onSubmit(v) {
      const r = await post('/notifications/invites', { ...(users ? { user_ids: users.map((u) => u.id) } : { everyone: true, expected: count }), reenroll: Boolean(v.reenroll) });
      toast(`Отправляем ${letters(r.sent)}${r.permits ? `, разрешений настроить заново: ${num(r.permits)}` : ''}`);
      if (r.admins_not_permitted.length) toast(`Администраторам разрешение выдаёт только главный администратор: ${r.admins_not_permitted.join(', ')}`, 'warning', 8000);
      onDone?.();
    },
  });
}

// ------------------------------------------------------------------ список
export async function usersList(ctx) {
  const { main, query, can, setQuery, signal } = ctx;
  const st = { q: query.get('q') || '', source: query.get('source') || '', factor: query.get('factor') || '', state: query.get('state') || '', page: Number(query.get('page')) || 1 };
  const SIZE = 50;
  // отметки переживают смену страницы и фильтра
  const chosen = new Map();
  const inviteText = h('span', { text: 'Пригласить всех без фактора' });
  const syncInvite = () => { inviteText.textContent = chosen.size ? `Пригласить выбранных: ${num(chosen.size)}` : 'Пригласить всех без фактора'; };
  const pick = (u) => {
    const box = h('input', { type: 'checkbox', checked: chosen.has(u.id), 'aria-label': `Выбрать: ${u.login}` });
    box.addEventListener('change', () => { if (box.checked) chosen.set(u.id, u); else chosen.delete(u.id); syncInvite(); });
    return h('label', { class: 'check pick' }, box);
  };
  const head = pageHead({
    title: 'Пользователи',
    actions: [button(inviteText, { kind: 'secondary', iconName: 'send', onClick: () => inviteDialog(ctx, chosen.size ? [...chosen.values()] : null, () => { chosen.clear(); syncInvite(); load(); }) }),
      can('users:write') ? button('Добавить пользователя', { kind: 'primary', iconName: 'user-plus', onClick: () => createUser(ctx) }) : null,
      actionMenu([
        { label: 'Скачать список (CSV)', icon: 'download', onSelect: () => { location.href = '/api/v1/users/export.csv'; } },
        can('users:write') && !ctx.me.group_scope ? { label: 'Загрузить из файла (CSV)', icon: 'users', onSelect: () => importDialog(ctx) } : null,
      ], 'Список файлом')],
  });
  const searchInput = h('input', { class: 'input', type: 'search', id: 'u-q', placeholder: 'Логин, имя или почта', value: st.q, autocomplete: 'off' });
  const stateSelect = h('select', { class: 'select', id: 'u-state' }, [['', 'Все'], ['never', 'Ни разу не входили'], ['stale', 'Не входили больше 90 дней'], ['locked', 'Заблокированы'], ['disabled', 'Отключены']]
    .map(([value, text]) => h('option', { value, text })));
  stateSelect.value = st.state;
  stateSelect.addEventListener('change', () => { st.state = stateSelect.value; st.page = 1; load(); });
  const toolbar = h('div', { class: 'toolbar' },
    h('div', { class: 'field tb-6' }, h('label', { for: 'u-q', text: 'Поиск' }), h('div', { class: 'search' }, icon('search'), searchInput)),
    h('div', { class: 'field tb-6' }, h('label', { for: 'u-state', text: 'Кого показать' }), h('div', { class: 'select-wrap' }, stateSelect, icon('chevron-down'))),
    h('div', { class: 'field tb-6' }, h('span', { class: 'label', text: 'Источник' }),
      segmented([{ value: '', label: 'Все' }, { value: 'local', label: 'Отдельные' }, { value: 'ldap', label: 'Доменные' }], st.source, (v) => { st.source = v; st.page = 1; load(); }, 'Источник учётной записи')),
    h('div', { class: 'field tb-6' }, h('span', { class: 'label', text: 'Второй фактор' }),
      segmented([{ value: '', label: 'Любой' }, { value: 'none', label: 'Нет фактора' }], st.factor, (v) => { st.factor = v; st.page = 1; load(); }, 'Наличие второго фактора')));
  const results = h('div', { 'aria-live': 'polite' });
  const countEl = head.querySelector('h1');
  main.append(head, h('section', { class: 'panel' }, toolbar, results));

  let t = 0;
  searchInput.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { st.q = searchInput.value.trim(); st.page = 1; load(); }, 300); });

  async function load() {
    setQuery({ q: st.q, source: st.source, factor: st.factor, state: st.state, page: st.page });
    fill(results, loadingRegion(6));
    let data;
    try {
      data = await get('/users', { q: st.q, source: st.source, factor: st.factor || undefined, state: st.state, page: st.page, size: SIZE }, signal);
    } catch (err) {
      if (err.name === 'AbortError') return;
      fill(results, errorState(err, load));
      return;
    }
    countEl.querySelector('.count')?.remove();
    countEl.append(h('span', { class: 'count', text: num(data.total) }));
    if (!data.items.length) {
      const filtered = st.q || st.source || st.factor || st.state;
      fill(results, empty(filtered
        ? { iconName: 'search', title: 'Никого не нашли', text: 'Измените запрос или сбросьте фильтры.' }
        : { iconName: 'users', title: 'Пользователей пока нет', text: 'Добавьте локального пользователя или заведите доменного — данные подтянутся из каталога.', action: can('users:write') ? button('Добавить пользователя', { kind: 'primary', iconName: 'user-plus', onClick: () => createUser(ctx) }) : null }));
      return;
    }
    fill(results, table({
      caption: 'Пользователи',
      columns: [
        { label: 'Пользователь', primary: true, render: (u) => cellMain(u.display_name || u.login, u.display_name ? u.login : null, { href: `#/users/${u.id}`, mono: true }) },
        { label: 'Источник', render: (u) => SOURCE[u.source] || u.source },
        { label: 'Группы', opt: true, render: (u) => (u.groups.length ? h('div', { class: 'chips' }, u.groups.slice(0, 3).map((g) => chip(g.name)), u.groups.length > 3 ? chip(`+${u.groups.length - 3}`) : null) : null) },
        { label: 'Второй фактор', render: factorsCell },
        { label: 'Статус', render: (u) => h('div', { class: 'chips' }, userStatus(u), u.admin_role ? chip(u.admin_role_label || 'Роль удалена', 'role') : null) },
        { label: 'Последний вход', opt: 2, render: (u) => timeEl(u.last_login_at) },
        { cls: 'act', render: (u) => h('div', { class: 'row-acts' }, can('users:write') && u.status === 'active' ? pick(u) : null, rowMenu(ctx, u, load)) },
      ],
      rows: data.items,
    }),
    data.total > SIZE ? pager({ page: st.page, size: SIZE, total: data.total, onPage: (p) => { st.page = p; load(); } }) : null);
  }
  await load();
}

function rowMenu(ctx, u, reload) {
  const { can, navigate } = ctx;
  if (!can('users:write') && !can('devices:write')) return null;   // только «открыть» — это уже делает ссылка в строке
  return actionMenu([
    { label: 'Открыть карточку', icon: 'chevron-right', onSelect: () => navigate(`#/users/${u.id}`) },
    can('devices:write') ? { label: 'Привязать телефон', icon: 'qr-code', onSelect: () => enrollPhone(u) } : null,
    can('users:write') && u.status === 'active' ? { label: 'Пригласить по почте', icon: 'send', onSelect: () => inviteDialog(ctx, [u], reload) } : null,
    can('users:write') && u.locked_until ? { label: 'Снять блокировку', icon: 'lock-open', onSelect: () => unlock(u, reload) } : null,
    can('users:write') ? (u.status === 'active'
      ? { label: 'Отключить учётную запись', icon: 'ban', danger: true, onSelect: () => setStatus(u, 'disabled', reload) }
      : { label: 'Включить учётную запись', icon: 'circle-check', onSelect: () => setStatus(u, 'active', reload) }) : null,
  ], `Действия: ${u.login}`);
}

// ------------------------------------------------------------------ загрузка из файла
const FIELD = { display_name: 'имя', email: 'почта', phone: 'телефон', groups: 'группы', status: 'состояние' };
const IMPORT_ACTION = { create: ['ok', 'Создать'], update: ['ok', 'Изменить'], same: ['neutral', 'Без изменений'], error: ['error', 'Ошибка'] };
// Excel в русской Windows сохраняет CSV в windows-1251
const decode = (buf) => { try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { return new TextDecoder('windows-1251').decode(buf); } };

function importDialog(ctx) {
  const value = (v) => (Array.isArray(v) ? v.join(', ') : v === 'active' ? 'активен' : v === 'disabled' ? 'отключён' : v) || '—';
  const file = h('input', { type: 'file', class: 'input', id: 'csv-file', accept: '.csv,text/csv,text/plain' });
  const out = h('div', { class: 'stack-s', 'aria-live': 'polite' });
  const apply = button('Применить', { kind: 'primary', disabled: true });
  const cancel = button('Отмена', { kind: 'ghost' });
  let text = '';
  const m = modal({
    title: 'Загрузка пользователей из файла', size: 'lg', actions: [cancel, apply],
    body: h('div', { class: 'stack' },
      h('div', { class: 'stack-s' },
        h('p', { class: 'muted', text: 'Таблица в формате CSV, до 500 строк. В первой строке — названия столбцов:' }),
        h('p', { class: 'mono break', text: 'login;display_name;email;phone;groups;status;password' }),
        h('ul', { class: 'hint' },
          h('li', { text: 'Обязателен только login. Пароль (от 12 символов) нужен новым пользователям; у существующих он не меняется.' }),
          h('li', { text: 'Несколько групп пишите через черту: Бухгалтерия|VPN. Группы из файла заменяют прежние. Подойдёт название в MFA Gate или связанная с ним группа каталога.' }),
          h('li', { text: 'Пустая ячейка ничего не меняет. Доменных пользователей файл не заводит, но группы им назначить может.' }))),
      h('div', { class: 'field' }, h('label', { for: 'csv-file', text: 'Файл' }), file), out),
  });
  const send = async (applyNow) => {
    fill(out, loadingRegion(3));
    apply.disabled = true;
    let r;
    try { r = await post('/users/import', { csv: text, apply: applyNow }); } catch (err) { fill(out, notice('error', err.message)); return; }
    const c = r.count;
    if (r.applied) { m.close(); toast(`Создано: ${num(c.create)}, изменено: ${num(c.update)}`); ctx.reload(); return; }
    const rows = r.rows.filter((x) => x.action !== 'same').sort((a, b) => (b.action === 'error') - (a.action === 'error'));
    apply.disabled = Boolean(c.error) || !rows.length;
    fill(out,
      notice(c.error ? 'error' : rows.length ? 'info' : 'ok', c.error ? `Строк с ошибками: ${num(c.error)}. Исправьте их и выберите файл снова — пока ничего не изменено.`
        : rows.length ? `Будет создано: ${num(c.create)}, изменено: ${num(c.update)}, без изменений: ${num(c.same)}. Проверьте и нажмите «Применить».` : 'Всё уже совпадает с файлом, менять нечего.'),
      r.ignored.length ? h('p', { class: 'hint', text: `Эти столбцы не используются: ${r.ignored.join(', ')}.` }) : null,
      rows.length ? table({ caption: 'Что изменится', rows, columns: [
        { label: 'Пользователь', primary: true, render: (x) => cellMain(x.login || '—', `строка ${x.line}`) },
        { label: 'Действие', render: (x) => statusBadge(...IMPORT_ACTION[x.action]) },
        { label: 'Подробности', render: (x) => h('div', { class: 'cell-main' }, x.errors.length ? x.errors.map((e) => h('span', { class: 't1', text: e }))
          : Object.entries(x.changes).map(([k, [was, now]]) => h('span', { class: 't2', text: x.action === 'create' ? `${FIELD[k]}: ${value(now)}` : `${FIELD[k]}: ${value(was)} → ${value(now)}` }))) },
      ] }) : null);
  };
  file.addEventListener('change', async () => {
    if (!file.files[0]) return;
    text = decode(await file.files[0].arrayBuffer());
    file.value = '';   // тот же исправленный файл можно выбрать ещё раз
    send(false);
  });
  cancel.addEventListener('click', () => m.close());
  apply.addEventListener('click', () => busy(apply, () => send(true)));
}

// ------------------------------------------------------------------ пропуск одного входа
const canSkip = (ctx, r) => r.status === 'pending' && ['push', 'telegram', 'max', 'express'].includes(r.method) && !['admin', 'portal'].includes(r.channel)
  && ctx.can('requests:write') && r.login !== ctx.me.login;
export const skipButton = (ctx, r, done) => (canSkip(ctx, r) ? button('Пропустить этот вход', { size: 'sm', iconName: 'lock-open', ariaLabel: `Пропустить вход: ${r.login}`, onClick: () => skipDialog(r, done) }) : null);
function skipDialog(r, done) {
  formDialog({
    title: 'Пропустить этот вход?', subtitle: `${r.login} → ${r.resource || r.client}`, submitLabel: 'Пропустить без подтверждения',
    fields: [
      { type: 'node', node: notice('warning', `Сотрудник войдёт один раз без второго фактора${r.source_ip ? `, адрес ${r.source_ip}` : ''}. Сначала убедитесь, что это он: позвоните по известному вам номеру.`) },
      { name: 'reason', label: 'Причина', type: 'textarea', rows: 2, required: true, placeholder: 'Телефон в ремонте, личность проверена звонком', hint: 'Попадёт в журнал вместе с вашим именем.' },
    ],
    async onSubmit(v) { await post(`/auth-requests/${r.id}/skip`, v); toast('Вход пропущен', 'warning'); done(); },
  });
}
// Запрос живёт меньше минуты: пока карточка открыта, спрашиваем сервер сами
function pendingWatch(ctx, u) {
  const slot = h('div', { class: 'c-12 stack', 'aria-live': 'polite', hidden: true });
  let shown = '';
  const tick = async () => {
    if (ctx.signal.aborted) return;
    try {
      const { items } = await get('/auth-requests', { login: u.login, status: 'pending', size: 20 }, ctx.signal);
      const mine = items.filter((r) => r.login === u.login && canSkip(ctx, r));
      const key = mine.map((r) => r.id).join();
      if (key !== shown) {
        shown = key;
        slot.hidden = !mine.length;
        fill(slot, mine.map((r) => notice('warning', `Сейчас ждёт подтверждения: ${r.resource || r.client}${r.source_ip ? `, адрес ${r.source_ip}` : ''}.`, skipButton(ctx, r, ctx.reload))));
      }
    } catch { /* нет связи — следующая попытка через 5 секунд */ }
    if (!ctx.signal.aborted) setTimeout(tick, 5000);
  };
  tick();
  return slot;
}

// ------------------------------------------------------------------ что разрешено
const WHY = { resource_disabled: 'Ресурс отключён', site_groups: 'Сайт не открыт группам сотрудника', no_factor: 'Нет подходящего способа подтверждения', no_factor_allowed: 'Подходящего способа нет, правило пускает по паролю' };
// Почта ActiveSync: пока устройство не одобрено, письма на него не идут; одобрить может сотрудник в кабинете или администратор
function activesyncPanel(ctx, u) {
  const { can } = ctx;
  const box = h('div');
  const load = async () => {
    let r;
    try { r = await get(`/users/${u.id}/activesync`, undefined, ctx.signal); } catch (err) {
      if (err.name !== 'AbortError') fill(box, notice('error', err.message));
      return;
    }
    if (!r.items.length) return clear(box);
    const act = async (fn, done) => { try { await fn(); toast(done); load(); } catch (err) { toastError(err); } };
    fill(box, panel({
      title: 'Почта ActiveSync', count: r.items.filter((d) => d.approved).length,
      body: h('ul', { class: 'list-rows' }, r.items.map((d) => h('li', null,
        h('div', { class: 'cell-main' }, h('span', { class: 't1', text: d.resource }), h('span', { class: 't2 mono', text: d.device_id }),
          h('span', { class: 't2' }, d.approved ? statusBadge('ok', 'Одобрено', 'plain') : statusBadge('pending', 'Ожидает', 'plain'), ' ', `с адреса ${d.source_ip || 'неизвестен'}`)),
        can('devices:write') ? h('span', null,
          d.approved ? null : button('Одобрить', { size: 'sm', onClick: () => act(() => post(`/users/${u.id}/activesync/${d.id}/approve`), 'Устройство одобрено') }),
          button(d.approved ? 'Отозвать' : 'Отказать', { kind: 'danger-ghost', size: 'sm', onClick: async () => {
            if (await confirmDialog({ title: d.approved ? 'Отозвать устройство?' : 'Отказать устройству?', danger: true, confirmLabel: d.approved ? 'Отозвать' : 'Отказать',
              text: 'Почта на этом устройстве перестанет открываться, пока его снова не одобрят.', action: () => del(`/users/${u.id}/activesync/${d.id}`) })) { toast('Устройство удалено'); load(); }
          } })) : h('span')))),
    }));
  };
  load();
  return box;
}

function accessPanel(ctx, u) {
  const ip = h('input', { class: 'input mono', id: 'acc-ip', type: 'text', placeholder: 'неизвестен', autocomplete: 'off', spellcheck: 'false', value: u.requests.find((r) => r.source_ip)?.source_ip || '' });
  const device = h('input', { class: 'input mono', id: 'acc-device', type: 'text', placeholder: 'неизвестно', autocomplete: 'off', spellcheck: 'false', title: 'Calling-Station-Id: MAC или имя устройства из RADIUS' });
  const at = h('input', { class: 'input', id: 'acc-at', type: 'datetime-local' });
  const go = button('Проверить', { type: 'submit' });
  const out = h('div', { 'aria-live': 'polite' }, loadingRegion(3));
  const bar = h('form', { class: 'toolbar', novalidate: true },
    h('div', { class: 'field tb-3' }, h('label', { for: 'acc-ip', text: 'Адрес сотрудника' }), ip),
    h('div', { class: 'field tb-3' }, h('label', { for: 'acc-device', text: 'Устройство (MAC или имя)' }), device),
    h('div', { class: 'field tb-3' }, h('label', { for: 'acc-at', text: 'Когда (пусто — сейчас)' }), at),
    h('div', { class: 'field tb-3' }, go));
  const load = async () => {
    let r;
    try { r = await get(`/users/${u.id}/access`, { ip: ip.value.trim(), device: device.value.trim(), at: at.value }, ctx.signal); } catch (err) {
      if (err.name !== 'AbortError') fill(out, notice('error', err.message));
      return;
    }
    fill(out, table({ caption: 'Что разрешено сотруднику', rows: r.items, columns: [
      { label: 'Ресурс', primary: true, render: (x) => cellMain(x.resource, x.policy ? `Правило: ${x.policy}` : 'Правила не заданы: нужен второй фактор') },
      { label: 'Итог', render: (x) => h('div', { class: 'cell-main' },
        x.action === 'deny' ? statusBadge('error', 'Не войдёт') : x.action === 'allow' ? statusBadge('warning', 'По одному паролю') : statusBadge('ok', 'Со вторым фактором'),
        x.why ? h('span', { class: 't2', text: WHY[x.why] }) : null,
        x.remember_hours ? h('span', { class: 't2', text: `повторно не спросит ${x.remember_hours} ч с этого адреса` }) : null) },
      { label: 'Чем подтвердит', render: (x) => (x.action === 'mfa' ? x.ready.map((k) => METHOD[k]).join(', ') : x.why?.startsWith('no_factor') ? h('span', { class: 't2', text: `подошло бы: ${x.methods.map((k) => METHOD[k]).join(', ')}` }) : null) },
    ] }), h('p', { class: 'panel-body hint', text: `Расчёт на ${r.at.slice(0, 16).replace('T', ' ')}, часовой пояс ${r.timezone}. Пароль считается верным.` }));
  };
  bar.addEventListener('submit', (e) => { e.preventDefault(); busy(go, load); });
  load();
  return panel({ title: 'Что разрешено', body: [bar, out] });
}

// ------------------------------------------------------------------ действия
async function groupOptions(can) {
  if (!can('groups:read')) return null;
  try { return (await get('/groups')).items.map((g) => ({ value: g.id, label: g.name, hint: g.directory_group ? `Каталог: ${g.directory_group}` : '' })); } catch { return null; }
}
async function roleOptions(can) {
  if (!canRoles(can)) return null;
  const own = await get('/roles').then((r) => r.items.map((x) => ({ value: x.code, label: x.name })));
  return [{ value: '', label: 'Нет — обычный пользователь' }, ...Object.entries(ROLES).map(([value, label]) => ({ value, label })), ...own];
}

async function createUser(ctx) {
  const { can, navigate } = ctx;
  const groups = await groupOptions(can);
  let roles;
  try { roles = await roleOptions(can); } catch (err) { toastError(err); return; }
  const domain = can('ldap:read') && (await get('/ldap').catch(() => null))?.total > 0;
  const fields = [
    { name: 'source', type: 'choices', label: 'Какой у сотрудника пароль', default: domain ? 'ldap' : 'local', options: [
      { value: 'ldap', label: 'Доменный', icon: 'network', hint: domain === false && can('ldap:read') ? 'Сначала подключите домен: «Настройки → Домен (AD)».' : 'Как при входе в компьютер. Имя, почта и группы подтянутся из домена.' },
      { value: 'local', label: 'Отдельный', icon: 'key', hint: 'Для тех, кого нет в домене. Пароль хранится в MFA Gate.' },
    ] },
    { name: 'login', label: 'Логин', required: true, mono: true, half: true, hint: 'Доменный — тот же, что для входа в компьютер.' },
    { name: 'display_name', label: 'Имя', half: true },
    { name: 'password', label: 'Пароль', type: 'password', autocomplete: 'new-password', trim: false, hint: 'Не короче 12 символов.' },
    ctx.me.group_scope && groups ? { name: 'group_ids', type: 'checks', label: 'Группы', required: true, options: groups, hint: 'Ваша роль видит только сотрудников этих групп: выберите хотя бы одну.' } : null,
    { type: 'more', label: 'Дополнительно' },
    { name: 'email', label: 'Почта', type: 'email', half: true },
    { name: 'phone', label: 'Телефон', type: 'tel', half: true, hint: 'Несколько номеров — через «;»: код по SMS уйдёт на каждый.' },
    groups && !ctx.me.group_scope ? { name: 'group_ids', type: 'checks', label: 'Группы', options: groups, emptyText: 'Групп пока нет — их можно создать в разделе «Группы».' } : null,
    roles ? { name: 'admin_role', type: 'select', label: 'Роль в панели управления', options: roles, hint: 'Администратор обязан подключить второй фактор при первом входе.' } : null,
  ].filter(Boolean);
  formDialog({
    title: 'Новый пользователь', size: 'lg', fields, submitLabel: 'Создать',
    onReady: (f) => {
      const sync = () => {
        const ldap = f.controls.source.getValue() === 'ldap';
        for (const k of ['password', 'display_name', 'email', 'phone']) f.show(k, !ldap);   // остальное придёт из домена
      };
      f.controls.source.addEventListener('change', sync);
      sync();
    },
    async onSubmit(v) {
      const body = { login: v.login, source: v.source, display_name: v.display_name || '', email: v.email || null, phone: v.phone || null, group_ids: v.group_ids || [] };
      if (v.source === 'local') body.password = v.password || null;
      if (v.admin_role) body.admin_role = v.admin_role;
      const u = await post('/users', body);
      toast(`Пользователь ${u.login} создан`);
      navigate(`#/users/${u.id}`);
    },
  });
}

async function setStatus(u, status, reload) {
  if (status === 'disabled') {
    const ok = await confirmDialog({
      title: 'Отключить учётную запись?', target: u.display_name ? `${u.login} — ${u.display_name}` : u.login, danger: true, confirmLabel: 'Отключить',
      text: 'Пользователь не сможет войти ни через VPN, ни в панель. Устройства и TOTP сохранятся — учётную запись можно включить обратно.',
      action: () => patch(`/users/${u.id}`, { status }),
    });
    if (!ok) return;
    toast('Учётная запись отключена');
  } else {
    try { await patch(`/users/${u.id}`, { status }); toast('Учётная запись включена'); } catch (err) { return toastError(err); }
  }
  reload();
}
async function allowReenroll(u, reload) {
  const ok = await confirmDialog({ title: 'Разрешить повторную настройку?', target: u.display_name ? `${u.login} — ${u.display_name}` : u.login, confirmLabel: 'Разрешить',
    text: 'В течение 24 часов сотрудник сможет войти в личный кабинет по одному паролю (из сети компании) и настроить новый второй фактор. Используйте, когда телефон потерян: сначала отзовите его. Разрешение гаснет после настройки.',
    action: () => post(`/users/${u.id}/reenroll`) });
  if (ok) { toast('Повторная настройка разрешена на 24 часа'); reload(); }
}

async function resetBackup(u, reload) {
  const ok = await confirmDialog({ title: 'Сбросить запасные коды?', danger: true, confirmLabel: 'Сбросить', target: u.login,
    text: 'Все неиспользованные запасные коды перестанут действовать. Сотрудник сможет создать новые в личном кабинете.', action: () => del(`/users/${u.id}/backup-codes`) });
  if (ok) { toast('Запасные коды сброшены'); reload(); }
}

async function unlock(u, reload) {
  try { await post(`/users/${u.id}/unlock`); toast('Блокировка снята'); reload(); } catch (err) { toastError(err); }
}

export async function enrollPhone(u) {
  let data;
  try { data = await post(`/users/${u.id}/enrollment`); } catch (err) { return toastError(err); }
  const done = button('Готово', { kind: 'primary' });
  const m = modal({
    title: 'Привязка телефона', subtitle: u.display_name ? `${u.display_name} (${u.login})` : u.login, size: 'lg',
    body: [
      h('div', { class: 'qr-wrap' }, qrImage(data.qr_svg, 'QR-код привязки телефона'),
        h('div', { class: 'qr-side' },
          h('ol', null,
            h('li', { text: 'Установите приложение MFA Gate на телефон пользователя.' }),
            h('li', { text: 'Нажмите «Сканировать QR-код» и наведите камеру на этот код.' }),
            h('li', { text: 'Телефон появится в карточке пользователя в разделе «Телефоны».' })),
          notice('warning', `Код одноразовый и действует до ${fmtDate(data.expires_at)}. Не пересылайте его по почте и в мессенджерах — по нему можно привязать чужой телефон.`))),
      h('details', null, h('summary', { class: 'hint', text: 'Ссылка привязки для ручного ввода' }), secretBox(data.uri, 'Скопировать ссылку привязки')),
    ],
    actions: [done],
  });
  done.addEventListener('click', () => m.close());
}

export async function issueTotp(u, onDone) {
  let data;
  try { data = await post(`/users/${u.id}/totp`); } catch (err) { return toastError(err); }
  const grouped = data.secret.replace(/(.{4})/g, '$1 ').trim();
  formDialog({
    title: 'Выпуск TOTP', subtitle: u.display_name ? `${u.display_name} (${u.login})` : u.login, size: 'lg', submitLabel: 'Подтвердить',
    fields: [
      { type: 'node', node: h('div', { class: 'qr-wrap' }, qrImage(data.qr_svg, 'QR-код TOTP'),
        h('div', { class: 'qr-side' },
          h('ol', null,
            h('li', { text: 'Отсканируйте код в приложении-аутентификаторе или введите секрет вручную.' }),
            h('li', { text: 'Введите шестизначный код, который покажет приложение.' })),
          secretBox(grouped, 'Скопировать секрет'))) },
      { name: 'code', label: 'Код из приложения', required: true, mono: true, inputmode: 'numeric', autocomplete: 'one-time-code', half: true },
      { name: 'name', label: 'Название', default: 'Аутентификатор', half: true, hint: 'Чтобы отличать несколько TOTP.' },
    ],
    async onSubmit(v) {
      await post(`/users/${u.id}/totp/${data.factor_id}/confirm`, { code: v.code.replace(/\s+/g, ''), name: v.name || 'Аутентификатор' });
      toast('TOTP подключён');
      onDone?.();
    },
  });
}

// Готовый токен: секрет приходит от поставщика, код с экрана токена подтверждает, что всё введено верно
function addToken(u, onDone) {
  formDialog({
    title: 'Аппаратный токен', subtitle: u.display_name ? `${u.display_name} (${u.login})` : u.login, submitLabel: 'Привязать',
    fields: [
      { name: 'secret', label: 'Секрет токена', required: true, mono: true, hint: 'Его присылает поставщик вместе с токеном: Base32 или шестнадцатеричный.' },
      { name: 'name', label: 'Номер токена', required: true, placeholder: 'SN 2308123456', hint: 'Чтобы понять, какой токен у кого.' },
      { name: 'code', label: 'Код на экране токена', required: true, mono: true, inputmode: 'numeric', hint: 'Тот, что показывает сейчас.' },
      { type: 'more', label: 'Если код не шестизначный или меняется не раз в 30 секунд' },
      { name: 'digits', type: 'select', label: 'Цифр в коде', half: true, default: '6', options: [{ value: '6', label: '6' }, { value: '8', label: '8' }] },
      { name: 'period', type: 'select', label: 'Код меняется раз в', half: true, default: '30', options: [{ value: '30', label: '30 секунд' }, { value: '60', label: '60 секунд' }, { value: '0', label: 'по кнопке (по счётчику, HOTP)' }] },
      { name: 'algorithm', type: 'select', label: 'Алгоритм', default: 'sha1', options: [{ value: 'sha1', label: 'SHA-1 (обычный)' }, { value: 'sha256', label: 'SHA-256' }, { value: 'sha512', label: 'SHA-512' }] },
    ],
    async onSubmit(v) {
      await post(`/users/${u.id}/totp/token`, { ...v, digits: Number(v.digits), period: Number(v.period), code: v.code.replace(/\s+/g, '') });
      toast('Токен привязан');
      onDone?.();
    },
  });
}

// ------------------------------------------------------------------ карточка
export async function userCard(ctx) {
  const { main, params, can, signal, navigate } = ctx;
  main.append(h('div', { class: 'panel' }, loadingRegion(4)));
  const u = await get(`/users/${encodeURIComponent(params.id)}`, null, signal);
  const reload = () => ctx.reload();
  const fromList = /^#\/users(\?|$)/.test(ctx.prev || '');
  const name = u.display_name || u.login;

  const actions = [
    can('devices:write') ? button('Привязать телефон', { kind: 'primary', iconName: 'qr-code', onClick: () => enrollPhone(u) }) : null,
    can('users:write') ? button('Изменить', { iconName: 'pencil', onClick: () => editUser(ctx, u) }) : null,
    can('users:write') ? actionMenu([
      u.locked_until ? { label: 'Снять блокировку', icon: 'lock-open', onSelect: () => unlock(u, reload) } : null,
      u.status === 'active' ? { label: 'Пригласить по почте', icon: 'send', onSelect: () => inviteDialog(ctx, [u], reload) } : null,
      can('devices:write') ? { label: 'Разрешить повторную настройку', icon: 'refresh-cw', onSelect: () => allowReenroll(u, reload) } : null,
      can('devices:write') && u.backup_codes_left ? { label: 'Сбросить запасные коды', icon: 'list-checks', onSelect: () => resetBackup(u, reload) } : null,
      u.status === 'active'
        ? { label: 'Отключить учётную запись', icon: 'ban', onSelect: () => setStatus(u, 'disabled', reload) }
        : { label: 'Включить учётную запись', icon: 'circle-check', onSelect: () => setStatus(u, 'active', reload) },
      '-',
      { label: 'Удалить пользователя', icon: 'trash-2', danger: true, onSelect: async () => {
        const ok = await confirmDialog({ title: 'Удалить пользователя?', target: u.display_name ? `${u.login} — ${u.display_name}` : u.login, danger: true, confirmLabel: 'Удалить',
          text: 'Будут удалены учётная запись, привязанные телефоны и TOTP. История входов и журнал сохранятся. Действие нельзя отменить.',
          action: () => del(`/users/${u.id}`) });
        if (ok) { toast(`Пользователь ${u.login} удалён`); navigate('#/users'); }
      } },
    ], 'Другие действия') : null,
  ];

  const head = pageHead({
    title: name,
    back: { href: '#/users', label: 'Пользователи', onClick: fromList ? (e) => { e.preventDefault(); history.back(); } : null },
    meta: [h('span', { class: 'chip mono', text: u.login }), userStatus(u), chip(SOURCE[u.source] || u.source), u.admin_role ? chip(u.admin_role_label || 'Роль удалена', 'role') : null],
    actions,
  });

  const activeDevices = u.device_list.filter((d) => d.status === 'active');
  const noFactor = !activeDevices.length && !u.messenger_list.length && !u.key_list.length && !u.totp_list.some((t) => t.status === 'active');
  const warn = [];
  if (u.status === 'disabled') warn.push(notice('neutral', 'Учётная запись отключена: вход запрещён по всем каналам.'));
  if (u.locked_until) warn.push(notice('warning', `Временно заблокирован после неудачных попыток входа до ${fmtDate(u.locked_until)}.`,
    can('users:write') ? button('Снять блокировку', { size: 'sm', iconName: 'lock-open', onClick: () => unlock(u, reload) }) : null));
  if (noFactor) warn.push(notice('warning', 'Нет второго фактора: пользователь не сможет войти, пока не привяжет телефон, мессенджер или TOTP. Исключение — код по SMS, если он разрешён правилом и номер записан в карточке.'));
  if (u.reenroll_until) warn.push(notice('info', `Разрешена самостоятельная повторная настройка в личном кабинете до ${fmtDate(u.reenroll_until)}.`));

  const devices = panel({
    title: 'Телефоны', count: activeDevices.length,
    body: u.device_list.length ? h('ul', { class: 'list-rows' }, u.device_list.map((d) => h('li', null,
      h('div', { class: 'cell-main' }, h('span', { class: 't1', text: d.name }),
        h('span', { class: 't2', text: [d.platform, d.app_version && `версия ${d.app_version}`, d.number_match ? null : 'не сверяет число', d.push_provider === 'none' ? 'без push-канала' : `push: ${d.push_provider}`].filter(Boolean).join(', ') }),
        h('span', { class: 't2' }, d.status === 'active' ? statusBadge('ok', 'Активен', 'plain') : statusBadge('neutral', 'Отозван', 'plain'), ' ', 'на связи ', timeEl(d.last_seen_at))),
      d.status === 'active' && can('devices:write') ? button('Отозвать', { kind: 'danger-ghost', size: 'sm', onClick: () => revokeDevice(d, reload) }) : h('span')))) :
      empty({ iconName: 'smartphone', title: 'Телефон не привязан', text: 'Нажмите «Привязать телефон» и покажите пользователю QR-код — подтверждать входы можно будет одним нажатием.', compact: true }),
  });

  const totps = panel({
    title: 'TOTP', count: u.totp_list.filter((t) => t.status === 'active').length,
    actions: can('devices:write') ? [button('Токен', { size: 'sm', iconName: 'key', onClick: () => addToken(u, reload), ariaLabel: 'Привязать аппаратный токен' }), button('Выпустить', { size: 'sm', iconName: 'plus', onClick: () => issueTotp(u, reload) })] : null,
    body: u.totp_list.length ? h('ul', { class: 'list-rows' }, u.totp_list.map((t) => h('li', null,
      h('div', { class: 'cell-main' }, h('span', { class: 't1', text: t.name }),
        h('span', { class: 't2' }, t.status === 'active' ? statusBadge('ok', 'Подключён', 'plain') : statusBadge('pending', 'Не подтверждён', 'plain'), ' ', 'использован ', timeEl(t.last_used_at))),
      can('devices:write') ? button('Удалить', { kind: 'danger-ghost', size: 'sm', onClick: async () => {
        const ok = await confirmDialog({ title: `Удалить TOTP «${t.name}»?`, danger: true, confirmLabel: 'Удалить', text: 'Коды из этого приложения перестанут приниматься.', action: () => del(`/users/${u.id}/totp/${t.id}`) });
        if (ok) { toast('TOTP удалён'); reload(); }
      } }) : h('span')))) :
      empty({ iconName: 'key', title: 'TOTP не выпущен', text: 'Запасной способ: коды из приложения-аутентификатора работают без интернета.', compact: true }),
  });

  const keys = u.key_list.length ? panel({
    title: 'Ключи безопасности', count: u.key_list.length,
    body: h('ul', { class: 'list-rows' }, u.key_list.map((key) => h('li', null,
      h('div', { class: 'cell-main' }, h('span', { class: 't1', text: key.name }), h('span', { class: 't2' }, `для ${key.host}, использован `, timeEl(key.last_used_at))),
      can('devices:write') ? button('Удалить', { kind: 'danger-ghost', size: 'sm', onClick: async () => {
        if (await confirmDialog({ title: `Удалить ключ «${key.name}»?`, danger: true, confirmLabel: 'Удалить', text: 'Войти с этим ключом больше не получится.', action: () => del(`/users/${u.id}/keys/${key.id}`) })) { toast('Ключ удалён'); reload(); }
      } }) : h('span')))),
  }) : null;

  const messengers = u.messenger_list.length ? panel({
    title: 'Мессенджеры', count: u.messenger_list.length,
    body: h('ul', { class: 'list-rows' }, u.messenger_list.map((x) => h('li', null,
      h('div', { class: 'cell-main' }, h('span', { class: 't1', text: MESSENGER[x.kind] }), h('span', { class: 't2' }, x.name ? `${x.name}, ` : '', 'использован ', timeEl(x.last_used_at))),
      can('devices:write') ? button('Отвязать', { kind: 'danger-ghost', size: 'sm', onClick: async () => {
        const ok = await confirmDialog({ title: `Отвязать ${MESSENGER[x.kind]}?`, target: x.name || u.login, danger: true, confirmLabel: 'Отвязать', text: 'Подтверждать вход этим способом больше не получится.', action: () => del(`/users/${u.id}/messengers/${x.id}`) });
        if (ok) { toast(`${MESSENGER[x.kind]} отвязан`); reload(); }
      } }) : h('span')))),
  }) : null;

  const requests = panel({
    title: 'Последние входы',
    actions: can('requests:read') ? [button('Вся история', { kind: 'ghost', size: 'sm', href: `#/history?login=${encodeURIComponent(u.login)}` })] : null,
    body: u.requests.length ? table({
      caption: 'Последние входы пользователя',
      columns: [
        { label: 'Когда', primary: true, render: (r) => h('div', { class: 'cell-main' }, h('span', { class: 't1', text: fmtDate(r.created_at) }), h('span', { class: 't2', text: r.resource || r.client || '' })) },
        { label: 'Результат', render: (r) => { const [s, t] = REQUEST_STATUS[r.status] || ['neutral', r.status]; return h('div', { class: 'cell-main' }, statusBadge(s, t), r.reason_text ? h('span', { class: 't2', text: r.reason_text }) : null); } },
        { label: 'Канал', opt: true, render: (r) => [CHANNEL[r.channel] || r.channel, r.method ? `, ${METHOD[r.method] || r.method}` : ''].join('') },
        { label: 'Адрес', opt: true, render: (r) => (r.source_ip ? h('span', { class: 'td-mono', text: r.source_ip }) : null) },
      ],
      rows: u.requests,
    }) : empty({ iconName: 'history', title: 'Входов ещё не было', compact: true }),
  });

  const profile = panel({
    title: 'Профиль',
    body: h('div', { class: 'panel-body' }, h('dl', { class: 'kv' },
      h('dt', { text: 'Логин' }), h('dd', null, h('span', { class: 'mono', text: u.login })),
      h('dt', { text: 'Почта' }), h('dd', { text: u.email || '—' }),
      h('dt', { text: 'Телефон' }), h('dd', { text: u.phone || '—' }),
      Object.entries(u.extra || {}).map(([k, v]) => [h('dt', { text: k }), h('dd', { text: v || '—' })]),
      h('dt', { text: 'Источник' }), h('dd', { text: SOURCE[u.source] || u.source }),
      h('dt', { text: 'Роль' }), h('dd', { text: u.admin_role_label || 'Нет доступа к панели' }),
      h('dt', { text: 'Группы' }), h('dd', null, u.groups.length ? h('div', { class: 'chips' }, u.groups.map((g) => chip(g.name))) : '—'),
      h('dt', { text: 'Атрибуты VPN-шлюзу' }), h('dd', null, u.radius_attributes?.length ? h('div', { class: 'chips' }, u.radius_attributes.map((a) => chip(a))) : '—'),
      u.directory_radius_attributes?.length ? [h('dt', { text: 'Из каталога' }), h('dd', null, h('div', { class: 'chips' }, u.directory_radius_attributes.map((a) => chip(a))))] : [],
      u.source === 'ldap' ? [h('dt', { text: 'Группы каталога' }), h('dd', null, u.directory_groups.length ? h('div', { class: 'chips' }, u.directory_groups.filter((g) => !g.includes('=')).slice(0, 12).map((g) => chip(g))) : '—')] : null,
      h('dt', { text: 'Запасные коды' }), h('dd', { text: u.backup_codes_left ? `осталось ${num(u.backup_codes_left)}` : 'не созданы' }),
      h('dt', { text: 'Последний вход' }), h('dd', { text: fmtDate(u.last_login_at) }),
      h('dt', { text: 'Создан' }), h('dd', { text: fmtDate(u.created_at) }))),
  });

  clear(main).append(head, h('div', { class: 'grid' },
    warn.length ? h('div', { class: 'c-12 stack' }, warn) : null,
    can('requests:read') && can('requests:write') ? pendingWatch(ctx, u) : null,
    h('div', { class: 'c-8 stack' }, h('div', { class: 'grid stretch' }, h('div', { class: 'c-6 stack' }, devices), h('div', { class: 'c-6 stack' }, totps)), messengers, keys, activesyncPanel(ctx, u), can('policies:read') ? accessPanel(ctx, u) : null, requests),
    h('div', { class: 'c-4 stack' }, profile)));
}

async function revokeDevice(d, reload) {
  const ok = await confirmDialog({
    title: `Отозвать «${d.name}»?`, danger: true, confirmLabel: 'Отозвать',
    text: 'Телефон перестанет получать запросы и не сможет подтверждать входы. Чтобы вернуть его, понадобится новая привязка.',
    action: () => post(`/devices/${d.id}/revoke`),
  });
  if (ok) { toast('Устройство отозвано'); reload(); }
}
export { revokeDevice };

async function editUser(ctx, u) {
  const { can } = ctx;
  const groups = await groupOptions(can);
  let roles;
  try { roles = await roleOptions(can); } catch (err) { toastError(err); return; }
  const local = u.source === 'local';
  // атрибуты шлюза — те же права, что у групп: оператор и роль по группам их не меняют
  const attrNames = can('groups:write') && !ctx.me.group_scope ? await get('/groups').then((r) => r.radius_attributes, () => []) : null;
  const fields = [
    { name: 'display_name', label: 'Имя', half: true },
    { name: 'email', label: 'Почта', type: 'email', half: true },
    { name: 'phone', label: 'Телефон', type: 'tel', half: true, hint: 'Несколько номеров — через «;»: код по SMS уйдёт на каждый.' },
    { name: 'status', type: 'select', label: 'Состояние', half: true, options: [{ value: 'active', label: 'Активен' }, { value: 'disabled', label: 'Отключён — вход запрещён' }] },
    groups ? { name: 'group_ids', type: 'checks', label: 'Группы', options: groups, emptyText: 'Групп пока нет.' } : null,
    roles ? { name: 'admin_role', type: 'select', label: 'Роль в панели управления', options: roles } : null,
    local ? { name: 'password', label: 'Новый пароль', type: 'password', autocomplete: 'new-password', trim: false, hint: 'Оставьте пустым, чтобы не менять. Не короче 12 символов.' } : null,
    !local ? { type: 'node', node: notice('info', 'Пароль доменного пользователя меняется в каталоге. Имя, почта и телефон обновятся из каталога при следующем входе.') } : null,
    { name: 'extra', type: 'textarea', rows: 3, label: 'Свои поля', placeholder: 'Табельный номер: 00421', hint: 'По одному на строку: «Название: значение». Не больше 20.' },
    attrNames ? { name: 'radius_attributes', type: 'tags', mono: true, label: 'Передавать VPN-шлюзу', placeholder: 'Filter-Id=vpn-staff', suggest: attrNames.map((n) => `${n}=`),
      hint: 'Добавятся к атрибутам групп. Если имя одиночное (пул адресов, профиль), у сотрудника оно важнее групповых. Имя=значение, Enter после каждого.' } : null,
  ].filter(Boolean);
  formDialog({
    title: 'Изменить пользователя', subtitle: u.login, size: 'lg', fields,
    values: { ...u, group_ids: u.groups.map((g) => g.id), admin_role: u.admin_role || '', radius_attributes: u.radius_attributes || [], extra: Object.entries(u.extra || {}).map(([k, v]) => `${k}: ${v}`).join('\n') },
    async onSubmit(v) {
      const extra = Object.fromEntries((v.extra || '').split('\n').filter((line) => line.trim()).map((line) => {
        const [name, ...rest] = line.split(':');
        return [name.trim(), rest.join(':').trim()];
      }));
      const body = { display_name: v.display_name, email: v.email || null, phone: v.phone || null, status: v.status, extra };
      if (v.group_ids) body.group_ids = v.group_ids;
      if (canRoles(can) && (v.admin_role || '') !== (u.admin_role || '')) body.admin_role = v.admin_role;
      if (v.password) body.password = v.password;
      await patch(`/users/${u.id}`, body);
      if (attrNames && JSON.stringify(v.radius_attributes) !== JSON.stringify(u.radius_attributes || [])) {
        await put(`/users/${u.id}/radius-attributes`, { radius_attributes: v.radius_attributes || [] });
      }
      toast('Изменения сохранены');
      ctx.reload();
    },
  });
}
