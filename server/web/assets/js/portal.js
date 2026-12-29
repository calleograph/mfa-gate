// Портал сотрудника: вход доменной учётной записью, первичная настройка второго фактора, свои способы входа, история и сеансы.
import { api, get, post, del, setCsrf, setErrorLocale, onSessionLost, ApiError } from './api.js';
import { h, icon, appInfo, brandBox, contactBox, button, busy, notice, qrImage, secretBox, clear, fill, toast, toastError, confirmDialog, modal, form, formDialog, panel, table,
  cellMain, timeEl, fmtDate, statusBadge, empty, errorState, loadingRegion, themeSwitch, actionMenu, copyText, plural, num, pushWait, smsCode, segmented } from './ui.js';
import { REQUEST_STATUS, CHANNEL, METHOD, MESSENGER, MESSENGER_ICON } from './labels.js';
import { openDesk, deskSize } from './desk.js';
import { createKey, useKey, keysSupported } from './keys.js';
import { initLang, setLang, getLang, startLocalize, translate, ERR_EN } from './i18n.js';

// кабинет открыт на самом телефоне: навести камеру на свой же экран нельзя — вместо QR-кодов кнопки
const onAndroid = /Android/.test(navigator.userAgent);
const onPhone = onAndroid || /iPhone|iPad/.test(navigator.userAgent);

// английский интерфейс: язык выбран до первой отрисовки, тексты переводятся по мере появления на экране
initLang();
setErrorLocale((code) => (getLang() === 'en' && Object.hasOwn(ERR_EN, code) ? ERR_EN[code] : undefined));
startLocalize();

// переключатель RU/EN: на экране входа и в кабинете; в кабинете экран перерисовываем, чтобы даты и время стали на языке
const langSwitch = () => {
  const seg = segmented([{ value: 'ru', label: 'RU', ariaLabel: 'Русский' }, { value: 'en', label: 'EN', ariaLabel: 'English' }], getLang(),
    (v) => { setLang(v); if (me?.stage === 'ready' && !siteRequest() && !deskRequest()) cabinet(); }, 'Язык интерфейса');
  seg.classList.add('lang-seg');
  return seg;
};

// старые закладки панели (/#/users) — теперь панель живёт по адресу /admin/
if (/^#\/(users|groups|devices|resources|radius|ldap-proxy|api-clients|ldap|policies|history|problems|audit|diagnostics|publication)\b/.test(location.hash)) {
  location.replace('/admin/' + location.hash);
}

const root = document.getElementById('app');
let app = null;
appInfo.then((d) => { app = d; });
const DENIED = {
  reenroll: 'Подтверждение входа для вашей учётной записи уже настраивали. Если телефон потерян или сброшен, напишите администратору: он разрешит настроить заново.',
  network: 'Первый раз настроить вход можно только в офисе. Подключитесь к сети компании и войдите снова.',
  proxy: 'Сервер не может определить, из какой сети вы вошли, поэтому настройка закрыта. Сообщите администратору: в диагностике MFA Gate есть подсказка «Reverse proxy».',
  group: 'Вашей учётной записи настройку выполняет администратор. Обратитесь к нему.',
};
let me = null;
let stop = () => {};

onSessionLost(() => authScreen('Сессия истекла — войдите снова'));

function apply(state) {
  me = state;
  setCsrf(state.csrf);
  if (state.stage === 'ready' && !siteRequest() && !deskRequest()) cabinet(); else authScreen(null, state);
}

// Вход на сайт: сервер прислал сюда браузер с запросом сайта в адресе (#/sso/…), app:<id> — плитка в самом кабинете
const siteRequest = () => location.hash.match(/^#\/sso\/(.+)$/)?.[1];
// рабочий стол или терминал: #/desk/<id ресурса>
const deskRequest = () => location.hash.match(/^#\/desk\/([0-9a-f-]{36})$/)?.[1];
const SITE_ERRORS = { unknown_app: 'Этот сайт не подключён к MFA Gate или отключён администратором.', redirect_uri: 'Адрес возврата сайта не совпадает с тем, что записан в MFA Gate. Сообщите администратору.' };

const factorCount = (f) => (f ? f.totp.length + f.devices.length + f.messengers.length + f.keys.length : 0);
// способы, где человек нажимает кнопку, а не вводит код
const ASK = {
  push: { label: 'Запрос на телефон', icon: 'smartphone', text: 'Возьмите телефон, откройте уведомление MFA Gate и нажмите «Подтвердить».' },
  telegram: { label: MESSENGER.telegram, icon: MESSENGER_ICON.telegram, text: 'Откройте сообщение бота в Telegram и нажмите «Подтвердить».' },
  max: { label: MESSENGER.max, icon: MESSENGER_ICON.max, text: 'Откройте сообщение бота в MAX и нажмите «Подтвердить».' },
  express: { label: MESSENGER.express, icon: MESSENGER_ICON.express, text: 'Откройте сообщение бота в eXpress и нажмите «Подтвердить».' },
  sms: { label: 'Код по SMS', icon: 'message-circle' },
};
const head = (title, lead) => [h('h1', { text: title }), lead ? h('p', { class: 'lead', text: lead }) : null];

// ================================================================== вход и первичная настройка
function authScreen(message, state) {
  stop();
  const foldA = h('div', { class: 'fold is-current', text: 'Пароль' });
  const foldB = h('div', { class: 'fold', text: 'Подтверждение' });
  const stage = h('div');
  fill(root, h('div', { class: 'auth' },
    h('main', { class: 'auth-main' }, h('div', { class: 'auth-card' },
      brandBox(),
      h('div', { class: 'folds', role: 'img', 'aria-label': 'Вход в два шага' }, foldA, foldB),
      stage, contactBox())),
    h('footer', { class: 'auth-foot' }, langSwitch(), themeSwitch())));
  // при «факторе до пароля» порядок шагов обратный
  const stepNames = (first) => { [foldA.textContent, foldB.textContent] = first ? ['Подтверждение', 'Пароль'] : ['Пароль', 'Подтверждение']; };
  const setStep = (n) => {
    foldA.className = 'fold ' + (n === 1 ? 'is-current' : 'is-done');
    foldB.className = 'fold ' + (n === 2 ? 'is-current' : n > 2 ? 'is-done' : '');
  };
  const sessionLost = (err) => { stop(); passwordStep(err.message); };
  const handled = (err) => { if (err.status === 401 && !['invalid_otp', 'locked', 'sms_over'].includes(err.code)) { sessionLost(err); return true; } return false; };

  function next(st) {
    me = st;
    setCsrf(st.csrf);
    if (st.stage === 'ready') { stop(); setStep(3); if (siteRequest()) enterSite(st); else if (deskRequest()) enterDesk(st); else cabinet(); return; }
    stepNames(false);
    setStep(2);
    if (st.stage === 'mfa') mfaStep(st.mode === 'expired' ? { ...st, lead: 'Пароль верный, но его пора сменить. Сначала подтвердите, что это вы.' } : st);
    else if (st.stage === 'password') newPasswordStep(st);
    else if (st.stage === 'enroll') enrollStep(st);
    else deniedStep(st);
  }

  const opt = (iconName, title, text, badge, onClick) => h('button', { type: 'button', class: 'choice method', on: { click: onClick } },
    h('span', { class: 'c-title' }, icon(iconName), title, badge ? h('span', { class: 'chip accent', text: badge }) : null),
    h('span', { class: 'c-text', text }));

  // «Не помню пароль», вход через организацию и по учётной записи Windows: одинаковы на обоих вариантах первого экрана
  function otherWays(login, errBox) {
    const forgot = h('div', { class: 'auth-alt', hidden: true }, button('Не помню пароль', { kind: 'ghost', onClick: () => resetStep(login.value.trim()) }));
    const viaOrg = h('div', { class: 'auth-alt', hidden: true }, button('Войти через организацию', { kind: 'ghost', onClick: () => { location.assign('/api/v1/portal/saml/login'); } }));
    // билет Windows: браузер сам присылает его по запросу Negotiate, пароль не нужен (второй фактор — как обычно)
    const winBtn = button('Войти под учётной записью Windows', { kind: 'ghost' });
    const windows = h('div', { class: 'auth-alt', hidden: true }, winBtn);
    winBtn.addEventListener('click', () => busy(winBtn, async () => {
      clear(errBox);
      try { next(await get('/portal/kerberos')); } catch (err) { errBox.append(notice('error', err.message)); }
    }));
    appInfo.then((d) => { forgot.hidden = !d?.password_reset; viaOrg.hidden = !d?.saml_login; windows.hidden = !d?.kerberos; });
    return [forgot, viaOrg, windows];
  }

  // вход со вторым фактором до пароля (MFA_GATE_PORTAL_MFA_FIRST, флаг в /portal/app): до ответа экран не рисуем
  let firstOn = null;
  function passwordStep(msg, kind = 'warning') {
    if (firstOn === null) { appInfo.then((d) => { firstOn = !!d?.first_factor; passwordStep(msg, kind); }, () => { firstOn = false; passwordStep(msg, kind); }); return; }
    if (firstOn) { firstStep(msg, kind); return; }
    stop();
    setStep(1);
    document.title = 'Вход — MFA Gate';
    const errBox = h('div', { 'aria-live': 'polite' }, msg ? notice(kind, msg) : null);
    const login = h('input', { class: 'input', id: 'pl-login', name: 'username', autocomplete: 'username', required: true, autocapitalize: 'none', spellcheck: 'false', 'aria-describedby': 'pl-login-h' });
    const pass = h('input', { class: 'input', id: 'pl-pass', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const submit = button('Продолжить', { kind: 'primary', type: 'submit' });
    const extra = otherWays(login, errBox);
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pl-login', text: 'Логин' }), login,
        h('p', { class: 'hint', id: 'pl-login-h', text: 'Например, ivanov' })),
      h('div', { class: 'field' }, h('label', { for: 'pl-pass', text: 'Пароль' }), pass),
      errBox, submit, extra);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      if (!login.value.trim() || !pass.value) {
        errBox.append(notice('error', 'Введите логин и пароль'));
        (login.value.trim() ? pass : login).focus();
        return;
      }
      busy(submit, async () => {
        try { next(await post('/portal/login', { login: login.value.trim(), password: pass.value })); } catch (err) {
          errBox.append(notice('error', err.message));
          pass.value = '';
          pass.focus();
        }
      });
    });
    fill(stage, ...head(site ? `Вход на «${site}»` : 'Личный кабинет', site ? 'Введите логин и пароль, как на рабочем компьютере. Затем откроется сайт.'
      : 'Введите логин и пароль, как на рабочем компьютере.'), frm);
    login.focus();
  }

  // «Не помню пароль»: вместо пароля — телефон или код. Сервер отвечает одинаково для любого логина
  function resetStep(value = '') {
    stop();
    setStep(1);
    document.title = 'Не помню пароль — MFA Gate';
    const errBox = h('div', { 'aria-live': 'polite' });
    const login = h('input', { class: 'input', id: 'pr-login', name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', value });
    const go = (fn) => () => {
      clear(errBox);
      if (login.value.trim()) { fn(login.value.trim()); return; }
      errBox.append(notice('error', 'Введите логин'));
      login.focus();
    };
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pr-login', text: 'Логин' }), login), errBox,
      h('div', { class: 'methods' },
        methodButton('smartphone', 'Подтвердить телефоном', 'Придёт уведомление приложения MFA Gate', null, go(resetPush)),
        methodButton('key', 'Ввести код', 'Шесть цифр из приложения. Запасной код не подойдёт', null, go(resetCode))),
      h('div', { class: 'auth-alt' }, button('Назад', { kind: 'ghost', iconName: 'arrow-left', onClick: () => passwordStep() })));
    frm.addEventListener('submit', (e) => e.preventDefault());
    fill(stage, ...head('Не помню пароль', 'Подтвердите, что это вы, и придумайте новый пароль. Если подтверждение входа вы ещё не настраивали, обратитесь к администратору.'), frm);
    login.focus();
  }

  function resetCode(login) {
    const errBox = h('div', { 'aria-live': 'polite' });
    const code = h('input', { class: 'input otp-input', id: 'pr-code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 8, placeholder: '000000' });
    const submit = button('Продолжить', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pr-code', text: 'Код из приложения' }), code), errBox, submit,
      h('div', { class: 'auth-alt' }, button('Другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => resetStep(login) })));
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      const value = code.value.replace(/\s+/g, '');
      if (value.length < 6) { errBox.append(notice('error', 'Введите код полностью')); code.focus(); return; }
      busy(submit, async () => {
        try { next(await post('/portal/password/reset/code', { login, code: value })); } catch (err) { errBox.append(notice('error', err.message)); code.select(); }
      });
    });
    fill(stage, ...head('Введите код', `Учётная запись: ${login}`), frm);
    code.focus();
  }

  function resetPush(login) {
    stop();
    const w = pushWait({
      start: () => post('/portal/password/reset/push', { login }),
      poll: (ticket, signal) => api('/portal/password/reset/wait', { method: 'POST', body: { ticket, wait: 25 }, signal }),
      text: 'Откройте уведомление «Смена забытого пароля» и нажмите «Подтвердить». Если оно не пришло, введите код или обратитесь к администратору.',
      okTitle: 'Подтверждено', doneText: 'Осталось придумать пароль…', onApproved: next, retry: () => resetPush(login), onError: () => false,
      alt: button('Другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => resetStep(login) }),
    });
    stop = w.stop;
    fill(stage, ...head('Подтвердите телефоном', `Учётная запись: ${login}`), w.el);
  }

  // логин, затем подтверждение телефоном или кодом, затем пароль; сервер отвечает одинаково для любого логина
  function firstStep(msg, kind = 'warning', value = '') {
    stop();
    stepNames(true);
    setStep(1);
    document.title = 'Вход — MFA Gate';
    const errBox = h('div', { 'aria-live': 'polite' }, msg ? notice(kind, msg) : null);
    const login = h('input', { class: 'input', id: 'pf-login', name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', value, required: true, 'aria-describedby': 'pf-login-h' });
    const go = (fn) => () => {
      clear(errBox);
      if (login.value.trim()) { fn(login.value.trim()); return; }
      errBox.append(notice('error', 'Введите логин'));
      login.focus();
    };
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pf-login', text: 'Логин' }), login,
        h('p', { class: 'hint', id: 'pf-login-h', text: 'Например, ivanov' })),
      errBox,
      h('div', { class: 'methods' },
        methodButton('smartphone', 'Подтвердить телефоном', 'Придёт уведомление приложения MFA Gate', null, go(firstPush)),
        methodButton('key', 'Ввести код', 'Шесть цифр из приложения. Запасной код не подойдёт', null, go(firstCodeStep))),
      otherWays(login, errBox));
    frm.addEventListener('submit', (e) => e.preventDefault());
    fill(stage, ...head('Личный кабинет', 'Сначала подтвердите, что это вы, затем введите пароль.'), frm);
    login.focus();
  }

  function firstPush(login) {
    stop();
    const w = pushWait({
      start: () => post('/portal/first/begin', { login }),
      poll: (ticket, signal) => api('/portal/first/wait', { method: 'POST', body: { ticket, wait: 25 }, signal }),
      text: 'Откройте уведомление «Вход в личный кабинет» и нажмите «Подтвердить». Если оно не пришло, введите код из приложения.',
      okTitle: 'Подтверждено', doneText: 'Осталось ввести пароль…', onApproved: firstPassword, retry: () => firstPush(login), onError: () => false,
      alt: button('Другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => firstStep('', 'warning', login) }),
    });
    stop = w.stop;
    fill(stage, ...head('Подтвердите телефоном', `Учётная запись: ${login}`), w.el);
  }

  // билет на код выдаёт тот же запрос begin; если телефон подключён, он тоже уйдёт (лимит общий)
  async function firstCodeStep(login) {
    stop();
    let ticket;
    try { ticket = (await post('/portal/first/begin', { login })).request_id; } catch (err) { firstStep(err.message, 'error', login); return; }
    const errBox = h('div', { 'aria-live': 'polite' });
    const code = h('input', { class: 'input otp-input', id: 'pf-code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 8, placeholder: '000000' });
    const submit = button('Продолжить', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pf-code', text: 'Код из приложения' }), code), errBox, submit,
      h('div', { class: 'auth-alt' }, button('Другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => firstStep('', 'warning', login) })));
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      const value = code.value.replace(/\s+/g, '');
      if (value.length < 6) { errBox.append(notice('error', 'Введите код полностью')); code.focus(); return; }
      busy(submit, async () => {
        try { firstPassword(await post('/portal/first/code', { ticket, code: value })); } catch (err) { errBox.append(notice('error', err.message)); code.select(); }
      });
    });
    fill(stage, ...head('Введите код', `Учётная запись: ${login}`), frm);
    code.focus();
  }

  // фактор подтверждён, сеанса кабинета ещё нет: пароль проверяется один раз, после любой попытки снова с подтверждения
  function firstPassword(me) {
    stop();
    setStep(2);
    setCsrf(me.csrf);
    document.title = 'Пароль — MFA Gate';
    const errBox = h('div', { 'aria-live': 'polite' });
    const pass = h('input', { class: 'input', id: 'pf-pass', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const submit = button('Войти', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pf-pass', text: 'Пароль' }), pass), errBox, submit);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      if (!pass.value) { errBox.append(notice('error', 'Введите пароль')); pass.focus(); return; }
      busy(submit, async () => {
        try { next(await post('/portal/first/password', { password: pass.value })); } catch (err) { firstStep(err.message, 'error', me.login); }
      });
    });
    fill(stage, ...head('Введите пароль', `Учётная запись: ${me.login}`), frm);
    pass.focus();
  }

  async function newPasswordStep(st) {
    stop();
    document.title = 'Новый пароль — MFA Gate';
    const reset = st.mode === 'reset';
    const title = head('Придумайте новый пароль', reset ? 'С ним вы будете входить в компьютер и рабочие сервисы.' : 'Прежний пароль больше не действует. С новым вы будете входить в компьютер и рабочие сервисы.');
    fill(stage, ...title, h('p', { class: 'pw-text', role: 'status', text: 'Узнаём требования к паролю…' }));
    let rules;
    try { ({ rules } = await get('/portal/password')); } catch (err) {
      if (!handled(err)) fill(stage, ...title, h('div', { class: 'auth-panel' }, notice('error', err.message), button('Выйти', { kind: 'secondary', iconName: 'log-out', onClick: logout })));
      return;
    }
    const f = form(passwordFields(rules, reset));
    const errBox = h('div', { 'aria-live': 'polite' });
    const submit = button('Сменить пароль', { kind: 'primary', type: 'submit' });
    const unlock = st.unlock ? h('div', { class: 'auth-alt' }, button('Пароль помню — только снять блокировку', { kind: 'ghost', onClick: (e) => busy(e.currentTarget, async () => {
      clear(errBox);
      try { await post('/portal/password/unlock'); passwordStep('Блокировка снята. Войдите со своим паролем.', 'ok'); } catch (err) { if (!handled(err)) errBox.append(notice('error', err.message)); }
    }) })) : null;
    const frm = h('form', { class: 'auth-panel', novalidate: true }, f.el, errBox, submit, unlock);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      f.clearErrors();
      busy(submit, async () => {
        try {
          const r = await sendPassword(f.values());
          if (r.me) { toast('Пароль изменён'); next(r.me); return; }
          passwordStep(r.unlocked ? 'Пароль изменён. Войдите с новым паролем.' : 'Пароль изменён, но учётная запись пока заблокирована в домене. Подождите или обратитесь к администратору.', r.unlocked ? 'ok' : 'warning');
        } catch (err) {
          if (handled(err)) return;
          if (!err.fields?.length || f.setErrors(err.fields).length) errBox.append(notice('error', err.message));
        }
      });
    });
    fill(stage, ...title, frm);
    frm.querySelector('input').focus();
  }

  // Второй фактор пройден — спрашиваем сервер, пускает ли на сайт политика; он же может попросить подтвердить вход ещё раз
  async function enterSite(st) {
    document.title = 'Вход на сайт — MFA Gate';
    fill(stage, ...head(site ? `Вход на «${site}»` : 'Вход на сайт'), h('p', { class: 'pw-text', role: 'status', text: 'Открываем сайт…' }));
    const ref = siteRequest();
    try {
      const r = await post('/portal/sso', ref.startsWith('app:') ? { app_id: ref.slice(4) } : { request: ref });
      if (r.step_up) { setStep(2); mfaStep({ ...st, login_methods: r.step_up, lead: `Для «${r.name}» нужно подтвердить вход ещё раз.` }); return; }
      if (r.redirect) { location.replace(r.redirect); return; }
      const f = h('form', { method: 'post', action: r.post.url, hidden: true }, Object.entries(r.post.fields).map(([name, value]) => h('input', { type: 'hidden', name, value })));
      document.body.append(f);
      f.submit();
    } catch (err) { if (!handled(err)) siteError(err.message, true); }
  }

  // Сайт попросил закончить общий сеанс (Single Logout)
  async function leaveSite(request) {
    fill(stage, ...head('Выходим…'));
    try {
      const { redirect } = await post('/portal/sso/logout', { request });
      if (redirect) { location.replace(redirect); return; }
      history.replaceState(null, '', '/');
      passwordStep('Вы вышли из всех сервисов MFA Gate.');
    } catch (err) { siteError(err.message); }
  }

  // Компьютер в браузере: спросить его логин и пароль, подтвердить вход, открыть окно. given переживает повторное подтверждение
  let given = null, ended = state ? message : null;
  async function enterDesk(st) {
    const id = deskRequest();
    try {
      const info = await get(`/portal/desk/${id}`);
      document.title = `${info.name} — MFA Gate`;
      if (!given && (info.ask || ended)) { deskForm(st, info); return; }
      fill(stage, ...head(info.name), h('p', { class: 'pw-text', role: 'status', text: 'Подключаемся…' }));
      const r = await post(`/portal/desk/${id}`, { ...given, ...deskSize() });
      if (r.step_up) { given ||= {}; setStep(2); mfaStep({ ...st, login_methods: r.step_up, lead: `Для «${r.name}» нужно подтвердить вход ещё раз.` }); return; }
      openDesk(root, info, r.ticket, (text) => authScreen(text || 'Сеанс завершён.', st));
    } catch (err) { if (!handled(err)) siteError(err.message, true, 'Не удалось подключиться'); }
  }

  function deskForm(st, info) {
    const login = h('input', { class: 'input', id: 'dk-login', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
    login.value = info.login;
    const pass = h('input', { class: 'input', id: 'dk-pass', type: 'password', autocomplete: 'current-password' });
    const errBox = h('div', { 'aria-live': 'polite' }, ended ? notice('info', ended) : null);
    const frm = h('form', { class: 'auth-panel', novalidate: true }, errBox,
      info.ask ? [h('div', { class: 'field' }, h('label', { for: 'dk-login', text: 'Логин на этом компьютере' }), login), h('div', { class: 'field' }, h('label', { for: 'dk-pass', text: 'Пароль' }), pass)] : null,
      button(ended ? 'Подключиться снова' : 'Подключиться', { kind: 'primary', type: 'submit', iconName: info.protocol === 'ssh' ? 'terminal' : 'monitor' }),
      h('div', { class: 'auth-alt' }, button('Открыть личный кабинет', { kind: 'ghost', iconName: 'house', onClick: toCabinet })));
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      if (info.ask && !login.value.trim()) { fill(errBox, notice('error', 'Введите логин')); login.focus(); return; }
      given = info.ask ? { login: login.value.trim(), password: pass.value } : {};
      enterDesk(st);
    });
    fill(stage, ...head(info.name, info.description || (info.protocol === 'ssh' ? 'Терминал Linux откроется в этом окне.' : 'Рабочий стол откроется в этом окне.')), frm);
    (info.ask ? (login.value ? pass : login) : frm.querySelector('button')).focus();
  }

  const toCabinet = () => { history.replaceState(null, '', '/'); location.reload(); };
  function siteError(message, signedIn, title = 'Не удалось войти на сайт') {
    stop();
    fill(stage, ...head(title), h('div', { class: 'auth-panel' }, notice('error', message),
      button(signedIn ? 'Открыть личный кабинет' : 'Перейти в личный кабинет', { kind: 'secondary', iconName: 'house', onClick: toCabinet })));
  }

  function mfaStep(st, prefer) {
    const all = st.login_methods.filter((m) => ASK[m]);
    if (hasKey(st) && !prefer) { if (all.length || hasCode(st)) chooseStep(st, all); else keyStep(st); return; }
    // есть приложение с кодами — SMS само не отправляется: оно платное и слабее, остаётся кнопкой под полем кода
    const asks = all.filter((m) => m !== 'sms' || !st.login_methods.includes('totp'));
    if (asks.length === 1 && prefer !== 'code') askStep(st, asks[0]); else if (asks.length && prefer !== 'code') chooseStep(st, asks); else codeStep(st);
  }

  const hasCode = (st) => st.login_methods.some((m) => !ASK[m] && m !== 'webauthn');
  const hasKey = (st) => st.login_methods.includes('webauthn') && keysSupported();
  // другие способы под текущим; без повторения уже выбранного
  const others = (st, now) => [
    ...st.login_methods.filter((m) => ASK[m] && m !== now).map((m) => button(ASK[m].label, { kind: 'ghost', iconName: ASK[m].icon, onClick: () => askStep(st, m) })),
    now !== 'webauthn' && hasKey(st) ? button('Ключ безопасности', { kind: 'ghost', iconName: 'fingerprint', onClick: () => keyStep(st, true) }) : null,
    now !== 'code' && hasCode(st) ? button('Ввести код', { kind: 'ghost', iconName: 'key', onClick: () => codeStep(st) }) : null];

  function chooseStep(st, asks) {
    stop();
    fill(stage, ...head('Подтвердите вход', st.lead || 'Пароль верный. Как подтвердить, что это вы?'), h('div', { class: 'auth-panel' }, h('div', { class: 'methods' },
      hasKey(st) ? methodButton('fingerprint', 'Ключ безопасности', 'USB-ключ, отпечаток или ПИН-код этого компьютера', null, () => keyStep(st, true)) : null,
      asks.map((m) => methodButton(ASK[m].icon, ASK[m].label, { push: 'Придёт уведомление, нажмёте одну кнопку', sms: 'Придёт на номер, который записан у администратора' }[m] || 'Бот пришлёт сообщение с кнопкой', null, () => askStep(st, m))),
      hasCode(st) ? methodButton('key', 'Ввести код', st.login_methods.includes('totp') ? 'Шесть цифр из приложения или запасной код' : 'Запасной код', null, () => codeStep(st)) : null)));
    stage.querySelector('button').focus();
  }

  function codeStep(st) {
    stop();
    const backupOnly = !st.login_methods.includes('totp');
    const errBox = h('div', { 'aria-live': 'polite' });
    const code = h('input', { class: 'input otp-input', id: 'pl-code', inputmode: backupOnly ? 'text' : 'numeric', autocomplete: 'one-time-code', maxlength: 64,
      placeholder: backupOnly ? 'xxxxx-xxxxx' : '000000', 'aria-describedby': 'pl-code-h', autocapitalize: 'none', spellcheck: 'false' });
    const hint = [st.login_methods.includes('totp') ? 'шесть цифр из приложения на телефоне' : null, st.login_methods.includes('backup') ? 'запасной код из сохранённого списка' : null]
      .filter(Boolean).join(' или ');
    const submit = button('Войти', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'pl-code', text: backupOnly ? 'Запасной код' : 'Код' }), code,
        h('p', { class: 'hint', id: 'pl-code-h', text: hint.charAt(0).toUpperCase() + hint.slice(1) + '.' })),
      errBox, submit,
      h('div', { class: 'auth-alt' }, others(st, 'code')));
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      const value = code.value.trim();
      if (value.replace(/[\s-]/g, '').length < 6) { errBox.append(notice('error', 'Введите код полностью')); code.focus(); return; }
      busy(submit, async () => {
        try { next(await post('/portal/mfa', { code: value })); } catch (err) {
          if (handled(err)) return;
          errBox.append(notice('error', err.message));
          code.select();
        }
      });
    });
    fill(stage, ...head('Подтвердите вход', st.lead || 'Пароль верный. Остался один шаг.'), frm);
    code.focus();
  }

  // chosen: человек сам нажал «Ключ безопасности», второе нажатие ни к чему
  function keyStep(st, chosen) {
    stop();
    const errBox = h('div', { 'aria-live': 'polite' });
    const go = button('Использовать ключ', { kind: 'primary', iconName: 'fingerprint', onClick: () => busy(go, async () => {
      clear(errBox);
      try { next(await post('/portal/mfa/key', await useKey(await post('/portal/mfa/key/begin')))); } catch (err) { if (!handled(err)) errBox.append(notice('error', err.message)); }
    }) });
    fill(stage, ...head('Подтвердите вход', st.lead || 'Пароль верный. Вставьте USB-ключ и коснитесь его или подтвердите отпечатком, лицом или ПИН-кодом компьютера.'),
      h('div', { class: 'auth-panel' }, errBox, go, h('div', { class: 'auth-alt' }, others(st, 'webauthn'))));
    go.focus();
    if (chosen) go.click();
  }

  function smsStep(st) {
    stop();
    const w = smsCode({ send: () => post('/portal/mfa/sms'), check: async (id, code) => next(await post(`/portal/mfa/sms/${encodeURIComponent(id)}`, { code })), onError: handled, alt: others(st, 'sms') });
    stop = w.stop;
    fill(stage, ...head('Подтвердите вход', st.lead || 'Пароль верный. Остался один шаг.'), w.el);
    w.input.focus();
  }

  function askStep(st, method) {
    if (method === 'sms') { smsStep(st); return; }
    stop();
    const w = pushWait({
      start: () => api('/portal/mfa/push', { method: 'POST', body: {}, query: { method } }),
      poll: (id, signal) => api(`/portal/mfa/push/${encodeURIComponent(id)}`, { query: { wait: 25 }, signal }),
      text: ASK[method].text,
      doneText: site ? 'Открываем сайт…' : 'Открываем личный кабинет…',
      onApproved: next,
      retry: () => askStep(st, method),
      onError: handled,
      alt: others(st, method),
    });
    stop = w.stop;
    fill(stage, ...head('Подтвердите вход', st.lead || 'Пароль верный. Остался один шаг.'), w.el);
  }

  function enrollStep(st) {
    stop();
    document.title = 'Настройка входа — MFA Gate';
    fill(stage, ...head('Как вы будете подтверждать вход?', 'Кроме пароля понадобится телефон. Тогда никто не войдёт вместо вас, даже если узнает пароль.'),
      h('div', { class: 'auth-panel' }, methodChoice(st, { totp: () => totpSetup(st), push: () => phoneSetup(st), messenger: (k) => messengerSetup(st, k), key: () => addKey(next) })));
  }

  async function totpSetup(st) {
    stop();
    fill(stage, ...head('Код из приложения'), h('div', { class: 'push-wait', role: 'status' }, h('p', { class: 'pw-text', text: 'Готовим…' })));
    let data;
    try { data = await post('/portal/totp'); } catch (err) {
      if (handled(err)) return;
      fill(stage, ...head('Код из приложения'), notice('error', err.message), button('Назад', { kind: 'secondary', iconName: 'arrow-left', onClick: () => enrollStep(st) }));
      return;
    }
    const f = totpForm(data, async (code) => next(await post(`/portal/totp/${encodeURIComponent(data.factor_id)}/confirm`, { code })), handled);
    fill(stage, ...head('Код из приложения'), f,
      h('div', { class: 'auth-alt' }, button('Выбрать другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => enrollStep(st) })));
  }

  async function messengerSetup(st, kind) {
    stop();
    const back = button('Выбрать другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => enrollStep(st) });
    let data;
    try { data = await post(`/portal/messengers/${kind}/link`); } catch (err) {
      if (!handled(err)) fill(stage, ...head(MESSENGER[kind]), notice('error', err.message), back);
      return;
    }
    fill(stage, ...head(MESSENGER[kind]), messengerSteps(data),
      h('p', { class: 'hint', role: 'status', 'aria-live': 'polite', text: 'Ждём, когда вы нажмёте «Старт»…' }), h('div', { class: 'auth-alt' }, back));
    waitEnrolled(`${MESSENGER[kind]} подключён`);
  }

  async function phoneSetup(st) {
    stop();
    const back = () => button('Выбрать другой способ', { kind: 'ghost', iconName: 'arrow-left', onClick: () => enrollStep(st) });
    fill(stage, ...head('Телефон Android'), phoneGuide(() => waitEnrolled('Телефон подключён'), handled), h('div', { class: 'auth-alt' }, back()));
  }

  // телефон и мессенджер привязываются мимо этой страницы — узнаём об этом по смене стадии сессии
  function waitEnrolled(message) {
    const timer = setInterval(async () => {
      try {
        const s = await get('/portal/me');
        if (s.stage !== 'enroll') { clearInterval(timer); toast(message); next(s); }
      } catch (err) { if (handled(err)) clearInterval(timer); }
    }, 3000);
    stop = () => clearInterval(timer);
  }

  function deniedStep(st) {
    stop();
    fill(stage, ...head('Настройка недоступна'), h('div', { class: 'auth-panel' }, notice('warning', DENIED[st.enroll_denied] || DENIED.group),
      button('Выйти', { kind: 'secondary', iconName: 'log-out', onClick: logout })));
  }

  let site = '';
  const ref = siteRequest();
  if (ref?.startsWith('error:')) { siteError(SITE_ERRORS[ref.slice(6)] || 'Сайт прислал запрос, который не удалось разобрать.'); return; }
  if (ref?.startsWith('out:')) { leaveSite(ref.slice(4)); return; }
  const samlFailed = new URLSearchParams(location.search).get('saml') === 'failed';   // ответ внешнего поставщика не принят
  const start = () => { if (state) next(state); else passwordStep(samlFailed ? 'Вход через организацию не выполнен. Войдите паролем или обратитесь к администратору.' : message); };
  if (!ref || ref.startsWith('app:')) { start(); return; }
  get('/portal/sso', { request: ref }).then((r) => { site = r.name; start(); }).catch((err) => siteError(err.message));
}

// Новый доменный пароль: общий для кабинета и для экрана входа (истёкший, забытый)
const passwordFields = (rules, reset) => [
  reset ? null : { name: 'current_password', label: 'Текущий пароль', type: 'password', autocomplete: 'current-password', required: true, trim: false },
  { name: 'new_password', label: 'Новый пароль', type: 'password', autocomplete: 'new-password', required: true, trim: false },
  { name: 'repeat', label: 'Новый пароль ещё раз', type: 'password', autocomplete: 'new-password', required: true, trim: false },
  rules.length ? { type: 'node', node: h('div', { class: 'field' }, h('p', { class: 'hint', text: 'Каким должен быть пароль:' }), h('ul', { class: 'hint' }, rules.map((text) => h('li', { text })))) } : null,
].filter(Boolean);
async function sendPassword(v) {
  const fail = (field, message) => { throw new ApiError(422, { message, fields: [{ field, message }] }); };
  for (const k of ['current_password', 'new_password']) if (v[k] === '') fail(k, 'Обязательное поле');
  if (v.repeat !== v.new_password) fail('repeat', 'Пароли не совпадают');
  try { return await post('/portal/password', { current_password: v.current_password, new_password: v.new_password }); } catch (err) {
    const field = { bad_password: 'current_password', password_rejected: 'new_password' }[err.code];
    if (field) err.fields = [{ field, message: err.message }];
    throw err;
  }
}

const methodButton = (iconName, title, text, badge, onClick) => h('button', { type: 'button', class: 'choice method', on: { click: onClick } },
  h('span', { class: 'c-title' }, icon(iconName), title, badge ? h('span', { class: 'chip accent', text: badge }) : null),
  h('span', { class: 'c-text', text }));

// Выбор способа по тому, какой у человека телефон, а не по названию технологии: общий для первой настройки и кабинета
function methodChoice(st, go) {
  const has = (k) => st.factors?.messengers.some((x) => x.kind === k);
  return h('div', { class: 'methods' },
    st.methods.includes('push') ? methodButton('smartphone', 'Телефон Android', 'Придёт уведомление, нажмёте одну кнопку.', 'Удобнее всего', go.push) : null,
    st.methods.includes('totp') ? methodButton('key', st.methods.includes('push') ? 'iPhone или другой телефон' : 'Код из приложения', 'Приложение покажет шесть цифр, введёте их при входе.', null, go.totp) : null,
    st.methods.includes('webauthn') && st.keys_here && keysSupported() ? methodButton('fingerprint', 'Ключ безопасности', 'USB-ключ, отпечаток или ПИН-код компьютера. Подходит для входа в браузере, но не в VPN.', null, go.key) : null,
    Object.keys(MESSENGER).filter((k) => st.methods.includes(k) && !has(k)).map((k) => methodButton(MESSENGER_ICON[k], `Через ${MESSENGER[k]}`, 'Бот компании пришлёт сообщение с кнопкой.', null, () => go.messenger(k))));
}

// Приложение с кодами: общий для первичной настройки и для добавления в кабинете
function totpForm(data, confirm, onErr = () => false) {
  const errBox = h('div', { 'aria-live': 'polite' });
  const id = 'tc' + Math.random().toString(36).slice(2, 7);
  const code = h('input', { class: 'input otp-input', id, inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 8, placeholder: '000000' });
  const submit = button('Готово', { kind: 'primary', type: 'submit' });
  const secret = secretBox(data.secret.replace(/(.{4})/g, '$1 ').trim(), 'Скопировать ключ');
  const frm = h('form', { class: 'auth-panel', novalidate: true }, h('ol', { class: 'steps' },
    h('li', null, h('strong', { text: 'Установите приложение с кодами' }), h('p', { class: 'muted', text: 'Подойдёт любое: «Яндекс Ключ», Google Authenticator, Microsoft Authenticator. Оно есть в магазине приложений телефона.' })),
    onPhone ? h('li', null, h('strong', { text: 'Добавьте в него эту учётную запись' }), h('div', { class: 'btn-row' }, button('Открыть приложение', { kind: 'secondary', iconName: 'external-link', href: data.otpauth })),
      h('details', null, h('summary', { text: 'Кнопка не сработала' }), h('p', { class: 'muted', text: 'Скопируйте ключ. В приложении выберите «Добавить» → «Ввести вручную» и вставьте его.' }), secret))
      : h('li', null, h('strong', { text: 'Нажмите в нём «Добавить» и наведите камеру на этот код' }), qrImage(data.qr_svg, 'QR-код для приложения с кодами'),
        h('details', null, h('summary', { text: 'Камера не читает код' }), h('p', { class: 'muted', text: 'В приложении выберите «Ввести вручную» и введите этот ключ.' }), secret)),
    h('li', null, h('label', { for: id }, h('strong', { text: 'Введите шесть цифр, которые показывает приложение' })), code)),
  errBox, submit);
  frm.addEventListener('submit', (e) => {
    e.preventDefault();
    clear(errBox);
    const value = code.value.replace(/\s+/g, '');
    if (value.length < 6) { errBox.append(notice('error', 'Введите шесть цифр из приложения')); code.focus(); return; }
    busy(submit, async () => {
      try { await confirm(value); } catch (err) {
        if (onErr(err)) return;
        errBox.append(notice('error', err.message));
        code.select();
      }
    });
  });
  return frm;
}

function messengerSteps(data) {
  // у eXpress ссылки на бота нет: сотрудник сам пишет боту команду, поэтому без QR-кода
  if (data.kind === 'express') {
    return h('div', { class: 'stack-s' },
      h('ol', null, h('li', null, 'Откройте чат с ботом в eXpress и отправьте ему команду: ', h('code', { text: data.url })),
        h('li', { text: 'Бот ответит, что подключён.' })),
      h('p', { class: 'faint', text: `Команда действует ${data.minutes} минут и только для вас: не пересылайте её.` }));
  }
  return h('div', { class: 'qr-wrap' }, onPhone ? null : qrImage(data.qr_svg, `QR-код: бот в ${data.title}`),
    h('div', { class: 'qr-side' }, h('ol', null,
      h('li', null, onPhone ? 'Откройте чат с ботом: ' : 'Наведите камеру телефона на код. Или ', h('a', { href: data.url, target: '_blank', rel: 'noopener noreferrer', text: onPhone ? `открыть ${data.title}` : `откройте ${data.title} на этом компьютере` }), '.'),
      h('li', { text: 'Нажмите «Старт» (или «Начать») в открывшемся чате с ботом.' }),
      h('li', { text: 'Бот ответит, что подключён.' })),
      h('p', { class: 'faint', text: `Ссылка действует ${data.minutes} минут и только для вас: не пересылайте её.` })));
}

// Телефон с MFA Gate: сначала приложение, потом привязка. По одному QR-коду на экране, чтобы их не перепутать.
// waiting() вызывается, когда показана привязка: с этого момента страница ждёт телефон
function phoneGuide(waiting, onErr = () => false) {
  const box = h('div', { class: 'auth-panel' });
  function install(flavor = 0) {
    if (!app) return link();
    const a = app.android[flavor];
    fill(box, h('p', { class: 'step-of', text: 'Шаг 1 из 2' }), h('h2', { text: 'Установите приложение MFA Gate' }),
      onAndroid ? button('Скачать приложение', { kind: 'secondary', iconName: 'download', href: a.url })
        : [qrImage(a.qr_svg, 'QR-код для скачивания приложения'), h('p', { class: 'muted', text: 'Наведите камеру телефона на код и откройте ссылку.' })],
      h('p', { class: 'muted', text: 'Откройте скачанный файл. Если телефон спросит, можно ли устанавливать приложения из этого источника, — разрешите.' }),
      button('Приложение установлено', { kind: 'primary', onClick: link }),
      app.android.length > 1 ? button(flavor ? 'Обычный телефон с Google' : 'Huawei или телефон без Google', { kind: 'ghost', onClick: () => install(1 - flavor) }) : null);
  }
  async function link() {
    fill(box, h('p', { class: 'muted', role: 'status', text: 'Готовим…' }));
    let data;
    try { data = await post('/portal/devices/enrollment'); } catch (err) {
      if (!onErr(err)) fill(box, notice('error', err.message), button('Попробовать снова', { kind: 'secondary', onClick: link }));
      return;
    }
    fill(box, app ? h('p', { class: 'step-of', text: 'Шаг 2 из 2' }) : null, h('h2', { text: 'Подключите телефон' }),
      onAndroid ? [button('Подключить этот телефон', { kind: 'primary', iconName: 'smartphone', href: data.uri }), h('p', { class: 'muted', text: 'Откроется приложение MFA Gate. Нажмите в нём «Привязать» и разрешите уведомления.' })]
        : [qrImage(data.qr_svg, 'QR-код для подключения телефона'), h('p', { class: 'muted', text: 'Откройте на телефоне приложение MFA Gate, нажмите «Сканировать QR-код» и наведите камеру. Затем разрешите уведомления.' })],
      h('p', { class: 'hint', role: 'status', 'aria-live': 'polite', text: `Ждём телефон. Код действует до ${fmtDate(data.expires_at).split(', ').pop()}.` }),
      app ? button('Назад: установка приложения', { kind: 'ghost', iconName: 'arrow-left', onClick: () => install() }) : null);
    waiting();
  }
  appInfo.then(() => install());
  return box;
}

// Программа VPN: первой — кнопка для системы, с которой открыт кабинет
function vpnBlock(d) {
  const ua = navigator.userAgent;
  const mine = ua.includes('Windows') ? 'windows' : ua.includes('Mac OS') ? 'macos-arm64' : ua.includes('Linux') ? 'linux' : '';
  const system = { windows: 'monitor', 'macos-arm64': 'apple', 'macos-x64': 'laptop', linux: 'terminal' };
  const link = (a, kind) => button(a.title, { kind, size: 'sm', iconName: system[a.os], href: a.url, ariaLabel: `Скачать программу: ${a.title}` });
  const apps = d ? d.desktop : [];
  const own = apps.filter((a) => a.os === mine || (mine === 'macos-arm64' && a.os === 'macos-x64')), rest = apps.filter((a) => !own.includes(a));
  const file = (kind) => button('Скачать файл настроек', { kind, size: 'sm', iconName: 'download', href: '/api/v1/portal/vpn/profile' });
  if (onAndroid) return h('div', { class: 'panel-body' }, h('ol', { class: 'steps vpn-steps' },
    h('li', null, h('strong', { text: 'Скачайте файл настроек' }), h('div', { class: 'btn-row' }, file('primary'))),
    h('li', null, h('strong', { text: 'Откройте приложение MFA Gate, раздел «VPN», и выберите этот файл' })),
    h('li', null, h('strong', { text: 'Нажмите «Подключить»' }), h('p', { class: 'muted', text: 'Логин и пароль — как на рабочем компьютере.' }))));
  if (onPhone) return h('div', { class: 'panel-body' }, h('p', { class: 'muted', text: 'Программы VPN для iPhone пока нет. Откройте эту страницу на компьютере или телефоне Android.' }));
  return h('div', { class: 'panel-body' }, h('ol', { class: 'steps vpn-steps' },
    h('li', null, h('strong', { text: 'Установите программу MFA Gate VPN' }), h('div', { class: 'btn-row' }, (own.length ? own : apps).map((a) => link(a, a.os === mine ? 'primary' : 'secondary'))),
      own.length ? h('details', null, h('summary', { text: 'Другая система' }), h('div', { class: 'btn-row' }, rest.map((a) => link(a, 'secondary')))) : null,
      mine === 'windows' ? h('p', { class: 'muted', text: 'Если Windows покажет синее окно, нажмите «Подробнее» → «Выполнить в любом случае».' })
        : mine === 'macos-arm64' ? h('p', { class: 'muted', text: 'Если macOS не откроет файл: «Системные настройки» → «Конфиденциальность и безопасность» → «Всё равно открыть».' }) : null),
    h('li', null, h('strong', { text: 'Скачайте файл настроек и перетащите его в окно программы' }), h('div', { class: 'btn-row' }, file('secondary'))),
    h('li', null, h('strong', { text: 'Нажмите «Подключиться»' }), h('p', { class: 'muted', text: 'Логин и пароль — как на рабочем компьютере. Затем подтвердите вход телефоном.' }))));
}

async function logout() {
  stop();
  try { await post('/portal/logout'); } catch { /* сессия уже закрыта */ }
  me = null;
  authScreen();
}

// ================================================================== кабинет
function cabinet() {
  stop();
  document.title = 'Личный кабинет — MFA Gate';
  const name = me.display_name || me.login;
  const initials = name.split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase();
  const menu = actionMenu([{ label: 'Выйти', icon: 'log-out', onSelect: logout }], 'Меню профиля',
    h('button', { type: 'button', class: 'who-btn' }, h('span', { class: 'avatar', 'aria-hidden': 'true', text: initials }),
      h('span', { class: 'who-text' }, h('span', { class: 'who-name', text: name }), h('span', { class: 'who-role', text: me.login })), icon('chevron-down')));
  const content = h('main', { class: 'content', id: 'main', tabindex: '-1' });
  fill(root, h('div', { class: 'portal' },
    h('a', { class: 'skip', href: '#main', text: 'К содержимому' }),
    h('header', { class: 'portal-top' }, h('div', { class: 'portal-bar' },
      brandBox('div', 'Личный кабинет'),
      h('div', { class: 'portal-tools' }, langSwitch(), themeSwitch(), menu))),
    content));
  render(content);
}

// «Фамилия Имя Отчество» (обычный displayName в AD) → «Имя Отчество»; иначе имя как есть
const greeting = (u) => { const w = (u.display_name || '').trim().split(/\s+/); return w.length === 3 ? `${w[1]} ${w[2]}` : (u.display_name || u.login); };

function render(content) {
  const f = me.factors;
  const total = factorCount(f);
  const refresh = async (state) => { me = state || await get('/portal/me'); render(content); };
  const add = () => {
    const m = modal({ title: 'Добавить способ', body: methodChoice(me, { totp: () => { m.close(); addTotp(refresh); }, push: () => { m.close(); addPhone(refresh); }, messenger: (k) => { m.close(); addMessenger(k, refresh); }, key: () => { m.close(); addKey(refresh); } }) });
  };

  // одно следующее действие вместо счётчиков: человеку надо знать, всё ли в порядке и что нажать
  const codesLeft = f.backup_codes_left;
  const next = !total ? ['warning', 'Подключите телефон', 'Без него вы не сможете войти в рабочие сервисы.', button('Подключить', { kind: 'primary', onClick: add })]
    : !codesLeft ? ['warning', 'Остался один шаг: запасные коды', 'Если телефон потеряется, с таким кодом вы войдёте сюда и подключите новый. Распечатайте коды или сохраните в надёжном месте.', button('Создать коды', { kind: 'primary', onClick: () => newBackupCodes(refresh, 0) })]
      : ['ok', 'Всё настроено', 'Ничего делать не нужно. При входе в рабочие сервисы вводите пароль и подтверждайте вход телефоном.', null];
  const status = h('section', { class: 'panel next-step', dataset: { s: next[0] }, 'aria-label': 'Состояние' },
    h('span', { class: 'f-ic', 'aria-hidden': 'true' }, icon(next[0] === 'ok' ? 'shield-check' : 'shield-alert')), h('div', null, h('h2', { text: next[1] }), h('p', { class: 'muted', text: next[2] })), next[3]);

  const DROP = {   // запрос, что сказать потом
    push: [(id) => post(`/portal/devices/${id}/revoke`), 'Телефон отключён'],
    totp: [(id) => del(`/portal/totp/${id}`), 'Приложение отключено'],
    webauthn: [(id) => del(`/portal/keys/${id}`), 'Ключ отключён'],
    ...Object.fromEntries(Object.entries(MESSENGER).map(([k, t]) => [k, [(id) => del(`/portal/messengers/${id}`), `${t} отключён`]])),
  };
  const rows = [
    ...f.devices.map((d) => ({ kind: 'push', id: d.id, title: d.name, sub: 'Телефон: уведомление с кнопкой', used: d.last_seen_at })),
    ...f.totp.map((t) => ({ kind: 'totp', id: t.id, title: t.name, sub: 'Код из шести цифр', used: t.last_used_at })),
    ...f.keys.map((key) => ({ kind: 'webauthn', id: key.id, title: key.name, sub: `Ключ безопасности для ${key.host}`, used: key.last_used_at })),
    ...f.messengers.map((x) => ({ kind: x.kind, id: x.id, title: MESSENGER[x.kind], sub: x.name || 'Сообщение бота с кнопкой', used: x.last_used_at })),
  ];
  const drop = (r) => confirmDialog({
    title: `Отключить «${r.title}»?`, danger: true, confirmLabel: 'Отключить',
    text: 'Подтвердить вход этим способом больше не получится. Если телефон потерян — так и нужно.',
    action: async () => { refresh(await DROP[r.kind][0](r.id)); toast(DROP[r.kind][1]); },
  });
  const factorsPanel = panel({
    title: 'Чем вы подтверждаете вход',
    body: rows.length ? h('ul', { class: 'sessions' }, rows.map((r) => h('li', null,
      h('div', { class: 'factor' }, h('span', { class: 'f-ic', 'aria-hidden': 'true' }, icon(ASK[r.kind]?.icon || (r.kind === 'webauthn' ? 'fingerprint' : 'key'))), h('div', { class: 'cell-main' }, h('span', { class: 't1', text: r.title }), h('span', { class: 't2' }, r.sub, r.used ? [', последний раз ', timeEl(r.used)] : null))),
      total > 1 ? button('Отключить', { kind: 'ghost', size: 'sm', ariaLabel: `Отключить ${r.title}`, onClick: () => drop(r) }) : null)))
      : h('div', { class: 'panel-body' }, h('p', { class: 'muted', text: 'Пока ничем. Вы вошли по запасному коду.' })),
    foot: button('Добавить ещё', { kind: 'ghost', size: 'sm', iconName: 'plus', onClick: add }),
  });

  // почта ActiveSync: телефон или Outlook приходят без входа в браузере, поэтому письма идут только на одобренные устройства
  const mail = h('div', { hidden: true });
  const loadMail = async () => {
    const { items } = await get('/portal/activesync');
    clear(mail).hidden = !items.length;
    if (!items.length) return;
    const act = async (fn, done) => { try { await fn(); toast(done); loadMail(); } catch (err) { toastError(err); } };
    mail.append(panel({
      title: 'Почта на телефоне и в Outlook',
      body: h('ul', { class: 'sessions' }, items.map((d) => h('li', null,
        h('div', { class: 'factor' }, h('span', { class: 'f-ic', 'aria-hidden': 'true' }, icon('smartphone')),
          h('div', { class: 'cell-main' }, h('span', { class: 't1', text: d.resource }), h('span', { class: 't2 mono', text: d.device_id }),
            h('span', { class: 't2', text: d.approved ? 'Одобрено' : 'Ждёт подтверждения' }),
            h('span', { class: 't2' }, 'Первый запрос: ', fmtDate(d.created_at), d.source_ip ? `, с адреса ${d.source_ip}` : ''))),
        h('span', null,
          d.approved ? null : button('Одобрить', { kind: 'primary', size: 'sm', ariaLabel: `Одобрить устройство для ${d.resource}`, onClick: () => act(() => post(`/portal/activesync/${d.id}/approve`), 'Устройство одобрено') }),
          button(d.approved ? 'Отозвать' : 'Отказать', { kind: 'ghost', size: 'sm', onClick: () => confirmDialog({
            title: d.approved ? 'Отозвать устройство?' : 'Отказать устройству?', danger: true, confirmLabel: d.approved ? 'Отозвать' : 'Отказать',
            text: 'Почта на этом устройстве перестанет открываться, пока вы его снова не одобрите.', action: () => act(() => del(`/portal/activesync/${d.id}`), 'Устройство удалено') }) }))))),
    }));
  };
  loadMail().catch(() => {});

  const sites = h('div', { hidden: true });   // появится, если сотруднику есть что открыть
  get('/portal/apps').then(({ items }) => {
    if (!items.length) return;
    sites.hidden = false;
    const look = { web: 'app-window', rdp: 'monitor', ssh: 'terminal' };
    const tile = (a) => h('a', { class: 'choice method', href: a.url || `#/sso/app:${a.id}`, ...(a.url ? { target: '_blank', rel: 'noopener' } : { on: { click: () => setTimeout(() => apply(me)) } }) },
      h('span', { class: 'c-title' }, icon(look[a.kind] || (a.url ? 'external-link' : 'log-in')), a.name), a.description ? h('span', { class: 'c-text', text: a.description }) : null);
    const names = [...new Set(items.map((a) => a.category))].sort((a, b) => !a - !b || a.localeCompare(b, 'ru'));   // без раздела — последними
    const list = h('div', { class: 'stack', 'aria-live': 'polite' });
    const show = (q = '') => {
      const found = items.filter((a) => `${a.name} ${a.description} ${a.category}`.toLowerCase().includes(q.trim().toLowerCase()));
      fill(list, found.length ? names.map((c) => { const own = found.filter((a) => a.category === c); return own.length ? h('section', { class: 'stack-s' },
        names.length > 1 ? h('h3', { text: c || 'Остальное' }) : null, h('div', { class: 'choices', dataset: { n: '2' } }, own.map(tile))) : null; }) : h('p', { class: 'muted', text: 'Ничего не нашлось' }));
    };
    show();
    const find = items.length > 8 ? h('input', { class: 'input', type: 'search', placeholder: 'Найти', 'aria-label': 'Найти сервис', on: { input: () => show(find.value) } }) : null;
    fill(sites, panel({ title: 'Мои сервисы', body: h('div', { class: 'panel-body stack-s' }, find, list) }));
  }).catch(() => {});   // без плиток кабинет полностью работает

  const vpnBody = h('div');
  if (me.vpn) appInfo.then((d) => fill(vpnBody, vpnBlock(d)));

  // редкое — свёрнуто и загружается, только когда открыли
  const more = (title, load, body = h('div', null, loadingRegion(2))) => {
    const el = h('details', null, h('summary', { text: title }), body);
    if (load) el.addEventListener('toggle', () => el.open && load(body), { once: true });
    return el;
  };
  const loadHistory = (body) => get('/portal/history').then((r) => fill(body, r.items.length ? table({
    caption: 'Последние входы',
    columns: [
      { label: 'Когда', primary: true, render: (x) => cellMain(fmtDate(x.at), x.source_ip || '') },
      { label: 'Куда', render: (x) => x.resource || CHANNEL[x.channel] || x.channel },
      { label: 'Чем подтверждён', opt: 1, render: (x) => ({ push: 'Телефон', totp: 'Код', webauthn: 'Ключ' })[x.method] || METHOD[x.method] || '—' },
      { label: 'Результат', render: (x) => { const [s, t] = REQUEST_STATUS[x.status] || ['neutral', x.status]; return h('div', { class: 'cell-main' }, statusBadge(s, t), x.reason ? h('span', { class: 't2', text: x.reason }) : null); } },
    ],
    rows: r.items,
  }) : empty({ iconName: 'history', title: 'Входов пока не было', compact: true }))).catch((err) => fill(body, errorState(err)));
  const loadSessions = (body) => get('/portal/sessions').then((r) => fill(body, h('ul', { class: 'sessions' }, r.items.map((s) => h('li', null,
    h('div', { class: 'cell-main' }, h('span', { class: 't1', text: s.current ? 'Это окно' : (s.ip || 'Другое устройство') }), h('span', { class: 't2' }, 'вход ', timeEl(s.created_at), s.current && s.ip ? ` · ${s.ip}` : '')),
    s.current ? h('span', { class: 'chip accent', text: 'сейчас' }) : button('Выйти там', { kind: 'ghost', size: 'sm', onClick: async () => {
      try { await del(`/portal/sessions/${s.id}`); toast('Кабинет там закрыт'); loadSessions(body); } catch (err) { toastError(err); }
    } })))))).catch((err) => fill(body, errorState(err)));

  fill(content, h('div', { class: 'simple' },
    h('h1', { text: `Здравствуйте, ${greeting(me)}` }),
    status, sites, me.vpn ? panel({ title: 'Работа из дома (VPN)', body: vpnBody }) : null, factorsPanel, mail,
    panel({ title: 'Дополнительно', cls: 'more', body: h('div', { class: 'panel-body' },
      more('Потерял или сменил телефон', null, h('ol', { class: 'steps' },
        h('li', { text: 'Нажмите «Добавить ещё» и подключите новый телефон.' }), h('li', { text: 'Отключите старый в списке выше.' }), h('li', { text: 'Если войти сюда нечем, позвоните администратору: он разрешит настроить всё заново.' }))),
      codesLeft ? more('Запасные коды', null, h('div', { class: 'stack-s' }, h('p', { class: 'muted', text: `Осталось ${num(codesLeft)} ${plural(codesLeft, ['код', 'кода', 'кодов'])}. Каждый открывает этот кабинет один раз, если телефона нет под рукой.` }),
        h('div', { class: 'btn-row' }, button('Создать новые', { kind: 'secondary', size: 'sm', onClick: () => newBackupCodes(refresh, codesLeft) })))) : null,
      me.password ? more('Пароль от компьютера', null, h('div', { class: 'stack-s' }, h('p', { class: 'muted', text: 'Тот же пароль, с которым вы входите в компьютер и рабочие сервисы.' }),
        h('div', { class: 'btn-row' }, button('Сменить пароль', { kind: 'secondary', size: 'sm', onClick: (e) => busy(e.currentTarget, () => changePassword(refresh)) })))) : null,
      more('История входов', loadHistory), more('Где открыт мой кабинет', loadSessions)) })));
}

// Название спрашиваем заранее: окно браузера откроется сразу после нажатия
function addKey(done) {
  formDialog({ title: 'Ключ безопасности', subtitle: 'Дальше браузер попросит вставить ключ или подтвердить отпечатком, лицом или ПИН-кодом', submitLabel: 'Подключить',
    fields: [{ name: 'name', label: 'Название', required: true, default: translate(onPhone ? 'Этот телефон' : 'Рабочий компьютер'), hint: 'Чтобы отличать один ключ от другого.' }],
    async onSubmit(v, f) {
      let st;
      try { st = await post('/portal/keys', { ...await createKey(await post('/portal/keys/begin')), name: v.name }); } catch (err) { f.setErrors([{ field: 'name', message: err.message }]); return false; }
      toast('Ключ подключён');
      setTimeout(() => done(st));
    } });
}

async function changePassword(refresh) {
  let rules;
  try { ({ rules } = await get('/portal/password')); } catch (err) { toastError(err); return; }
  formDialog({ title: 'Сменить пароль', subtitle: 'После смены кабинет закроется на других устройствах', fields: passwordFields(rules), submitLabel: 'Сменить',
    onSubmit: async (v) => { const r = await sendPassword(v); toast('Пароль изменён'); refresh(r.me); } });
}

async function addTotp(refresh) {
  let data;
  try { data = await post('/portal/totp'); } catch (err) { toastError(err); return; }
  const m = modal({ title: 'Код из приложения',
    body: totpForm(data, async (code) => { const st = await post(`/portal/totp/${encodeURIComponent(data.factor_id)}/confirm`, { code }); m.close(); toast('Приложение подключено'); refresh(st); }) });
}

async function addMessenger(kind, refresh) {
  let data;
  try { data = await post(`/portal/messengers/${kind}/link`); } catch (err) { toastError(err); return; }
  let timer = 0;
  const m = modal({ title: `Подключить ${MESSENGER[kind]}`, body: h('div', { class: 'stack-s' }, messengerSteps(data)),
    actions: [button('Готово', { kind: 'secondary', onClick: () => m.close() })], onClose: () => { clearInterval(timer); refresh(); } });
  timer = setInterval(async () => {
    try {
      const st = await get('/portal/me');
      if (st.factors?.messengers.some((x) => x.kind === kind)) { clearInterval(timer); me = st; toast(`${MESSENGER[kind]} подключён`); m.close(); }
    } catch { clearInterval(timer); }
  }, 3000);
}

function addPhone(refresh) {
  const before = me.factors.devices.length;
  let timer = 0;
  const m = modal({ title: 'Телефон Android', onClose: () => { clearInterval(timer); refresh(); }, body: phoneGuide(() => {
    clearInterval(timer);
    timer = setInterval(async () => {
      try {
        const st = await get('/portal/me');
        if (st.factors && st.factors.devices.length > before) { clearInterval(timer); me = st; toast('Телефон подключён'); m.close(); }
      } catch { clearInterval(timer); }
    }, 3000);
  }) });
}

async function newBackupCodes(refresh, hadCodes) {
  if (hadCodes && !await confirmDialog({ title: 'Создать новые запасные коды?', text: 'Прежние неиспользованные коды перестанут действовать.', confirmLabel: 'Создать', action: async () => {} })) return;
  let codes;
  try { ({ codes } = await post('/portal/backup-codes')); } catch (err) { toastError(err); return; }
  const text = codes.join('\n');
  const download = () => {
    const a = h('a', { href: URL.createObjectURL(new Blob([`${translate(`Запасные коды MFA Gate (${me.login})`)}\n\n${text}\n`], { type: 'text/plain' })), download: 'mfa-gate-backup-codes.txt' });
    document.body.append(a); a.click(); a.remove();
  };
  modal({ title: 'Запасные коды', subtitle: 'Каждый код срабатывает один раз', dismissible: true,
    body: h('div', { class: 'stack-s' }, notice('warning', 'Сохраните коды сейчас: после закрытия окна их нельзя будет посмотреть снова.'),
      h('ol', { class: 'codes' }, codes.map((c) => h('li', null, h('code', { text: c }))))),
    actions: [button('Скачать', { kind: 'secondary', iconName: 'download', onClick: download }),
      button('Скопировать', { kind: 'primary', iconName: 'copy', onClick: (e) => copyText(text, e.currentTarget) })],
    onClose: () => refresh() });
}

root.removeAttribute('aria-busy');
window.addEventListener('hashchange', () => deskRequest() && location.reload());   // закладка на компьютер открыта в той же вкладке
get('/portal/me').then(apply).catch(() => authScreen());
