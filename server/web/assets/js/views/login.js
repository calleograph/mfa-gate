// Вход администратора: пароль → второй фактор (push с живым ожиданием, TOTP-код) или первичное подключение TOTP.
import { api, post, setCsrf } from '../api.js';
import { useKey, keysSupported } from '../keys.js';
import { h, brandMark, button, busy, notice, qrImage, secretBox, clear, fill, form, pushWait, smsCode, PASSWORD_FIELDS, passwordErrors, changePassword } from '../ui.js';

export function renderLogin(root, { onDone, message, themeSwitch }) {
  let stop = () => {};
  const foldA = h('div', { class: 'fold is-current', text: 'Пароль' });
  const foldB = h('div', { class: 'fold', text: 'Подтверждение' });
  const stage = h('div');
  const card = h('div', { class: 'auth-card' },
    h('div', { class: 'brand' }, brandMark(), 'MFA Gate'),
    h('div', { class: 'folds', role: 'img', 'aria-label': 'Вход в два шага' }, foldA, foldB),
    stage);
  fill(root, h('div', { class: 'auth' },
    h('main', { class: 'auth-main' }, card),
    h('footer', { class: 'auth-foot' }, themeSwitch())));

  const setStep = (n) => {
    foldA.className = 'fold ' + (n === 1 ? 'is-current' : 'is-done');
    foldB.className = 'fold ' + (n === 2 ? 'is-current' : n > 2 ? 'is-done' : '');
  };
  const finish = (me) => { stop(); setStep(3); setCsrf(me.csrf); onDone(me); };
  const sessionLost = (err) => { stop(); passwordStep(err.message); };
  const head = (title, lead) => [h('h1', { text: title }), lead ? h('p', { class: 'lead', text: lead }) : null];

  // -------------------------------------------------------------- шаг 1: пароль
  function passwordStep(msg) {
    setStep(1);
    document.title = 'Вход — MFA Gate';
    const errBox = h('div', { 'aria-live': 'polite' }, msg ? notice('warning', msg) : null);
    const login = h('input', { class: 'input', id: 'lg-login', name: 'username', autocomplete: 'username', required: true, autocapitalize: 'none', spellcheck: 'false' });
    const pass = h('input', { class: 'input', id: 'lg-pass', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const submit = button('Продолжить', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'lg-login', text: 'Логин' }), login),
      h('div', { class: 'field' }, h('label', { for: 'lg-pass', text: 'Пароль' }), pass),
      errBox, submit);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      if (!login.value.trim() || !pass.value) {
        errBox.append(notice('error', 'Введите логин и пароль'));
        (login.value.trim() ? pass : login).focus();
        return;
      }
      busy(submit, async () => {
        try {
          const res = await post('/auth/login', { login: login.value.trim(), password: pass.value });
          setCsrf(res.csrf);
          if (res.next === 'password_change') passwordChangeStep(login.value.trim(), pass.value);
          else if (res.next === 'totp_setup') setupStep(); else mfaStep(res.methods || []);
        } catch (err) {
          errBox.append(notice('error', err.message));
          pass.value = '';
          pass.focus();
        }
      });
    });
    fill(stage, ...head('Вход в панель управления', 'Доступ только для администраторов MFA Gate.'), frm);
    login.focus();
  }

  // -------------------------------------------------------------- шаг 1б: смена временного пароля (первый администратор от установщика)
  function passwordChangeStep(userLogin = '', current = '') {
    stop();
    setStep(1);
    document.title = 'Смена пароля — MFA Gate';
    const f = form(PASSWORD_FIELDS, { current_password: current });
    const errBox = h('div', { 'aria-live': 'polite' });
    const submit = button('Сменить пароль и продолжить', { kind: 'primary', type: 'submit' });
    // логин рядом с новым паролем — чтобы менеджер паролей сохранил пару
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('input', { class: 'sr-only', type: 'text', name: 'username', autocomplete: 'username', value: userLogin, readonly: true, tabindex: '-1', 'aria-hidden': 'true' }),
      f.el, errBox, submit);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      f.clearErrors();
      const v = f.values();
      const missing = PASSWORD_FIELDS.filter((x) => !v[x.name]).map((x) => ({ field: x.name, message: 'Обязательное поле' }));
      const bad = missing.length ? missing : passwordErrors(v);
      if (bad.length) { f.setErrors(bad); return; }
      busy(submit, async () => {
        try {
          const res = await changePassword(v);
          setCsrf(res.csrf);
          if (res.next === 'totp_setup') setupStep(); else mfaStep(res.methods || []);
        } catch (err) {
          if (err.status === 401) return sessionLost(err);
          const rest = err.fields?.length ? f.setErrors(err.fields) : [];
          if (!err.fields?.length || rest.length) errBox.append(notice('error', [err.message, ...rest].join('. ')));
        }
      });
    });
    fill(stage, ...head('Смените временный пароль', 'Этот пароль выдан на сервере и годится только для первого входа. Придумайте свой — затем подключите второй фактор.'), frm);
    (current ? f.controls.new_password : f.controls.current_password).focus();
  }

  // -------------------------------------------------------------- шаг 2: второй фактор
  function mfaStep(methods, prefer) {
    setStep(2);
    if (methods.includes('webauthn') && keysSupported() && !prefer) { keyStep(methods); return; }
    const usePush = methods.includes('push') && prefer !== 'totp';
    if (usePush) pushStep(methods); else if (methods.includes('sms') && !methods.includes('totp') && !prefer) smsStep(methods); else codeStep(methods);
  }
  const smsButton = (methods) => (methods.includes('sms') ? button('Код по SMS', { kind: 'ghost', iconName: 'message-circle', onClick: () => smsStep(methods) }) : null);
  const codeButton = (methods) => button(methods.includes('totp') ? 'Ввести код вместо этого' : 'Ввести аварийный код', { kind: 'ghost', iconName: 'key', onClick: () => codeStep(methods) });
  const pushButton = (methods) => (methods.includes('push') ? button('Отправить запрос на телефон', { kind: 'ghost', iconName: 'smartphone', onClick: () => pushStep(methods) }) : null);

  function smsStep(methods) {
    stop();
    const w = smsCode({
      send: () => post('/auth/mfa/sms'),
      check: async (id, code) => finish(await post(`/auth/mfa/sms/${encodeURIComponent(id)}`, { code })),
      onError: (err) => {
        if (err.code === 'password_change_required') { passwordChangeStep(); return true; }
        if (err.status === 401 && !['invalid_otp', 'sms_over', 'locked'].includes(err.code)) { sessionLost(err); return true; }
        return false;
      },
      alt: [pushButton(methods), codeButton(methods)],
    });
    stop = w.stop;
    fill(stage, ...head('Подтвердите вход', 'Пароль принят. Остался второй фактор.'), w.el);
    w.input.focus();
  }

  function codeStep(methods) {
    stop();
    const errBox = h('div', { 'aria-live': 'polite' });
    const totp = methods.includes('totp');   // аварийный код — шестнадцатеричный xxxxxx-xxxxxx-xxxxxx
    const code = h('input', { class: 'input otp-input', id: 'lg-code', inputmode: totp ? 'numeric' : 'text', autocomplete: 'one-time-code', maxlength: 64, placeholder: totp ? '000000' : 'xxxxxx-xxxxxx-xxxxxx', 'aria-describedby': 'lg-code-h' });
    const submit = button('Войти', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'lg-code', text: totp ? 'Код из приложения' : 'Аварийный код' }), code,
        h('p', { class: 'hint', id: 'lg-code-h', text: totp ? 'Шесть цифр из приложения-аутентификатора. Аварийный код, выданный на сервере, тоже подходит.' : 'Одноразовый код, выданный на сервере командой mfagatectl emergency.' })),
      errBox, submit,
      methods.includes('push') || methods.includes('sms') ? h('div', { class: 'auth-alt' }, pushButton(methods), smsButton(methods)) : null);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      const value = code.value.replace(/\s+/g, '');
      if (value.length < 6) { errBox.append(notice('error', 'Введите код полностью')); code.focus(); return; }
      busy(submit, async () => {
        try { finish(await post('/auth/mfa', { code: value })); } catch (err) {
          if (err.code === 'password_change_required') return passwordChangeStep();
          if (err.status === 401 && err.code !== 'invalid_otp') return sessionLost(err);
          errBox.append(notice('error', err.message));
          code.select();
        }
      });
    });
    fill(stage, ...head('Подтвердите вход', 'Пароль принят. Остался второй фактор.'), frm);
    code.focus();
  }

  function keyStep(methods) {
    stop();
    const errBox = h('div', { 'aria-live': 'polite' });
    const go = button('Использовать ключ', { kind: 'primary', iconName: 'fingerprint', onClick: () => busy(go, async () => {
      clear(errBox);
      try { finish(await post('/auth/mfa/key', await useKey(await post('/auth/mfa/key/begin')))); } catch (err) {
        if (err.status === 401) return sessionLost(err);
        errBox.append(notice('error', err.message));
      }
    }) });
    fill(stage, ...head('Подтвердите вход', 'Вставьте USB-ключ и коснитесь его или подтвердите отпечатком, лицом или ПИН-кодом компьютера.'), h('div', { class: 'auth-panel' }, errBox, go,
      h('div', { class: 'auth-alt' }, pushButton(methods), smsButton(methods),
        button('Ввести код', { kind: 'ghost', iconName: 'key', onClick: () => codeStep(methods) }))));
    go.focus();
  }

  function pushStep(methods) {
    stop();
    const w = pushWait({
      start: () => post('/auth/mfa/push'),
      poll: (id, signal) => api(`/auth/mfa/push/${encodeURIComponent(id)}`, { query: { wait: 25 }, signal }),
      text: 'Откройте MFA Gate на привязанном телефоне и подтвердите вход в панель.',
      doneText: 'Открываем панель…',
      onApproved: finish,
      retry: () => pushStep(methods),
      onError: (err) => {
        if (err.code === 'password_change_required') { passwordChangeStep(); return true; }
        if (err.status === 401) { sessionLost(err); return true; }
        return false;
      },
      // без TOTP — для аварийного кода (mfagatectl emergency), иначе при потерянном телефоне его некуда ввести
      alt: [codeButton(methods), smsButton(methods)],
    });
    stop = w.stop;
    fill(stage, ...head('Подтвердите вход', 'Пароль принят. Остался второй фактор.'), w.el);
  }

  // -------------------------------------------------------------- первичная настройка TOTP
  async function setupStep() {
    setStep(2);
    fill(stage, ...head('Подключите телефон', 'Вход в панель всегда подтверждают кодом с телефона. Настройка займёт минуту.'),
      h('div', { class: 'push-wait', role: 'status' }, h('p', { class: 'pw-text', text: 'Готовим секрет…' })));
    let data;
    try { data = await post('/auth/totp-setup'); } catch (err) {
      if (err.code === 'already_enrolled') return codeStep([]);   // фактор был, сейчас активного нет — вход только по аварийному коду
      if (err.code === 'password_change_required') return passwordChangeStep();
      if (err.status === 401) return sessionLost(err);
      fill(stage, ...head('Подключите телефон'), notice('error', err.message), button('Начать заново', { kind: 'primary', onClick: () => passwordStep() }));
      return;
    }
    const grouped = data.secret.replace(/(.{4})/g, '$1 ').trim();
    const errBox = h('div', { 'aria-live': 'polite' });
    const code = h('input', { class: 'input otp-input', id: 'lg-setup', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 8, placeholder: '000000' });
    const submit = button('Подтвердить и войти', { kind: 'primary', type: 'submit' });
    const frm = h('form', { class: 'auth-panel', novalidate: true },
      qrImage(data.qr_svg, 'QR-код для приложения-аутентификатора'),
      h('div', { class: 'field' }, h('span', { class: 'label', text: 'Камера не читает код? Введите этот ключ вручную' }), secretBox(grouped, 'Скопировать ключ')),
      h('div', { class: 'field' }, h('label', { for: 'lg-setup', text: 'Код из приложения' }), code),
      errBox, submit);
    frm.addEventListener('submit', (e) => {
      e.preventDefault();
      clear(errBox);
      const value = code.value.replace(/\s+/g, '');
      if (value.length < 6) { errBox.append(notice('error', 'Введите шесть цифр из приложения')); code.focus(); return; }
      busy(submit, async () => {
        try { finish(await post(`/auth/totp-setup/${encodeURIComponent(data.factor_id)}`, { code: value })); } catch (err) {
          if (err.code === 'password_change_required') return passwordChangeStep();
          if (err.status === 401) return sessionLost(err);
          errBox.append(notice('error', err.message));
          code.select();
        }
      });
    });
    fill(stage, ...head('Подключите телефон', 'Установите на телефон приложение с кодами: «Яндекс Ключ», Google Authenticator или Microsoft Authenticator. Нажмите в нём «Добавить», наведите камеру на QR-код и введите шесть цифр.'), frm);
    code.focus();
  }

  passwordStep(message);
}
