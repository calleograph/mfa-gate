// Рабочий стол Windows или терминал Linux в окне браузера. Протокол ведёт guacamole-common-js, подключает и проверяет сервер.
import Guacamole from './guacamole.js';
import { h, icon, button, fill, toast } from './ui.js';

const ENDINGS = {
  771: 'Доступ закрыт: сеанс закончился или администратор изменил правила.',
  519: 'Служба рабочих столов не отвечает. Сообщите администратору.',
  512: 'Удалённый компьютер прервал соединение.', 515: 'Удалённый компьютер прервал соединение.',
  514: 'Удалённый компьютер не ответил вовремя: проверьте, включён ли он.',
  516: 'Компьютер с таким адресом не найден. Сообщите администратору.',
  521: 'К компьютеру подключились с другого места.', 522: 'Сеанс закрыт из-за бездействия.', 523: 'Сеанс завершён.',
  769: 'Компьютер не принял логин или пароль.', 776: 'Связь с сервером прервалась.', 797: 'Открыто слишком много сеансов.',
};
const CAD = [0xFFE3, 0xFFE9, 0xFFFF];

// info: ответ /portal/desk/<id>; ticket: одноразовый билет. onEnd(текст | null) — показать, чем закончилось
export function openDesk(root, info, ticket, onEnd) {
  const tunnel = new Guacamole.WebSocketTunnel(`${location.origin.replace(/^http/, 'ws')}/desk/ws`);
  const client = new Guacamole.Client(tunnel);
  const display = client.getDisplay();
  const stage = h('div', { class: 'desk-stage', tabindex: '-1' }, display.getElement());
  const state = h('span', { class: 'desk-state', role: 'status', text: 'Подключаемся…' });
  const clip = h('textarea', { class: 'textarea', rows: '4', 'aria-label': 'Текст для обмена', placeholder: info.paste_in ? 'Вставьте сюда текст и нажмите «Отправить»' : 'Здесь появится скопированное на компьютере' });
  let ended = false, failure = null, started = false;

  const close = (text) => {
    if (ended) return;
    ended = true;
    window.removeEventListener('resize', resize);
    window.removeEventListener('beforeunload', leave);
    keyboard.onkeydown = keyboard.onkeyup = null;
    keyboard.reset();
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    client.disconnect();
    onEnd(text);
  };
  const leave = (e) => e.preventDefault();   // закрытие вкладки обрывает работу на компьютере
  const send = (keys) => { keys.forEach((k) => client.sendKeyEvent(1, k)); keys.reverse().forEach((k) => client.sendKeyEvent(0, k)); };
  const sendClip = () => {
    const w = new Guacamole.StringWriter(client.createClipboardStream('text/plain'));
    w.sendText(clip.value);
    w.sendEnd();
  };

  const panel = h('div', { class: 'desk-clip', hidden: true }, clip, info.paste_in
    ? button('Отправить на компьютер', { kind: 'primary', size: 'sm', onClick: () => { sendClip(); toast('Готово: вставьте на компьютере'); panel.hidden = true; stage.focus(); } }) : null);
  // телефону нужна своя клавиатура: она появляется, только когда фокус в поле ввода
  const typing = h('textarea', { class: 'desk-typing', 'aria-label': 'Ввод с экранной клавиатуры', autocapitalize: 'none', autocomplete: 'off', spellcheck: 'false' });
  const bar = h('div', { class: 'desk-bar' }, icon(info.protocol === 'ssh' ? 'terminal' : 'monitor'), h('strong', { class: 'desk-name', text: info.name }), state,
    h('span', { class: 'desk-tools' },
      matchMedia('(pointer: coarse)').matches ? button('Клавиатура', { kind: 'ghost', size: 'sm', onClick: () => typing.focus() }) : null,
      info.protocol === 'rdp' ? button('Ctrl+Alt+Del', { kind: 'ghost', size: 'sm', onClick: () => { send([...CAD]); stage.focus(); } }) : null,
      info.copy_out || info.paste_in ? button('Буфер обмена', { kind: 'ghost', size: 'sm', iconName: 'copy', onClick: () => { panel.hidden = !panel.hidden; if (!panel.hidden) clip.focus(); } }) : null,
      document.fullscreenEnabled ? button('На весь экран', { kind: 'ghost', size: 'sm', onClick: () => (document.fullscreenElement ? document.exitFullscreen() : screen_.requestFullscreen()).catch(() => {}) }) : null,
      button('Завершить', { kind: 'secondary', size: 'sm', iconName: 'x', onClick: () => close(null) })));
  const screen_ = h('div', { class: 'desk' }, bar, panel, stage, typing);
  fill(root, screen_);

  const fit = () => {
    const w = display.getWidth(), hh = display.getHeight();
    if (w && hh) display.scale(Math.min(stage.clientWidth / w, stage.clientHeight / hh, 1.5));
  };
  let timer = 0;
  const resize = () => {   // Windows и терминал подстраиваются под окно; пока не ответили — картинка просто вписывается
    fit();
    clearTimeout(timer);
    timer = setTimeout(() => !ended && client.sendSize(Math.round(stage.clientWidth * devicePixelRatio), Math.round(stage.clientHeight * devicePixelRatio)), 300);
  };
  display.onresize = () => { if (display.getWidth()) state.textContent = 'Подключено'; fit(); };

  client.onstatechange = (s) => {
    if (s === Guacamole.Client.State.CONNECTED) { started = true; if (!display.getWidth()) state.textContent = 'Компьютер отвечает, ждём картинку…'; stage.focus(); resize(); }
    if (s === Guacamole.Client.State.DISCONNECTED) close(failure || (started ? 'Сеанс завершён.' : 'Компьютер не ответил. Проверьте, включён ли он.'));
  };
  const fail = (st) => { failure = ENDINGS[st.code] || `Соединение прервано (код ${st.code}).`; close(failure); };
  client.onerror = fail;
  tunnel.onerror = fail;
  tunnel.onstatechange = (s) => { if (s === Guacamole.Tunnel.State.UNSTABLE) state.textContent = 'Связь неустойчива…'; else if (s === Guacamole.Tunnel.State.OPEN && started) state.textContent = 'Подключено'; };
  client.onclipboard = (stream, mime) => {
    if (!/^text\//.test(mime)) return;
    const r = new Guacamole.StringReader(stream);
    let text = '';
    r.ontext = (t) => { text += t; };
    r.onend = () => { clip.value = text; navigator.clipboard?.writeText(text).catch(() => {}); };   // без разрешения браузера текст останется в панели
  };

  const mouse = new Guacamole.Mouse(display.getElement());
  const touch = new Guacamole.Mouse.Touchpad(display.getElement());
  const move = (m) => { client.sendMouseState(m, true); };
  mouse.onmousedown = (m) => { stage.focus(); move(m); };
  mouse.onmouseup = mouse.onmousemove = move;
  touch.onmousedown = touch.onmouseup = touch.onmousemove = move;

  const keyboard = new Guacamole.Keyboard(stage);
  keyboard.onkeydown = (k) => { client.sendKeyEvent(1, k); return false; };
  keyboard.onkeyup = (k) => client.sendKeyEvent(0, k);
  typing.addEventListener('input', () => { for (const ch of typing.value) { const c = ch.codePointAt(0); send([c === 10 ? 0xFF0D : c < 256 ? c : 0x1000000 | c]); } typing.value = ''; });
  typing.addEventListener('keydown', (e) => { const k = { Backspace: 0xFF08, Tab: 0xFF09, Escape: 0xFF1B, ArrowUp: 0xFF52, ArrowDown: 0xFF54, ArrowLeft: 0xFF51, ArrowRight: 0xFF53 }[e.key]; if (k) { e.preventDefault(); send([k]); } });
  stage.addEventListener('paste', (e) => { if (info.paste_in) { clip.value = e.clipboardData.getData('text/plain'); sendClip(); } });
  stage.addEventListener('contextmenu', (e) => e.preventDefault());

  window.addEventListener('resize', resize);
  window.addEventListener('beforeunload', leave);
  client.connect('ticket=' + encodeURIComponent(ticket));
}

// размер будущего окна: сервер просит его до подключения
export const deskSize = () => ({ width: Math.round(Math.max(innerWidth, 320) * devicePixelRatio), height: Math.round(Math.max(innerHeight - 56, 240) * devicePixelRatio),
  dpi: Math.round(96 * devicePixelRatio), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '' });
