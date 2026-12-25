// Окно программы. VPN поднимает служба (desktop/service) с правами администратора; окно работает от имени сотрудника и общается с ней по каналу.
const { app, BrowserWindow, Menu, Tray, dialog, ipcMain, nativeImage, nativeTheme, session } = require('electron');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');

const PIPE = { win32: '\\\\.\\pipe\\mfa-gate-vpn', darwin: '/var/run/mfa-gate-vpn/service' }[process.platform] ?? '/run/mfa-gate-vpn/service';
const ICON = path.join(__dirname, 'icon.png');
const store = () => path.join(app.getPath('userData'), 'profiles.json');
let win, tray, socket, quitting = false;
let status = { type: 'status', state: 'disconnected' };
let online = false;

// ---------------------------------------------------------------- профили
function load() {
  try { return JSON.parse(fs.readFileSync(store(), 'utf8')); } catch { return { profiles: [], theme: 'system' }; }
}
function save(data) {
  const tmp = `${store()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
  fs.renameSync(tmp, store());
}
const view = ({ profiles, theme }) => ({ theme, profiles: profiles.map(({ config, ...p }) => p) });

function addProfile(text) {
  const host = /^remote\s+(\S+)/m.exec(text)?.[1];
  if (text.length > 65536 || !host || !text.includes('<tls-crypt>') || !text.includes('<ca>')) throw new Error('Это не профиль MFA Gate. Скачайте его в личном кабинете или попросите у администратора.');
  const data = load();
  const old = data.profiles.find((p) => p.host === host);   // новый файл того же сервера заменяет прежний
  const profile = { id: old?.id ?? crypto.randomUUID(), name: /Профиль VPN «([^»]{1,64})»/.exec(text)?.[1] ?? host, host, login: old?.login ?? '', config: text };
  data.profiles = [...data.profiles.filter((p) => p !== old), profile];
  save(data);
  return { ...view(data), added: profile.id };
}

// ---------------------------------------------------------------- служба
function toWindow(channel, value) { if (win && !win.isDestroyed()) win.webContents.send(channel, value); }

function connectService() {
  socket = net.connect(PIPE);
  let rest = '';
  socket.setEncoding('utf8');
  socket.on('connect', () => { online = true; toWindow('service', true); });
  socket.on('data', (chunk) => {
    const lines = (rest + chunk).split('\n');
    rest = lines.pop();
    for (const line of lines) {
      const m = JSON.parse(line);
      if (m.type === 'log') { toWindow('log', m.lines); continue; }
      const before = status.state;
      status = m;
      toWindow('status', m);
      updateTray();
      if (m.state === 'challenge' && before !== 'challenge') show();
    }
  });
  socket.on('error', () => {});
  socket.on('close', () => {
    online = false;
    status = { type: 'status', state: 'disconnected' };
    toWindow('service', false);
    toWindow('status', status);
    updateTray();
    if (!quitting) setTimeout(connectService, 2000);
  });
}
const send = (m) => { if (online) socket.write(`${JSON.stringify(m)}\n`); };

// ---------------------------------------------------------------- окно и значок в области уведомлений
function show() { if (!win || win.isDestroyed()) createWindow(); win.show(); win.focus(); }

function updateTray() {
  if (!tray) return;
  const on = status.state === 'connected';
  tray.setToolTip(on ? 'MFA Gate VPN: подключено' : 'MFA Gate VPN: не подключено');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: on ? 'Подключено' : 'Не подключено', enabled: false },
    { label: 'Открыть', click: show },
    { label: 'Отключиться', enabled: status.state !== 'disconnected', click: () => send({ cmd: 'disconnect' }) },
    { type: 'separator' },
    { label: 'Выйти', click: () => app.quit() },
  ]));
}

function createWindow() {
  win = new BrowserWindow({
    width: 440, height: 760, minWidth: 360, minHeight: 560, show: false, icon: ICON, title: 'MFA Gate VPN', autoHideMenuBar: true,
    backgroundColor: nativeTheme.shouldUseDarkColors ? '#0b1220' : '#eaf2fd',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), sandbox: true, contextIsolation: true, nodeIntegration: false, spellcheck: false },
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.on('close', (e) => { if (!quitting && status.state !== 'disconnected') { e.preventDefault(); win.hide(); } });   // соединение живёт без окна
  win.once('ready-to-show', () => win.show());
  win.loadFile(path.join(__dirname, 'index.html'));
}

if (!app.requestSingleInstanceLock()) app.quit();
else {
  const openFiles = (args) => {
    const file = args.slice(1).find((a) => a.toLowerCase().endsWith('.ovpn'));
    if (!file) return;
    try { toWindow('profiles', addProfile(fs.readFileSync(file, 'utf8'))); } catch (e) { dialog.showErrorBox('Профиль не добавлен', e.message); }
  };
  app.on('second-instance', (_e, args) => { show(); openFiles(args); });
  app.on('open-file', (e, file) => { e.preventDefault(); app.whenReady().then(() => { openFiles(['', file]); show(); }); });
  app.on('activate', show);
  app.on('window-all-closed', () => { if (status.state === 'disconnected') app.quit(); });
  app.on('before-quit', () => { quitting = true; send({ cmd: 'disconnect' }); });
  app.whenReady().then(() => {
    app.setAppUserModelId('org.mfagate.vpn');
    if (process.platform !== 'darwin') Menu.setApplicationMenu(null);
    nativeTheme.themeSource = load().theme ?? 'system';
    session.defaultSession.setPermissionRequestHandler((_w, _p, done) => done(false));
    try { tray = new Tray(nativeImage.createFromPath(ICON).resize({ width: 18, height: 18 })); tray.on('click', show); } catch { /* рабочий стол без области уведомлений */ }
    openFiles(process.argv);
    updateTray();
    connectService();
    createWindow();
  });
}

// ---------------------------------------------------------------- команды окна
ipcMain.handle('start', () => ({ ...view(load()), status, online, version: app.getVersion() }));
ipcMain.handle('import', (_e, text) => addProfile(String(text)));
ipcMain.handle('choose', async () => {
  const r = await dialog.showOpenDialog(win, { title: 'Профиль VPN', properties: ['openFile'], filters: [{ name: 'Профиль VPN', extensions: ['ovpn'] }] });
  if (r.canceled) return null;
  if (fs.statSync(r.filePaths[0]).size > 65536) throw new Error('Файл слишком большой для профиля VPN.');
  return addProfile(fs.readFileSync(r.filePaths[0], 'utf8'));
});
ipcMain.handle('remove', (_e, id) => {
  const data = load();
  data.profiles = data.profiles.filter((p) => p.id !== id);
  save(data);
  return view(data);
});
ipcMain.handle('connect', (_e, { id, login, password }) => {
  const data = load();
  const p = data.profiles.find((x) => x.id === id);
  if (!p) return;
  p.login = login;
  save(data);
  send({ cmd: 'connect', profile: id, config: p.config, login, password });
});
ipcMain.handle('answer', (_e, value) => send({ cmd: 'answer', value: String(value) }));
ipcMain.handle('disconnect', () => send({ cmd: 'disconnect' }));
ipcMain.handle('log', () => send({ cmd: 'log' }));
ipcMain.handle('theme', (_e, theme) => {
  if (!['light', 'dark', 'system'].includes(theme)) return;
  nativeTheme.themeSource = theme;
  save({ ...load(), theme });
});
