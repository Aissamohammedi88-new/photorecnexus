'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell, clipboard } = require('electron');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run, which } = require('./lib/exec.cjs');
const disks = require('./lib/disks.cjs');
const { runPrivileged } = require('./lib/privileged.cjs');
const { Recovery, validateTarget } = require('./lib/recovery.cjs');

const APP_ROOT = path.join(__dirname, '..', '..');
const DIAG_SCRIPT = path.join(APP_ROOT, 'desktop', 'diag', 'phenix_diag.py');
const DIST = path.join(APP_ROOT, 'desktop', 'dist', 'index.html');

app.setName('Phénix');
let win = null;
const recovery = new Recovery(APP_ROOT);
let snapshotBusy = false;

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}
recovery.on('update', (s) => send('recovery:update', s));

function osRelease() {
  try {
    const kv = Object.fromEntries(
      fs.readFileSync('/etc/os-release', 'utf8').split('\n').filter((l) => l.includes('=')).map((l) => {
        const i = l.indexOf('=');
        return [l.slice(0, i), l.slice(i + 1).replace(/^"|"$/g, '')];
      }),
    );
    return kv.PRETTY_NAME || kv.NAME || 'Linux';
  } catch {
    return 'Linux';
  }
}

function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (!win || event.sender !== win.webContents) throw new Error('Origine refusée');
    try {
      return await fn(...args);
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e) };
    }
  });
}

function registerIpc() {
  handle('system:info', async () => ({
    ok: true,
    data: {
      hostname: os.hostname(),
      user: os.userInfo().username,
      home: os.homedir(),
      distro: osRelease(),
      kernel: os.release(),
      totalMem: os.totalmem(),
      freeMem: os.freemem(),
      uptime: os.uptime(),
      cpus: os.cpus().length,
      cpuModel: (os.cpus()[0] && os.cpus()[0].model) || '',
      version: app.getVersion(),
      tools: {
        photorec: !!which('photorec'),
        smartctl: !!which('smartctl'),
        timeshift: !!which('timeshift'),
        pkexec: !!which('pkexec'),
        python3: !!which('python3'),
        lsblk: !!which('lsblk'),
      },
    },
  }));

  handle('disks:list', async () => ({ ok: true, data: await disks.listDisks() }));

  handle('smart:query', async (device) => {
    if (typeof device !== 'string') return { ok: false, error: 'Périphérique invalide.' };
    return runPrivileged(APP_ROOT, 'smart', [device], { timeout: 180000 });
  });

  handle('recovery:validate', async (device, outDir) => validateTarget(device, outDir));
  handle('recovery:start', async (opts) => recovery.start(opts || {}));
  handle('recovery:cancel', async () => recovery.cancel());
  handle('recovery:state', async () => ({ ok: true, data: recovery.snapshot() }));
  handle('recovery:defaultDir', async () => {
    const media = path.join('/media', os.userInfo().username);
    try {
      const mounted = fs.readdirSync(media).map((d) => path.join(media, d)).filter((d) => fs.statSync(d).isDirectory());
      if (mounted[0]) return { ok: true, data: mounted[0] };
    } catch {
      /* no removable media */
    }
    return { ok: true, data: null };
  });

  handle('dialog:pickFolder', async (start) => {
    const r = await dialog.showOpenDialog(win, {
      title: 'Dossier de destination des fichiers récupérés',
      defaultPath: typeof start === 'string' ? start : os.homedir(),
      properties: ['openDirectory', 'createDirectory'],
    });
    return { ok: true, data: r.canceled ? null : r.filePaths[0] };
  });
  handle('shell:openPath', async (p) => {
    if (typeof p !== 'string' || !path.isAbsolute(p)) return { ok: false, error: 'Chemin invalide.' };
    const err = await shell.openPath(p);
    return err ? { ok: false, error: err } : { ok: true };
  });
  handle('shell:showItem', async (p) => {
    if (typeof p !== 'string' || !path.isAbsolute(p)) return { ok: false, error: 'Chemin invalide.' };
    shell.showItemInFolder(p);
    return { ok: true };
  });
  handle('clipboard:write', async (text) => {
    clipboard.writeText(String(text));
    return { ok: true };
  });

  const snapshotAction = (action, args, timeout) => async () => {
    if (snapshotBusy) return { ok: false, error: 'Une opération Timeshift est déjà en cours.' };
    snapshotBusy = true;
    try {
      return await runPrivileged(APP_ROOT, action, args, { timeout, onLog: (text) => send('snapshots:log', text) });
    } finally {
      snapshotBusy = false;
    }
  };
  handle('snapshots:list', (...a) => snapshotAction('timeshift-list', [], 180000)(...a));
  handle('snapshots:create', (comment) => snapshotAction('timeshift-create', [String(comment || '').slice(0, 120)], 0)());
  handle('snapshots:delete', (name) => snapshotAction('timeshift-delete', [String(name)], 0)());
  handle('snapshots:restore', (name) => snapshotAction('timeshift-restore', [String(name)], 0)());

  handle('diag:run', async () => {
    const r = await run('python3', [DIAG_SCRIPT], { timeout: 90000 });
    if (r.missing) return { ok: false, error: "Python 3 est introuvable : installez le paquet python3." };
    if (r.code !== 0) return { ok: false, error: r.stderr.trim().split('\n').pop() || 'Le diagnostic a échoué.' };
    return { ok: true, data: JSON.parse(r.stdout) };
  });

  ipcMain.on('window:control', (event, action) => {
    if (!win || event.sender !== win.webContents) return;
    if (action === 'minimize') win.minimize();
    else if (action === 'maximize') (win.isMaximized() ? win.unmaximize() : win.maximize());
    else if (action === 'close') win.close();
  });
}

async function captureScreens(dir) {
  const pages = ['home', 'recovery', 'restore', 'diagnostics', 'disks'];
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  fs.mkdirSync(dir, { recursive: true });
  await wait(5000);
  for (const p of pages) {
    send('nav', p);
    await wait(2500);
    const img = await win.webContents.capturePage();
    fs.writeFileSync(path.join(dir, `${p}.png`), img.toPNG());
  }
  app.exit(0);
}

function createWindow() {
  win = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1100,
    minHeight: 720,
    frame: false,
    backgroundColor: '#14060c',
    title: 'Phénix',
    icon: path.join(APP_ROOT, 'desktop', 'packaging', 'phenix.png'),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  win.once('ready-to-show', () => win.show());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.on('close', (e) => {
    if (recovery.state.status !== 'running') return;
    const choice = dialog.showMessageBoxSync(win, {
      type: 'warning',
      buttons: ['Continuer la récupération', 'Arrêter et quitter'],
      defaultId: 0,
      cancelId: 0,
      message: 'Une récupération est en cours.',
      detail: 'Si vous quittez, PhotoRec sera arrêté. Les fichiers déjà récupérés restent dans le dossier de destination.',
    });
    if (choice === 0) e.preventDefault();
    else recovery.cancel();
  });
  win.on('maximize', () => send('window:state', { maximized: true }));
  win.on('unmaximize', () => send('window:state', { maximized: false }));
  if (process.env.PHENIX_DEV_URL) win.loadURL(process.env.PHENIX_DEV_URL);
  else win.loadFile(DIST);
  if (process.env.PHENIX_CAPTURE_DIR) win.webContents.once('did-finish-load', () => captureScreens(process.env.PHENIX_CAPTURE_DIR));
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
    }
  });
  app.whenReady().then(() => {
    registerIpc();
    createWindow();
  });
  app.on('window-all-closed', () => app.quit());
}
