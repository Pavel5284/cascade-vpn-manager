import { app, BrowserWindow, dialog, shell } from 'electron';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Store } from './services/store';
import { SecretStore } from './services/secretStore';
import { SshService } from './services/sshService';
import { registerIpc } from './ipc';

let mainWindow: BrowserWindow | null = null;
let store: Store | null = null;
let secrets: SecretStore | null = null;
let ssh: SshService | null = null;
let monitorTimer: NodeJS.Timeout | null = null;
let ipLogTimer: NodeJS.Timeout | null = null;
let coverAutoSyncTimer: NodeJS.Timeout | null = null;
let backgroundHealthBusy = false;
let lastBackgroundHealth = 0;
let ipLogSyncBusy = false;
let lastIpLogSync = 0;
let coverAutoSyncBusy = false;
let lastCoverAutoSync = 0;

const transientSocketError =
  /This socket has been ended by the other party|write after end|ECONNRESET|EPIPE|socket hang up|other side closed/i;

// Third-party SSH/socket streams can race with request aborts. A transient
// socket error must not take down the entire desktop app; unknown exceptions
// still surface through the standard error dialog and stop the process.
process.on('uncaughtException', (error) => {
  const message = error.message || String(error);
  if (transientSocketError.test(message)) {
    console.error('[main] suppressed transient socket error:', message);
    return;
  }
  console.error('[main] uncaught exception:', error);
  dialog.showErrorBox('Внутренняя ошибка', message);
  app.exit(1);
});
process.on('unhandledRejection', (reason) => {
  console.error('[main] unhandled rejection:', reason);
});

function getDevRendererUrl(): string | undefined {
  const rawUrl = process.env.ELECTRON_RENDERER_URL;
  if (!rawUrl) return undefined;
  const rendererUrl = new URL(rawUrl);
  if (rendererUrl.hostname === 'localhost') rendererUrl.hostname = '127.0.0.1';
  return rendererUrl.toString();
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1480,
    height: 940,
    minWidth: 1120,
    minHeight: 720,
    show: false,
    backgroundColor: '#0d1119',
    title: 'Cascade VPN Manager',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, '../preload/index.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  mainWindow.once('ready-to-show', () => mainWindow?.show());
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    // The embedded UI never navigates to remote origins. External links must be explicitly reviewed.
    if (url.startsWith('https://github.com/') || url.startsWith('https://xtls.github.io/')) {
      void shell.openExternal(url);
    }
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    const rendererFile = pathToFileURL(path.join(__dirname, '../renderer/index.html')).href;
    const devUrl = getDevRendererUrl();
    const allowedDevOrigin = devUrl ? new URL(devUrl).origin : '';
    let allowed = url === rendererFile;
    try {
      if (allowedDevOrigin && new URL(url).origin === allowedDevOrigin) allowed = true;
    } catch {
      /* invalid URL remains blocked */
    }
    if (!allowed) event.preventDefault();
  });

  const devRendererUrl = getDevRendererUrl();
  if (devRendererUrl) {
    // Keep the Electron URL aligned with the explicitly IPv4-bound Vite server.
    void mainWindow.loadURL(devRendererUrl).catch((error: unknown) => {
      console.error('Не удалось открыть dev renderer:', error);
    });
  } else {
    void mainWindow.loadFile(path.join(__dirname, '../renderer/index.html')).catch((error: unknown) => {
      console.error('Не удалось открыть renderer из файлов:', error);
    });
  }

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

app.whenReady().then(() => {
  app.setAppUserModelId('ru.cascade.vpnmanager');
  store = new Store();
  secrets = new SecretStore();
  ssh = new SshService(store, secrets);
  const services = registerIpc(() => mainWindow, store, secrets, ssh);
  createWindow();

  // Lightweight scheduler: the ticker is cheap, the actual health check runs
  // only as often as the operator configured and never overlaps with itself.
  monitorTimer = setInterval(() => {
    if (!store || backgroundHealthBusy) return;
    const settings = store.getSettings();
    if (!settings.monitoringEnabled) return;
    if (Date.now() - lastBackgroundHealth < Math.max(15, settings.monitorIntervalSec) * 1000) return;
    backgroundHealthBusy = true;
    lastBackgroundHealth = Date.now();
    void services.monitor
      .serverHealth()
      .then(async (report) => {
        const note = await services.autoRecovery.recover(report);
        if (note) mainWindow?.webContents.send('auto-recovery:note', note);
        mainWindow?.webContents.send('vpn:availability-changed');
      })
      .catch(() => undefined)
      .finally(() => {
        backgroundHealthBusy = false;
      });
  }, 15_000);
  monitorTimer.unref();

  // 3x-ui keeps its own per-client IP records for only ~30 minutes. Poll a
  // little more often than that while the app is open and keep the observations
  // in the local SQLite history, so the operator can see earlier connections.
  const ipLogIntervalMs = 2 * 60 * 1000;
  ipLogTimer = setInterval(() => {
    if (!store || ipLogSyncBusy || !store.getCascade()) return;
    if (Date.now() - lastIpLogSync < ipLogIntervalMs) return;
    ipLogSyncBusy = true;
    lastIpLogSync = Date.now();
    void services.deploy
      .syncClientIpLog()
      .catch(() => undefined)
      .finally(() => {
        ipLogSyncBusy = false;
      });
  }, 30_000);
  ipLogTimer.unref();

  // Keep the desktop view and app journal in sync with the server-side agent
  // even when background health monitoring is disabled.
  coverAutoSyncTimer = setInterval(() => {
    if (!store || coverAutoSyncBusy) return;
    const settings = store.getSettings();
    if (!settings.serverSideCoverAuto || !store.getCascade()) return;
    if (Date.now() - lastCoverAutoSync < Math.max(15, settings.monitorIntervalSec) * 1000) return;
    coverAutoSyncBusy = true;
    lastCoverAutoSync = Date.now();
    void services.deploy
      .getCoverAutoStatus()
      .then((status) => {
        mainWindow?.webContents.send('cover-auto:updated', status);
      })
      .catch(() => undefined)
      .finally(() => {
        coverAutoSyncBusy = false;
      });
  }, 15_000);
  coverAutoSyncTimer.unref();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', () => {
  if (monitorTimer) clearInterval(monitorTimer);
  if (ipLogTimer) clearInterval(ipLogTimer);
  if (coverAutoSyncTimer) clearInterval(coverAutoSyncTimer);
  store?.close();
});
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
