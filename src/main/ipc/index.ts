import { ipcMain, type IpcMainInvokeEvent, app, dialog } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import QRCode from 'qrcode';
import {
  serverDraftSchema,
  serverIdSchema,
  trustHostKeySchema,
  serverPublicHostSchema,
  settingsSchema,
  cascadeSettingsSchema,
  pingSchema,
  clientLinkSchema,
  sniProbeSchema,
  sniHostnameSchema,
  sniApplySchema,
  coverTargetApplySchema,
  profileNameSchema,
  profileIdSchema,
  profileRenameSchema,
  stateRestoreSchema,
} from '@shared/schemas';
import { Store } from '../services/store';
import { SecretStore } from '../services/secretStore';
import { SshService } from '../services/sshService';
import { ServerService } from '../services/serverService';
import { DeployService } from '../services/deployService';
import { StateSyncService } from '../services/stateSyncService';
import { ProfileService } from '../services/profileService';
import { MonitorService } from '../services/monitor';
import { AutoRecoveryService } from '../services/autoRecovery';
import { BackupService } from '../services/backupService';
import { SniScannerService } from '../services/sniScanner';
import { buildMainRouting, explainDomain } from '../builders/mainRouting';
import { buildVlessShareLink } from '../builders/shareLink';

export function registerIpc(
  getMainWindow: () => Electron.BrowserWindow | null,
  store: Store,
  secrets: SecretStore,
  ssh: SshService,
): { monitor: MonitorService; autoRecovery: AutoRecoveryService; deploy: DeployService } {
  const servers = new ServerService(store, secrets, ssh);
  const sniScanner = new SniScannerService();
  const deploy = new DeployService(
    store,
    ssh,
    secrets,
    (progress) => getMainWindow()?.webContents.send('deploy:progress', progress),
    sniScanner,
  );
  const monitor = new MonitorService(store, ssh, secrets, () => deploy.listPanelClients());
  const backup = new BackupService(store, secrets);
  const autoRecovery = new AutoRecoveryService(store, {
    probe: (serverId, sni) => deploy.probeSni(serverId, sni),
    applyCoverTarget: (target) => deploy.applyClientCoverTarget(target),
    applyAuxSni: (sni) => deploy.applySni('aux', sni),
    replaceAux: (standbyId) => deploy.replaceAuxServer(standbyId),
  });
  const profiles = new ProfileService(store, secrets);
  const stateSync = new StateSyncService(store, secrets, ssh, profiles);
  const guard = (event: IpcMainInvokeEvent) => {
    if (event.sender !== getMainWindow()?.webContents) throw new Error('Недоверенный IPC-отправитель.');
    const frameUrl = event.senderFrame?.url ?? '';
    const allowed = app.isPackaged
      ? frameUrl.startsWith('file://')
      : /^https?:\/\/(localhost|127\.0\.0\.1):\d+\//.test(frameUrl);
    if (!allowed) throw new Error('IPC-вызов из неизвестного origin заблокирован.');
  };
  const handle = (channel: string, callback: (event: IpcMainInvokeEvent, ...args: unknown[]) => unknown) => {
    ipcMain.handle(channel, (event, ...args) => {
      guard(event);
      return callback(event, ...args);
    });
  };

  const eligibleStandbySignature = () => store.listServers()
    .filter((server) => server.role === 'aux-standby' && Boolean(server.hostKeyFingerprint))
    .map((server) => [server.id, server.host, server.sshPort, server.sshUser, server.hostKeyFingerprint].join('\u0000'))
    .sort()
    .join('\n');

  handle('app:version', () => app.getVersion());
  handle('app:getSettings', () => store.getSettings());
  handle('app:saveSettings', async (_event, raw) => {
    const value = settingsSchema.parse(raw);
    const previous = store.getSettings();
    const failoverChanged = Boolean(previous.autoFailoverAux) !== Boolean(value.autoFailoverAux);
    const intervalChanged = previous.monitorIntervalSec !== value.monitorIntervalSec;
    store.saveSettings(value);
    if ((failoverChanged || intervalChanged) && value.serverSideCoverAuto) {
      await deploy.syncCoverAutoAgent();
    }
  });
  handle('app:cryptoAvailable', () => secrets.isPersistentEncryptionAvailable());
  handle('state:saveToMain', async () => stateSync.saveToMain());
  handle('state:inspectOnMain', async () => stateSync.inspectOnMain());
  handle('state:restoreFromMain', async (_event, raw) =>
    stateSync.restoreFromMain(stateRestoreSchema.parse(raw ?? {})),
  );

  handle('profiles:list', () => profiles.list());
  handle('profiles:current', () => profiles.current());
  handle('profiles:create', (_event, raw) => profiles.create(profileNameSchema.parse(raw)));
  handle('profiles:switch', (_event, raw) => profiles.switch(profileIdSchema.parse(raw).id));
  handle('profiles:rename', (_event, raw) => {
    const value = profileRenameSchema.parse(raw);
    profiles.rename(value.id, value.name);
  });
  handle('profiles:remove', (_event, raw) => profiles.remove(profileIdSchema.parse(raw).id));

  handle('servers:list', async () => {
    const list = servers.list();
    const connected = new Set(await deploy.connectedParallelMainIds().catch(() => [] as string[]));
    return list.map((server) => (
      server.role === 'main-parallel'
        ? { ...server, parallelConnected: connected.has(server.id) }
        : server
    ));
  });
  handle('servers:save', async (_event, raw) => {
    const standbyBefore = eligibleStandbySignature();
    const record = await servers.save(serverDraftSchema.parse(raw));
    const cascade = store.getCascade();
    if (cascade?.mainServerId === record.id) await deploy.syncClientShareAddress(record.publicHost);
    else if (record.role === 'main-parallel') await deploy.syncClientShareAddress(record.publicHost, record.id);
    if (eligibleStandbySignature() !== standbyBefore && store.getSettings().serverSideCoverAuto) {
      await deploy.syncCoverAutoAgent();
    }
    return record;
  });
  handle('servers:remove', async (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    const standbyBefore = eligibleStandbySignature();
    const cascade = store.getCascade();
    const server = store.getServer(id);
    if (cascade && server && server.role === 'main-parallel') {
      await deploy.detachParallelMain(id);
    }
    if (
      cascade &&
      server &&
      server.hostKeyFingerprint &&
      (cascade.auxServerId === id || server.role === 'aux' || server.role === 'aux-standby')
    ) {
      await deploy.cleanupCoverAutoAuxOnServer(id);
    }
    servers.remove(id);
    if (eligibleStandbySignature() !== standbyBefore && store.getSettings().serverSideCoverAuto) {
      await deploy.syncCoverAutoAgent();
    }
  });
  handle('servers:inspectHost', (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    return servers.inspectHost(id);
  });
  handle('servers:trustHostKey', async (_event, raw) => {
    const value = trustHostKeySchema.parse(raw);
    const standbyBefore = eligibleStandbySignature();
    servers.trustHostKey(value.id, value.fingerprint);
    if (eligibleStandbySignature() !== standbyBefore && store.getSettings().serverSideCoverAuto) {
      await deploy.syncCoverAutoAgent();
    }
  });
  handle('servers:test', async (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    return servers.test(id);
  });
  handle('servers:preflight', async (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    return servers.preflight(id);
  });
  handle('servers:ensureSwap', async (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    return servers.ensureSwap(id);
  });
  handle('servers:resetCircuitBreaker', (_event, raw) => {
    const { id } = serverIdSchema.parse(raw);
    servers.resetCircuitBreaker(id);
  });
  handle('servers:setPublicHost', async (_event, raw) => {
    const value = serverPublicHostSchema.parse(raw);
    const record = servers.setPublicHost(value.id, value.publicHost);
    const cascade = store.getCascade();
    if (cascade?.mainServerId === record.id) await deploy.syncClientShareAddress(record.publicHost);
    else if (record.role === 'main-parallel') await deploy.syncClientShareAddress(record.publicHost, record.id);
    return record;
  });

  handle('deploy:harden', async (_event, raw) => {
    if (!Array.isArray(raw) || raw.length < 1 || raw.length > 2 || raw.some((id) => typeof id !== 'string'))
      throw new Error('Некорректный список серверов.');
    return deploy.harden(raw as string[]);
  });
  handle('deploy:preview', () => deploy.getHardeningPreview());
  handle('deploy:inspect', async () => deploy.inspect());
  handle('deploy:aux', async () => deploy.deployAuxOnly());
  handle('deploy:auxInfo', async () => deploy.getAuxDeployState());
  handle('deploy:main', async () => deploy.deployMainOnly());
  handle('deploy:mainInfo', async () => deploy.getMainDeployState());
  handle('deploy:stage3', async () => deploy.deployStage3());
  handle('deploy:stage3Info', async () => deploy.getStage3DeployState());
  handle('deploy:info', async () => deploy.getDeployInfo());
  handle('deploy:probeSni', async (_event, raw) => {
    const value = sniProbeSchema.parse(raw);
    return deploy.probeSni(value.serverId, value.sni);
  });
  handle('deploy:probeSniBatch', async (_event, raw) => {
    const value = z
      .object({ serverId: z.string().uuid(), domains: z.array(sniHostnameSchema).min(1).max(64) })
      .parse(raw);
    return deploy.probeSniBatch(value.serverId, value.domains, (done, total, domain, ok) => {
      getMainWindow()?.webContents.send('probe:progress', {
        serverId: value.serverId,
        done,
        total,
        domain,
        ok,
      });
    });
  });
  handle('deploy:applySni', async (_event, raw) => {
    const value = sniApplySchema.parse(raw);
    return deploy.applySni(value.target, value.sni);
  });
  handle('deploy:applyCoverTarget', async (_event, raw) => {
    const value = coverTargetApplySchema.parse(raw);
    const result = await deploy.applyClientCoverTarget(value.target);
    await deploy.appendCoverAutoEvent({
      ts: Date.now(),
      action: 'switch',
      from: result.previousTarget,
      to: result.target,
      ok: null,
      reason: 'ручная замена cover target из приложения',
      scope: 'main'
    });
    return result;
  });
  handle('deploy:saveCoverPool', async (_event, raw) => {
    const value = z.object({ candidates: z.array(sniHostnameSchema).max(64).optional() }).parse(raw ?? {});
    return deploy.persistCoverPool(value.candidates ?? []);
  });
  handle('deploy:coverAutoInstall', async (_event, raw) => {
    const value = z.object({
      intervalSec: z.number().int().min(15).max(600),
      autoFailoverAux: z.boolean().optional()
    }).parse(raw);
    return deploy.installCoverAutoAgent(value.intervalSec, undefined, undefined, value.autoFailoverAux);
  });
  handle('deploy:coverAutoUninstall', async () => deploy.uninstallCoverAutoAgent());
  handle('deploy:coverAutoStatus', async () => deploy.getCoverAutoStatus());
  handle('deploy:coverAutoTestSwitch', async () => {
    const paused = await deploy.pauseCoverAutoAgent();
    try {
      const result = await deploy.testCoverTargetSwitch();
      const all = store.listServers();
      const main = all.find((server) => server.role === 'main');
      const aux = all.find((server) => server.role === 'aux');
      const e2e = main && aux ? await monitor.clientChainFlow(main, aux) : null;
      await deploy.appendCoverAutoEvent({
        ts: Date.now(),
        action: 'switch',
        from: result.previousTarget,
        to: result.target,
        ok: null,
        reason: 'ручная тестовая замена из приложения',
        scope: 'main'
      });
      if (e2e)
        await deploy.appendCoverAutoEvent({
          ts: Date.now(),
          action: 'result',
          from: result.previousTarget,
          to: result.target,
          ok: e2e.ok,
          reason: e2e.detail,
          scope: 'main'
        });
      return { ...result, e2e };
    } finally {
      if (paused) await deploy.resumeCoverAutoAgent();
    }
  });
  handle('deploy:replaceMain', async (_event, raw) => {
    const value = z
      .object({ newMainId: z.string().uuid(), runHardening: z.boolean().default(true) })
      .parse(raw);
    return deploy.replaceMainServer(value.newMainId, value.runHardening);
  });
  handle('deploy:parallelMain', async (_event, raw) => {
    const value = z
      .object({ serverId: z.string().uuid(), runHardening: z.boolean().default(true) })
      .parse(raw);
    return deploy.deployParallelMain(value.serverId, value.runHardening);
  });
  handle('deploy:syncParallelMainClients', async (_event, raw) => {
    const value = z.object({ serverId: z.string().uuid() }).parse(raw);
    return deploy.syncParallelMainClients(value.serverId);
  });
  handle('deploy:parallelMainInfo', async (_event, raw) => {
    const value = z.object({ serverId: z.string().uuid() }).parse(raw);
    return deploy.getParallelMainDeployInfo(value.serverId);
  });
  handle('deploy:precheckAux', async (_event, raw) => {
    const value = z.object({ newAuxId: z.string().uuid() }).parse(raw);
    return deploy.precheckAuxReplacement(value.newAuxId);
  });
  handle('deploy:replaceAux', async (_event, raw) => {
    const value = z.object({ newAuxId: z.string().uuid() }).parse(raw);
    return deploy.replaceAuxServer(value.newAuxId);
  });
  handle('deploy:coverAutoRollback', async () => {
    const paused = await deploy.pauseCoverAutoAgent();
    try {
      const result = await deploy.rollbackCoverTarget();
      const all = store.listServers();
      const main = all.find((server) => server.role === 'main');
      const aux = all.find((server) => server.role === 'aux');
      const e2e = main && aux ? await monitor.clientChainFlow(main, aux) : null;
      await deploy.appendCoverAutoEvent({
        ts: Date.now(),
        action: 'rollback',
        from: result.previousTarget,
        to: result.target,
        ok: e2e ? e2e.ok : null,
        reason: e2e ? e2e.detail : 'ручной откат из приложения',
        scope: 'main'
      });
      return { ...result, e2e };
    } finally {
      if (paused) await deploy.resumeCoverAutoAgent();
    }
  });
  handle('deploy:exposePanel', async (_event, raw) => {
    const value = z.object({ mainId: z.string().uuid().optional() }).parse(raw ?? {});
    return deploy.exposeMainPanel(value.mainId);
  });

  handle('monitor:tcp', async (_event, host, port) => {
    const args = pingSchema.parse({ host, port });
    if (!args.port) throw new Error('TCP-порт обязателен.');
    const result = await monitor.tcp(args.host, args.port);
    return { ok: result.ok, rttMs: result.rttMs, message: result.detail };
  });
  handle('monitor:pingNow', async () => {
    const all = store.listServers();
    const cascade = store.getCascade();
    const main = all.find((s) => s.id === cascade?.mainServerId) ?? all.find((s) => s.role === 'main');
    const aux = all.find((s) => s.role === 'aux');
    const extraMains = all.filter((s) => s.role === 'main-parallel' && s.status !== 'retired');
    return monitor.pingNow(main, aux, extraMains);
  });
  handle('monitor:serverMetrics', async () => monitor.serverMetricsBatch());
  handle('monitor:linkSpeed', async () => monitor.linkThroughput());
  handle('monitor:vpnAvailability', () => store.listVpnAvailability());
  handle('monitor:serverHealth', async () => {
    const report = await monitor.serverHealth();
    try {
      const note = await autoRecovery.recover(report);
      if (note) return { ...report, recoveryNote: note };
    } catch (error) {
      return {
        ...report,
        recoveryNote: `Авто-восстановление не выполнено: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    return report;
  });

  handle('cascades:get', () => store.getCascade());
  handle('cascades:save', async (_event, raw, mainId, auxId) => {
    const settings = cascadeSettingsSchema.parse(raw);
    if (typeof mainId !== 'string' || typeof auxId !== 'string' || mainId === auxId)
      throw new Error('Выберите разные MAIN и AUX.');
    const main = store.getServer(mainId);
    const aux = store.getServer(auxId);
    if (!main || !aux || main.role !== 'main' || aux.role !== 'aux')
      throw new Error('Роли серверов не соответствуют выбранному каскаду.');
    const saved = store.saveCascade(mainId, auxId, settings);
    await deploy.saveCoverPoolOnMain().catch(() => undefined);
    return saved;
  });

  handle('routing:build', (_event, raw) => {
    const settings = cascadeSettingsSchema.parse(raw);
    const value = buildMainRouting(settings);
    return { rules: value.rules as unknown[], json: JSON.stringify(value, null, 2) };
  });
  handle('routing:explain', (_event, domain, raw) => {
    if (typeof domain !== 'string' || domain.length > 253) throw new Error('Некорректный домен.');
    return explainDomain(domain, cascadeSettingsSchema.parse(raw));
  });

  handle('clients:makeLink', (_event, raw) => {
    const data = clientLinkSchema.parse(raw);
    return buildVlessShareLink(data);
  });
  handle('clients:makeQr', async (_event, value) => {
    if (typeof value !== 'string' || value.length > 4096) throw new Error('Некорректная ссылка клиента.');
    return QRCode.toDataURL(value, {
      errorCorrectionLevel: 'M',
      margin: 1,
      width: 320,
      color: { dark: '#e8edf5', light: '#111722' },
    });
  });
  handle('clients:listPanel', async () => {
    await deploy.syncClientShareAddress().catch(() => undefined);
    return deploy.listPanelClients();
  });
  handle('clients:getPanel', async (_event, email) => {
    if (typeof email !== 'string' || !email.trim()) throw new Error('Некорректный email клиента.');
    await deploy.syncClientShareAddress().catch(() => undefined);
    return deploy.getPanelClient(email.trim());
  });
  handle('clients:getPanelStats', async (_event, email) => {
    if (typeof email !== 'string' || !email.trim()) throw new Error('Некорректный email клиента.');
    return deploy.getPanelClientStats(email.trim());
  });
  handle('clients:addPanel', async (_event, raw) => {
    const value = z
      .object({
        email: z.string().trim().min(1).max(255),
        flow: z.enum(['xtls-rprx-vision', '']).default('xtls-rprx-vision'),
      })
      .parse(raw);
    return deploy.addPanelClient(value.email, value.flow);
  });
  handle('clients:updatePanel', async (_event, raw) => {
    const value = z
      .object({
        email: z.string().trim().min(1).max(255),
        patch: z
          .object({
            flow: z.enum(['xtls-rprx-vision', '']).optional(),
            enable: z.boolean().optional(),
            expiryTime: z.number().int().min(0).optional(),
            totalGB: z.number().int().min(0).optional(),
          })
          .refine((patch) => Object.keys(patch).length > 0, 'Не передано ни одного поля'),
      })
      .parse(raw);
    return deploy.updatePanelClient(value.email, value.patch);
  });
  handle('clients:deletePanel', async (_event, email) => {
    if (typeof email !== 'string' || !email.trim()) throw new Error('Некорректный email клиента.');
    return deploy.deletePanelClient(email.trim());
  });

  const backupRequestSchema = z.object({ passphrase: z.string().max(1024).optional() });
  handle('backup:export', async (_event, raw) => {
    const { passphrase: rawPassphrase } = backupRequestSchema.parse(raw);
    const passphrase = rawPassphrase?.trim() ? rawPassphrase : null;
    if (passphrase && passphrase.length < 8)
      throw new Error('Парольная фраза должна быть не короче 8 символов или пустой для копии без пароля.');
    const { body, createdAt, encrypted } = await backup.create(passphrase, app.getVersion());
    const stamp = new Date(createdAt).toISOString().slice(0, 19).replace(/[:T]/g, '-');
    const fileName = `cascade-backup-${encrypted ? '' : 'plain-'}${stamp}.cascade-backup.json`;
    const options = {
      title: 'Сохранить зашифрованную резервную копию',
      defaultPath: path.join(app.getPath('documents'), fileName),
      filters: [{ name: 'Cascade VPN Manager backup', extensions: ['json'] }],
    };
    const win = getMainWindow();
    const result = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options);
    if (result.canceled || !result.filePath) return { canceled: true };
    const filePath = /\.json$/i.test(result.filePath) ? result.filePath : `${result.filePath}.json`;
    fs.writeFileSync(filePath, body, { mode: 0o600 });
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      /* Windows ACLs are managed by the OS. */
    }
    store.addEvent(
      encrypted ? 'success' : 'warning',
      'Экспорт резервной копии',
      `${encrypted ? 'Зашифрованная копия' : 'Копия без пароля (секреты в открытом виде)'} сохранена: ${filePath}`,
    );
    return { canceled: false, path: filePath, createdAt, encrypted };
  });
  handle('backup:import', async (_event, raw) => {
    const { passphrase: rawPassphrase } = backupRequestSchema.parse(raw);
    const passphrase = rawPassphrase?.trim() ? rawPassphrase : null;
    const options = {
      title: 'Выберите зашифрованную резервную копию',
      properties: ['openFile' as const],
      filters: [{ name: 'Cascade VPN Manager backup', extensions: ['json'] }],
    };
    const win = getMainWindow();
    const result = win ? await dialog.showOpenDialog(win, options) : await dialog.showOpenDialog(options);
    if (result.canceled || !result.filePaths[0]) return { canceled: true };
    const filePath = result.filePaths[0];
    const stat = fs.statSync(filePath);
    if (stat.size > 20 * 1024 * 1024) throw new Error('Файл резервной копии слишком большой (более 20 МБ).');
    const body = fs.readFileSync(filePath, 'utf8');
    const summary = await backup.restore(body, passphrase);
    return { canceled: false, ...summary };
  });

  handle('scan:neighbors', async (_event, raw) => {
    const { cidr } = z.object({ cidr: z.string().trim().min(1).max(64) }).parse(raw);
    return sniScanner.scan(cidr, (progress) => getMainWindow()?.webContents.send('scan:progress', progress));
  });
  handle('scan:cancel', () => sniScanner.cancel());

  handle('events:list', () => store.listEvents());
  handle('events:clear', () => store.clearEvents());

  return { monitor, autoRecovery, deploy };
}
