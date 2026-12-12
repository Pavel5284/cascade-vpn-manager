import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

let dataDir: string;
const opened: Array<{ close(): void }> = [];

vi.mock('electron', () => ({
  app: { getPath: () => dataDir }
}));

const { Store } = await import('../../src/main/services/store');
const { BackupService } = await import('../../src/main/services/backupService');
const { DEFAULT_CASCADE_SETTINGS } = await import('../../src/shared/types');
type SecretStoreType = import('../../src/main/services/secretStore').SecretStore;

function fakeSecrets(initial: Record<string, string>) {
  const values = { ...initial };
  return {
    values,
    store: {
      exportAll: async () => ({ ...values }),
      replaceAll: async (next: Record<string, string>) => {
        for (const key of Object.keys(values)) delete values[key];
        Object.assign(values, next);
      }
    } as unknown as SecretStoreType
  };
}

describe('local encrypted backup', () => {
  beforeEach(() => { dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cascade-backup-')); });
  afterEach(() => {
    for (const store of opened.splice(0)) { try { store.close(); } catch { /* already closed */ } }
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  it('round-trips state and secrets with a passphrase and rejects a wrong one', async () => {
    const first = new Store();
    opened.push(first);
    const server = first.saveServer({
      id: crypto.randomUUID(), label: 'MAIN', role: 'main', host: '198.51.100.40',
      publicHost: 'vpn.example.com', sshPort: 22, sshUser: 'root', authRef: 'auth-main', createdAt: Date.now()
    });
    first.saveCascade(server.id, server.id, DEFAULT_CASCADE_SETTINGS);
    const secrets = fakeSecrets({ 'auth-main': 'root-password', 'cascade-deploy-x': '{"schema":1}' });
    const service = new BackupService(first, secrets.store);
    const passphrase = 'correct horse battery staple';
    const { body, createdAt } = await service.create(passphrase, '0.1.51');
    expect(createdAt).toBeGreaterThan(0);
    expect(body).toContain('cascade-vpn-manager-backup');
    expect(body).not.toContain('root-password');
    expect(body).not.toContain('198.51.100.40');
    first.close();
    opened.splice(0);

    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cascade-backup-restore-'));
    const second = new Store();
    opened.push(second);
    const restoredSecrets = fakeSecrets({ stale: 'old-secret' });
    const restoreService = new BackupService(second, restoredSecrets.store);
    await expect(restoreService.restore(body, '')).rejects.toThrow(/зашифрована/);
    await expect(restoreService.restore(body, 'wrong passphrase')).rejects.toThrow(/расшифровать/);
    const summary = await restoreService.restore(body, passphrase);
    expect(summary.servers).toBe(1);
    expect(summary.cascades).toBe(1);
    expect(second.listServers()[0]?.publicHost).toBe('vpn.example.com');
    expect(restoredSecrets.values['auth-main']).toBe('root-password');
    expect(restoredSecrets.values.stale).toBeUndefined();
  });

  it('supports an explicitly unencrypted backup and restores it without a passphrase', async () => {
    const first = new Store();
    opened.push(first);
    const server = first.saveServer({
      id: crypto.randomUUID(), label: 'MAIN', role: 'main', host: '198.51.100.41',
      sshPort: 22, sshUser: 'root', authRef: 'auth-plain', createdAt: Date.now()
    });
    first.saveCascade(server.id, server.id, DEFAULT_CASCADE_SETTINGS);
    const secrets = fakeSecrets({ 'auth-plain': 'plain-password' });
    const service = new BackupService(first, secrets.store);
    const { body, encrypted } = await service.create(null, '0.1.51');
    expect(encrypted).toBe(false);
    expect(body).toContain('cascade-vpn-manager-backup-plain');
    expect(body).toContain('plain-password');
    expect(body).toContain('198.51.100.41');
    first.close();
    opened.splice(0);

    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cascade-backup-plain-'));
    const second = new Store();
    opened.push(second);
    const restoredSecrets = fakeSecrets({});
    const restoreService = new BackupService(second, restoredSecrets.store);
    const summary = await restoreService.restore(body, '');
    expect(summary.servers).toBe(1);
    expect(restoredSecrets.values['auth-plain']).toBe('plain-password');
  });
});
