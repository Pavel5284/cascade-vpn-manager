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
const { DEFAULT_CASCADE_SETTINGS } = await import('../../src/shared/types');

function server(profileId: string, host: string) {
  return {
    id: crypto.randomUUID(), label: host, role: 'main', host, ssh_port: 22, ssh_user: 'root',
    auth_ref: `auth-${host}`, status: 'new', created_at: Date.now(), profile_id: profileId
  };
}

function cascade(profileId: string, mainServerId: string) {
  return {
    id: crypto.randomUUID(), name: 'Каскад', main_server_id: mainServerId, aux_server_id: mainServerId,
    settings_json: JSON.stringify(DEFAULT_CASCADE_SETTINGS), status: 'draft', created_at: Date.now(), profile_id: profileId
  };
}

describe('profile isolation', () => {
  beforeEach(() => { dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cascade-profiles-')); });
  afterEach(() => {
    for (const store of opened.splice(0)) { try { store.close(); } catch { /* already closed */ } }
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  it('creates a default profile and isolates servers and cascades', () => {
    const store = new Store();
    opened.push(store);
    expect(store.listProfiles()).toHaveLength(1);
    expect(store.getActiveProfile()?.name).toBe('Основной каскад');
    expect(store.getCascade()).toBeNull();

    const created = store.createProfile('Второй каскад');
    const second = store.switchProfile(created.id)!;
    expect(store.getActiveProfile()?.id).toBe(second.id);
    expect(store.listServers()).toEqual([]);

    const saved = store.saveServer({
      id: crypto.randomUUID(), label: 'MAIN 2', role: 'main', host: '198.51.100.2', sshPort: 22,
      sshUser: 'root', authRef: 'ref-2', createdAt: Date.now()
    });
    const savedCascade = store.saveCascade(saved.id, saved.id, DEFAULT_CASCADE_SETTINGS);
    expect(store.getCascade()?.id).toBe(savedCascade.id);

    const firstProfile = store.listProfiles().find((profile) => profile.id !== second.id)!;
    store.switchProfile(firstProfile.id);
    expect(store.listServers()).toEqual([]);
    expect(store.getCascade()).toBeNull();
    expect(store.getServer(saved.id)).toBeUndefined();

    store.switchProfile(second.id);
    expect(store.getServer(saved.id)?.host).toBe('198.51.100.2');
    expect(store.getCascade()?.id).toBe(savedCascade.id);
    store.close();
  });

  it('merges imported profiles without deleting local cascades', () => {
    const store = new Store();
    opened.push(store);
    const localProfile = store.getActiveProfile()!;
    const localServer = store.saveServer({
      id: crypto.randomUUID(), label: 'MAIN локальный', role: 'main', host: '198.51.100.10', sshPort: 22,
      sshUser: 'root', authRef: 'ref-local', createdAt: Date.now()
    });
    store.saveCascade(localServer.id, localServer.id, DEFAULT_CASCADE_SETTINGS);

    const remoteProfileId = crypto.randomUUID();
    const remoteServer = server(remoteProfileId, '198.51.100.20');
    const remoteCascade = cascade(remoteProfileId, remoteServer.id);
    const result = store.importState({
      profiles: [{ id: remoteProfileId, name: 'Удалённый каскад', created_at: Date.now(), is_active: 1 }],
      servers: [remoteServer],
      cascades: [remoteCascade]
    }, 'merge');

    expect(result.activeProfileId).toBe(remoteProfileId);
    expect(store.listProfiles().map((profile) => profile.id)).toEqual(expect.arrayContaining([localProfile.id, remoteProfileId]));
    expect(store.getActiveProfile()?.id).toBe(remoteProfileId);
    expect(store.getCascade()?.id).toBe(remoteCascade.id);
    expect(store.exportState().servers).toHaveLength(2);

    store.switchProfile(localProfile.id);
    expect(store.getCascade()?.mainServerId).toBe(localServer.id);
    store.close();
  });

  it('stores and clears the public domain used by client configs', () => {
    const store = new Store();
    opened.push(store);
    const saved = store.saveServer({
      id: crypto.randomUUID(), label: 'MAIN', role: 'main', host: '198.51.100.30',
      publicHost: 'vpn.example.com', sshPort: 22, sshUser: 'root', authRef: 'ref-domain', createdAt: Date.now()
    });
    expect(store.getServer(saved.id)?.publicHost).toBe('vpn.example.com');
    store.setServerPublicHost(saved.id, null);
    expect(store.getServer(saved.id)?.publicHost).toBeUndefined();
    store.setServerPublicHost(saved.id, 'edge.example.com');
    expect(store.getServer(saved.id)?.publicHost).toBe('edge.example.com');
    store.close();
  });

  it('exports profile ownership in the portable state', () => {
    const store = new Store();
    opened.push(store);
    const exported = store.exportState();
    expect(exported.profiles).toHaveLength(1);
    expect(Object.keys(exported.profiles[0] as Record<string, unknown>)).toEqual(expect.arrayContaining(['id', 'name', 'is_active']));
    store.close();
  });
});
