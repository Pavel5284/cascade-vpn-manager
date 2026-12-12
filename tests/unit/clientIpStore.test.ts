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

describe('local client IP history', () => {
  beforeEach(() => { dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cascade-ip-log-')); });
  afterEach(() => {
    for (const store of opened.splice(0)) { try { store.close(); } catch { /* already closed */ } }
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  it('folds close sightings into one session and opens a new one after the gap', () => {
    const store = new Store();
    opened.push(store);
    const cascade = store.saveCascade('main-server', 'aux-server', DEFAULT_CASCADE_SETTINGS);
    const t0 = 1_800_000_000_000;

    store.recordClientIpSamples(cascade.id, [{ email: 'client-1', ip: '203.0.113.7', seenAt: t0 / 1000 }], t0);
    store.recordClientIpSamples(cascade.id, [{ email: 'client-1', ip: '203.0.113.7', seenAt: (t0 + 5 * 60_000) / 1000 }], t0 + 5 * 60_000);

    let sessions = store.listClientIpSessions(cascade.id, 'client-1');
    expect(sessions).toHaveLength(1);
    expect(sessions[0]).toMatchObject({ ip: '203.0.113.7', firstSeen: t0, lastSeen: t0 + 5 * 60_000 });

    store.recordClientIpSamples(cascade.id, [{ email: 'client-1', ip: '203.0.113.7', seenAt: (t0 + 60 * 60_000) / 1000 }], t0 + 60 * 60_000);

    sessions = store.listClientIpSessions(cascade.id, 'client-1');
    expect(sessions).toHaveLength(2);
    expect(sessions[0]?.lastSeen).toBe(t0 + 60 * 60_000);
  });

  it('ignores invalid addresses and keeps profiles isolated', () => {
    const store = new Store();
    opened.push(store);
    const cascade = store.saveCascade('main-server', 'aux-server', DEFAULT_CASCADE_SETTINGS);
    const now = 1_800_000_000_000;

    store.recordClientIpSamples(cascade.id, [
      { email: 'client-1', ip: 'not-an-ip', seenAt: now / 1000 },
      { email: 'client-1', ip: '198.51.100.9', seenAt: now / 1000 }
    ], now);
    expect(store.listClientIpSessions(cascade.id, 'client-1')).toHaveLength(1);

    const other = store.createProfile('Другой каскад');
    store.switchProfile(other.id);
    expect(store.listClientIpSessions(cascade.id, 'client-1')).toEqual([]);
  });

  it('removes a deleted client history', () => {
    const store = new Store();
    opened.push(store);
    const cascade = store.saveCascade('main-server', 'aux-server', DEFAULT_CASCADE_SETTINGS);
    const now = 1_800_000_000_000;

    store.recordClientIpSamples(cascade.id, [{ email: 'client-1', ip: '198.51.100.9', seenAt: now / 1000 }], now);
    store.removeClientIpSessions(cascade.id, 'client-1');
    expect(store.listClientIpSessions(cascade.id, 'client-1')).toEqual([]);
  });
});
