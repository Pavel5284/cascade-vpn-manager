import { describe, expect, it } from 'vitest';
import type { AppSettings, ServerHealthReport, SniProbeResult } from '../../src/shared/types';
import { DEFAULT_APP_SETTINGS } from '../../src/shared/types';
import { Store } from '../../src/main/services/store';
import { AutoRecoveryService } from '../../src/main/services/autoRecovery';

function healthReport(clientFlowOk: boolean): ServerHealthReport {
  return {
    servers: [],
    clientFlow: { target: 'main', kind: 'client-e2e', ok: clientFlowOk, detail: 'test' },
    ok: clientFlowOk,
    verdict: 'test',
    checkedAt: Date.now()
  };
}

function makeStore(autoCoverTarget: boolean): Store {
  return {
    getSettings: (): AppSettings => ({ ...DEFAULT_APP_SETTINGS, autoCoverTarget }),
    getCascade: () => ({
      id: 'cascade-1',
      mainServerId: 'main-1',
      auxServerId: 'aux-1',
      settings: { clientSni: 'timeweb.com', clientCoverTarget: 'blocked.example.com' }
    }),
    getServer: () => ({ id: 'main-1', role: 'main', hostKeyFingerprint: 'fingerprint' }),
    addEvent: () => undefined
  } as unknown as Store;
}

const probe = async (_serverId: string, sni: string): Promise<SniProbeResult> => ({
  ok: sni !== 'blocked.example.com' && sni !== 'timeweb.com'
}) as SniProbeResult;
const applyCoverTarget = async (target: string) => ({ previousTarget: 'blocked.example.com', target, sni: 'timeweb.com' });

describe('automatic cover target recovery', () => {
  it('does nothing when the option is disabled or the client path is healthy', async () => {
    const disabled = new AutoRecoveryService(makeStore(false), { probe, applyCoverTarget });
    expect(await disabled.recover(healthReport(false))).toBeUndefined();
    const enabled = new AutoRecoveryService(makeStore(true), { probe, applyCoverTarget });
    expect(await enabled.recover(healthReport(true))).toBeUndefined();
  });

  it('switches to the first reachable candidate without changing the client SNI', async () => {
    const applied: string[] = [];
    const service = new AutoRecoveryService(makeStore(true), {
      probe,
      applyCoverTarget: async (target) => { applied.push(target); return applyCoverTarget(target); }
    });
    const note = await service.recover(healthReport(false));
    expect(applied).toEqual(['yandex.ru']);
    expect(note).toContain('yandex.ru');
    expect(note).toContain('Клиентам обновлять конфиг не нужно');
  });
});
