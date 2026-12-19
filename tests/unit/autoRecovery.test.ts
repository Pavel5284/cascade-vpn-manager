import { describe, expect, it } from 'vitest';
import type {
  AppSettings,
  AuxDeployState,
  CascadeRecord,
  CascadeSettings,
  ServerHealthReport,
  ServerMetrics,
  ServerRecord,
  SniProbeResult,
  Stage3DeployState,
} from '@shared/types';
import { DEFAULT_APP_SETTINGS } from '@shared/types';
import { Store } from '@main/services/store';
import { AutoRecoveryService } from '@main/services/autoRecovery';

interface RecordedEvent {
  level: string;
  title: string;
  message: string;
}

function healthReport(clientFlowOk: boolean, servers: ServerMetrics[] = []): ServerHealthReport {
  return {
    servers,
    clientFlow: { target: 'main', kind: 'client-e2e', ok: clientFlowOk, detail: 'test' },
    ok: clientFlowOk,
    verdict: 'test',
    checkedAt: Date.now()
  };
}

const mainServer: ServerRecord = {
  id: 'main-1',
  label: 'MAIN',
  role: 'main',
  host: '45.90.34.51',
  sshPort: 22,
  sshUser: 'root',
  hostKeyFingerprint: 'fp-main',
  status: 'ready',
  createdAt: 1,
  hasPassword: true,
};

const auxServer: ServerRecord = {
  id: 'aux-1',
  label: 'AUX',
  role: 'aux',
  host: '170.168.107.87',
  sshPort: 22,
  sshUser: 'root',
  hostKeyFingerprint: 'fp-aux',
  status: 'ready',
  createdAt: 2,
  hasPassword: true,
};

function standbyServer(overrides: Partial<ServerRecord> = {}): ServerRecord {
  return {
    id: 'standby-1',
    label: 'Standby',
    role: 'aux-standby',
    host: '203.0.113.50',
    sshPort: 22,
    sshUser: 'root',
    hostKeyFingerprint: 'fp-standby',
    status: 'ready',
    createdAt: 3,
    hasPassword: true,
    ...overrides,
  };
}

interface StoreOptions {
  autoCoverTarget?: boolean;
  autoFailoverAux?: boolean;
  settings?: Partial<CascadeSettings>;
  cascadeStatus?: CascadeRecord['status'];
  servers?: ServerRecord[];
}

function makeStore(options: StoreOptions = {}, events: RecordedEvent[] = []): Store {
  const {
    autoCoverTarget = true,
    autoFailoverAux = false,
    settings = {},
    cascadeStatus = 'ready',
    servers = [mainServer, auxServer],
  } = options;
  const byId = new Map(servers.map((server) => [server.id, server]));
  return {
    getSettings: (): AppSettings => ({ ...DEFAULT_APP_SETTINGS, autoCoverTarget, autoFailoverAux }),
    getCascade: () => ({
      id: 'cascade-1',
      name: 'Test',
      mainServerId: 'main-1',
      auxServerId: 'aux-1',
      status: cascadeStatus,
      createdAt: 1,
      settings: {
        clientSni: 'timeweb.com',
        clientCoverTarget: 'blocked.example.com',
        auxSni: 'blocked-aux.example.com',
        ...settings,
      },
    }),
    listServers: () => servers.map((server) => ({ ...server })),
    getServer: (id: string) => {
      const server = byId.get(id);
      return server ? { ...server } : undefined;
    },
    addEvent: (level: string, title: string, message: string) => {
      events.push({ level, title, message });
    },
  } as unknown as Store;
}

const probe = async (_serverId: string, sni: string): Promise<SniProbeResult> => ({
  ok: sni !== 'blocked.example.com' && sni !== 'timeweb.com'
}) as SniProbeResult;
const applyCoverTarget = async (target: string) => ({ previousTarget: 'blocked.example.com', target, sni: 'timeweb.com' });
const applyAuxSni = async (_sni: string): Promise<CascadeRecord> => { throw new Error('unexpected AUX SNI change'); };
const replaceAux = async (_standbyId: string): Promise<{ aux: AuxDeployState; stage3: Stage3DeployState }> => {
  throw new Error('unexpected AUX failover');
};

function readyDeployResult(host = '203.0.113.50'): { aux: AuxDeployState; stage3: Stage3DeployState } {
  return {
    aux: {
      status: 'ready',
      version: 'v26.11.9',
      host,
      port: 443,
      sni: 'timeweb.com',
      startedAt: 1,
      finishedAt: 2,
      message: 'AUX готов',
    },
    stage3: {
      status: 'ready',
      host: '45.90.34.51',
      auxHost: host,
      clientPort: 443,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 готов',
    },
  };
}

describe('automatic cover target recovery', () => {
  it('does nothing when the option is disabled or the client path is healthy', async () => {
    const deps = { probe, applyCoverTarget, applyAuxSni, replaceAux };
    const disabled = new AutoRecoveryService(makeStore({ autoCoverTarget: false }), deps);
    expect(await disabled.recover(healthReport(false))).toBeUndefined();
    const enabled = new AutoRecoveryService(makeStore({ autoCoverTarget: true }), deps);
    expect(await enabled.recover(healthReport(true))).toBeUndefined();
  });

  it('switches to the first reachable candidate without changing the client SNI', async () => {
    const applied: string[] = [];
    const service = new AutoRecoveryService(makeStore(), {
      probe,
      applyCoverTarget: async (target) => { applied.push(target); return applyCoverTarget(target); },
      applyAuxSni,
      replaceAux,
    });
    const note = await service.recover(healthReport(false));
    expect(applied).toEqual(['yandex.ru']);
    expect(note).toContain('yandex.ru');
    expect(note).toContain('Клиентам обновлять конфиг не нужно');
  });

  it('switches AUX SNI from AUX when MAIN target is reachable but the MAIN -> AUX leg fails', async () => {
    const applied: string[] = [];
    const service = new AutoRecoveryService(makeStore({
      settings: {
        clientCoverTarget: 'working.example.com',
        auxSni: 'blocked-aux.example.com',
      },
    }), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1'
          ? sni === 'working.example.com'
          : sni !== 'blocked-aux.example.com' && sni !== 'timeweb.com'
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async (sni) => { applied.push(sni); return {} as CascadeRecord; },
      replaceAux,
    });
    const note = await service.recover(healthReport(false));
    expect(applied).toEqual(['yandex.ru']);
    expect(note).toContain('SNI AUX');
    expect(note).toContain('yandex.ru');
    expect(note).toContain('Клиентам обновлять конфиг не нужно');
  });

  it('does nothing when both MAIN target and AUX SNI are reachable', async () => {
    let applied = false;
    const service = new AutoRecoveryService(makeStore({
      settings: {
        clientCoverTarget: 'working.example.com',
        auxSni: 'working-aux.example.com',
      },
    }), {
      probe: async () => ({ ok: true }) as SniProbeResult,
      applyCoverTarget: async () => { applied = true; return applyCoverTarget('yandex.ru'); },
      applyAuxSni: async () => { applied = true; return {} as CascadeRecord; },
      replaceAux: async () => { applied = true; return readyDeployResult(); },
    });
    expect(await service.recover(healthReport(false))).toBeUndefined();
    expect(applied).toBe(false);
  });
});

describe('automatic AUX failover', () => {
  const workingMainSettings = {
    clientCoverTarget: 'working.example.com',
    auxSni: 'blocked-aux.example.com',
  };

  it('replaces the active AUX with a confirmed standby after all SNI candidates fail', async () => {
    const events: RecordedEvent[] = [];
    const replaced: string[] = [];
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer()],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async (standbyId) => {
        replaced.push(standbyId);
        return readyDeployResult();
      },
    });

    const note = await service.recover(healthReport(false));

    expect(replaced).toEqual(['standby-1']);
    expect(note).toContain('резервный AUX 203.0.113.50');
    expect(note).toContain('Клиентские ключи и ссылки не изменены');
    expect(events.some((event) =>
      event.level === 'success' &&
      event.title === 'Авто-восстановление каскада' &&
      event.message.includes('резервный AUX 203.0.113.50')
    )).toBe(true);
  });

  it('skips SNI probing and fails over when the active AUX is unreachable over SSH', async () => {
    const replaced: string[] = [];
    const probed: string[] = [];
    const auxDown: ServerMetrics = {
      serverId: 'aux-1',
      host: auxServer.host,
      role: 'aux',
      ok: false,
      error: 'SSH timeout',
      checkedAt: Date.now(),
    };
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer()],
    }), {
      probe: async (serverId, sni) => {
        probed.push(`${serverId}:${sni}`);
        return { ok: serverId === 'main-1' && sni === 'working.example.com' } as SniProbeResult;
      },
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async (standbyId) => {
        replaced.push(standbyId);
        return readyDeployResult();
      },
    });

    const note = await service.recover(healthReport(false, [auxDown]));

    expect(probed).toEqual(['main-1:working.example.com']);
    expect(replaced).toEqual(['standby-1']);
    expect(note).toContain('резервный AUX 203.0.113.50');
  });

  it('does not fail over when the automatic failover option is disabled', async () => {
    const events: RecordedEvent[] = [];
    let replaced = false;
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: false,
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer()],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async () => { replaced = true; return readyDeployResult(); },
    });

    const note = await service.recover(healthReport(false));

    expect(replaced).toBe(false);
    expect(note).toContain('Авто-подбор SNI AUX');
    expect(events.some((event) => event.level === 'warning')).toBe(true);
  });

  it('requires a standby server with a confirmed SSH host key', async () => {
    const events: RecordedEvent[] = [];
    let replaced = false;
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer({ hostKeyFingerprint: undefined })],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async () => { replaced = true; return readyDeployResult(); },
    });

    const note = await service.recover(healthReport(false));

    expect(replaced).toBe(false);
    expect(note).toContain('Резервный AUX');
    expect(note).toContain('host key');
    expect(events.some((event) => event.level === 'warning' && event.message.includes('Резервный AUX'))).toBe(true);
  });

  it('defers failover while the cascade is not ready', async () => {
    const events: RecordedEvent[] = [];
    let replaced = false;
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      cascadeStatus: 'incomplete',
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer()],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async () => { replaced = true; return readyDeployResult(); },
    });

    const note = await service.recover(healthReport(false));

    expect(replaced).toBe(false);
    expect(note).toContain('не в состоянии «готов»');
    expect(events.some((event) => event.level === 'warning')).toBe(true);
  });

  it('tries the next standby when the first replacement fails', async () => {
    const events: RecordedEvent[] = [];
    const attempts: string[] = [];
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      settings: workingMainSettings,
      servers: [
        mainServer,
        auxServer,
        standbyServer({ id: 'standby-1', host: '203.0.113.50' }),
        standbyServer({ id: 'standby-2', host: '203.0.113.51' }),
      ],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async (standbyId) => {
        attempts.push(standbyId);
        if (standbyId === 'standby-1') throw new Error('preflight failed');
        return readyDeployResult('203.0.113.51');
      },
    });

    const note = await service.recover(healthReport(false));

    expect(attempts).toEqual(['standby-1', 'standby-2']);
    expect(note).toContain('резервный AUX 203.0.113.51');
    expect(events.some((event) =>
      event.level === 'success' && event.message.includes('резервный AUX 203.0.113.51')
    )).toBe(true);
  });

  it('keeps the old AUX and reports an error when every standby fails', async () => {
    const events: RecordedEvent[] = [];
    const service = new AutoRecoveryService(makeStore({
      autoFailoverAux: true,
      settings: workingMainSettings,
      servers: [mainServer, auxServer, standbyServer()],
    }, events), {
      probe: async (serverId, sni) => ({
        ok: serverId === 'main-1' && sni === 'working.example.com',
      }) as SniProbeResult,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async () => { throw new Error('No AUX SNI candidate should be applied'); },
      replaceAux: async () => { throw new Error('Stage 1 preflight failed'); },
    });

    const note = await service.recover(healthReport(false));

    expect(note).toContain('Не удалось переключиться на резервный AUX');
    expect(note).toContain('Stage 1 preflight failed');
    expect(note).toContain('Каскад оставлен на прежнем AUX');
    expect(events.some((event) =>
      event.level === 'error' && event.message.includes('Stage 1 preflight failed')
    )).toBe(true);
  });

  it('does not start a second recovery attempt while one is still running', async () => {
    let releaseProbe!: () => void;
    const gate = new Promise<void>((resolve) => { releaseProbe = resolve; });
    let probeCalls = 0;
    const service = new AutoRecoveryService(makeStore(), {
      probe: async () => {
        probeCalls += 1;
        await gate;
        return { ok: true } as SniProbeResult;
      },
      applyCoverTarget,
      applyAuxSni,
      replaceAux,
    });

    const first = service.recover(healthReport(false));
    expect(await service.recover(healthReport(false))).toBeUndefined();
    expect(probeCalls).toBe(1);
    releaseProbe();
    expect(await first).toBeUndefined();
  });
});
