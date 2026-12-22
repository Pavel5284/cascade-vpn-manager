import { describe, expect, it, vi } from 'vitest';
import type {
  CascadeRecord,
  MainDeployState,
  PreflightReport,
  ServerMetrics,
  ServerRecord,
  SshTestResult,
  Stage3DeployState,
} from '@shared/types';
import { serverDraftSchema } from '@shared/schemas';
import { MonitorService } from '@main/services/monitor';
import { AutoRecoveryService } from '@main/services/autoRecovery';
import { DeployService, parallelMainSecretRef, type DeploymentSecrets } from '@main/services/deployService';
import type { SecretStore } from '@main/services/secretStore';
import type { SshService } from '@main/services/sshService';
import type { Store } from '@main/services/store';

const PRIMARY_MAIN: ServerRecord = {
  id: '11111111-1111-4111-8111-111111111111',
  label: 'SPB-1',
  role: 'main',
  host: '203.0.113.10',
  sshPort: 22,
  sshUser: 'root',
  hostKeyFingerprint: 'fp-primary',
  status: 'ready',
  createdAt: 1,
  hasPassword: true,
};

const PARALLEL_MAIN: ServerRecord = {
  id: '22222222-2222-4222-8222-222222222222',
  label: 'SPB-2',
  role: 'main-parallel',
  host: '203.0.113.11',
  sshPort: 22,
  sshUser: 'root',
  hostKeyFingerprint: 'fp-parallel',
  status: 'ready',
  createdAt: 2,
  hasPassword: true,
};

const AUX: ServerRecord = {
  id: '33333333-3333-4333-8333-333333333333',
  label: 'NL',
  role: 'aux',
  host: '203.0.113.20',
  sshPort: 22,
  sshUser: 'root',
  hostKeyFingerprint: 'fp-aux',
  status: 'ready',
  createdAt: 3,
  hasPassword: true,
};

const CASCADE_ID = '44444444-4444-4444-8444-444444444444';

const CASCADE: CascadeRecord = {
  id: CASCADE_ID,
  name: 'Test',
  mainServerId: PRIMARY_MAIN.id,
  auxServerId: AUX.id,
  status: 'ready',
  createdAt: 1,
  settings: {
    clientPort: 443,
    auxPort: 443,
    panelPort: 29043,
    clientSni: 'example.com',
    auxSni: 'example.com',
    blockBittorrent: true,
    useGeoTags: true,
    dnsRouting: false,
    forceDirectDomains: [],
    forceAuxDomains: [],
    fallbackToMain: false,
  },
};

function readySnapshot(mainId: string, overrides: Partial<DeploymentSecrets> = {}): DeploymentSecrets {
  return {
    schema: 1,
    cascadeId: CASCADE_ID,
    mainServerId: mainId,
    auxServerId: AUX.id,
    clientUuid: '55555555-5555-4555-8555-555555555555',
    clientPrivateKey: 'private-key',
    clientPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    clientShortId: 'a1b2c3d4',
    auxUuid: '66666666-6666-4666-8666-666666666666',
    auxPrivateKey: 'aux-private',
    auxPublicKey: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    auxShortId: 'b1c2d3e4',
    panelUsername: 'panel-user',
    panelPassword: 'panel-password',
    panelWebBasePath: 'panel-path',
    createdAt: 1,
    auxStage: {
      status: 'ready',
      version: 'v26.11.9',
      host: AUX.host,
      port: 443,
      sni: CASCADE.settings.auxSni,
      startedAt: 1,
      finishedAt: 2,
      message: 'AUX ready',
    },
    mainStage: {
      status: 'ready',
      version: 'v3.12.0',
      host: mainId === PRIMARY_MAIN.id ? PRIMARY_MAIN.host : PARALLEL_MAIN.host,
      panelPort: 29043,
      clientPort: 443,
      startedAt: 1,
      finishedAt: 2,
      message: 'MAIN ready',
    },
    stage3: {
      status: 'ready',
      host: mainId === PRIMARY_MAIN.id ? PRIMARY_MAIN.host : PARALLEL_MAIN.host,
      auxHost: AUX.host,
      clientPort: 443,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      message: 'Stage 3 ready',
    },
    ...overrides,
  };
}

const okSsh: SshTestResult = { ok: true, message: 'SSH OK', latencyMs: 15 };
const failedSsh: SshTestResult = { ok: false, message: 'SSH handshake timeout' };

function makeMonitorFixture(parallelSsh: SshTestResult) {
  const store = {
    getCascade: () => CASCADE,
    getActiveProfile: () => ({ id: 'profile-1', name: 'Test', createdAt: 1, active: true }),
    listServers: () => [PRIMARY_MAIN, PARALLEL_MAIN, AUX],
    savePing: vi.fn(),
    addEvent: vi.fn(),
    addVpnAvailabilityEvent: vi.fn(),
  } as unknown as Store;
  const exec = vi.fn(async (id: string, command: string) => {
    if (id === AUX.id && command.startsWith('ping ')) return { stdout: '', stderr: '', code: 0 };
    return {
      stdout: 'TCP_OK\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n',
      stderr: '',
      code: 0,
    };
  });
  const execScript = vi.fn(async () => ({
    stdout: `CASCADE_E2E_OK=1\nCASCADE_E2E_CLIENT_IP=${AUX.host}\n`,
    stderr: '',
    code: 0,
  }));

  const testConnection = vi.fn(async (id: string) => (id === PARALLEL_MAIN.id ? parallelSsh : okSsh));
  const ssh = { exec, execScript, testConnection } as unknown as SshService;
  const secrets = {
    get: vi.fn(async (ref: string) => {
      if (ref === `${'cascade-deploy-'}${CASCADE_ID}`) return JSON.stringify(readySnapshot(PRIMARY_MAIN.id));
      if (ref === parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id)) {
        return JSON.stringify(readySnapshot(PARALLEL_MAIN.id));
      }
      return undefined;
    }),
  } as unknown as SecretStore;
  const monitor = new MonitorService(store, ssh, secrets);
  vi.spyOn(monitor, 'ping').mockImplementation(async (host: string) => ({
    target: host,
    kind: 'icmp',
    ok: true,
    rttMs: 50,
    lossPct: 0,
    detail: 'ok',
  }));
  vi.spyOn(monitor, 'tcp').mockImplementation(async (host: string, port: number) => ({
    target: `${host}:${port}`,
    kind: 'tcp',
    ok: true,
    rttMs: 60,
    detail: 'TCP connected',
  }));
  return { monitor, store, ssh, exec, execScript, testConnection };
}

describe('parallel MAIN schema', () => {
  it('accepts the main-parallel role for a server draft', () => {
    const parsed = serverDraftSchema.parse({
      label: 'SPB-2',
      role: 'main-parallel',
      host: '203.0.113.11',
      sshPort: 22,
      sshUser: 'root',
      password: 'secret',
    });
    expect(parsed.role).toBe('main-parallel');
  });
});

describe('MonitorService with two MAINs sharing one AUX', () => {
  it('checks both MAINs and keeps the primary path healthy when the parallel MAIN SSH is down', async () => {
    const { monitor, testConnection, execScript } = makeMonitorFixture(failedSsh);
    const report = await monitor.pingNow(PRIMARY_MAIN, AUX, [PARALLEL_MAIN]);
    expect(testConnection).toHaveBeenCalledWith(PRIMARY_MAIN.id);
    expect(testConnection).toHaveBeenCalledWith(PARALLEL_MAIN.id);
    const parallelSkipped = report.results.filter(
      (result) => result.skipped && result.target.includes(PARALLEL_MAIN.host),
    );
    expect(parallelSkipped.map((result) => result.kind).sort()).toEqual([
      'client-e2e',
      'reality-handshake',
      'tcp',
    ]);
    const primarySkipped = report.results.filter(
      (result) => result.skipped && result.target.includes(PRIMARY_MAIN.host),
    );
    expect(primarySkipped).toHaveLength(0);
    expect(execScript).toHaveBeenCalledTimes(1);
    expect(report.verdict).toContain('Параллельный MAIN');
    expect(report.verdict).toContain('есть ошибки');
    expect(report.verdict).toContain('203.0.113.11:22: SSH handshake timeout');
    expect(report.verdict).not.toContain('Проблема на участке MAIN → AUX');
  });

  it('runs remote and client E2E checks through the parallel MAIN when its SSH works', async () => {
    const { monitor, exec, execScript } = makeMonitorFixture(okSsh);
    const report = await monitor.pingNow(PRIMARY_MAIN, AUX, [PARALLEL_MAIN]);
    expect(report.results.some((result) => result.target === `${PARALLEL_MAIN.host} → ${AUX.host}:443` && result.ok)).toBe(true);
    expect(report.results.some((result) => result.target === `${PARALLEL_MAIN.host} · клиент → AUX (${AUX.host})` && result.ok)).toBe(true);
    expect(exec).toHaveBeenCalledWith(PARALLEL_MAIN.id, expect.stringContaining('bash -lc'), 10000);
    expect(execScript).toHaveBeenCalledTimes(2);
    expect(report.results.some((result) => result.skipped)).toBe(false);
  });

  it('reports per-MAIN health and notes that traffic continues via the healthy primary', async () => {
    const { monitor } = makeMonitorFixture(okSsh);
    vi.spyOn(monitor, 'serverMetricsBatch').mockResolvedValue([
      { serverId: PRIMARY_MAIN.id, host: PRIMARY_MAIN.host, role: 'main', ok: true, checkedAt: 1 },
      { serverId: PARALLEL_MAIN.id, host: PARALLEL_MAIN.host, role: 'main-parallel', ok: true, checkedAt: 1 },
      { serverId: AUX.id, host: AUX.host, role: 'aux', ok: true, checkedAt: 1 },
    ] satisfies ServerMetrics[]);
    vi.spyOn(monitor, 'dataFlow').mockImplementation(async (main) => ({
      target: `${main.host} → ${AUX.host}:443`,
      kind: 'reality-handshake',
      ok: main.id === PRIMARY_MAIN.id,
      detail: main.id === PRIMARY_MAIN.id ? 'primary path ok' : 'parallel path failed',
    }));
    vi.spyOn(monitor, 'clientChainFlow').mockImplementation(async (main) => ({
      target: `${main.host} · клиент → AUX`,
      kind: 'client-e2e',
      ok: main.id === PRIMARY_MAIN.id,
      detail: main.id === PRIMARY_MAIN.id ? 'primary e2e ok' : 'parallel e2e failed',
    }));

    const report = await monitor.serverHealth();
    expect(report.mains).toHaveLength(2);
    expect(report.ok).toBe(false);
    expect(report.verdict).toContain('параллельный MAIN 203.0.113.11');
    expect(report.verdict).toContain('продолжает идти через основной MAIN 203.0.113.10');
  });
});

describe('DeployService parallel MAIN safety guards', () => {
  function makeDeployFixture() {
    const stored = new Map<string, string>([
      [`cascade-deploy-${CASCADE_ID}`, JSON.stringify(readySnapshot(PRIMARY_MAIN.id))],
      [parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id), JSON.stringify(readySnapshot(PARALLEL_MAIN.id))],
    ]);
    const servers = [PRIMARY_MAIN, PARALLEL_MAIN, AUX];
    const store = {
      getCascade: () => CASCADE,
      getServer: (id: string) => servers.find((server) => server.id === id),
      listServers: () => servers,
      getSettings: () => ({
        theme: 'dark',
        language: 'ru',
        monitorIntervalSec: 60,
        monitoringEnabled: false,
        startMinimized: false,
        autoStart: false,
        serverSideCoverAuto: true,
      }),
      addEvent: vi.fn(),
      saveCascade: vi.fn(),
    } as unknown as Store;
    const secrets = {
      get: vi.fn(async (ref: string) => stored.get(ref)),
      isPersistentEncryptionAvailable: vi.fn(async () => true),
      put: vi.fn(async (value: string, ref?: string) => {
        if (ref) stored.set(ref, value);
        return ref ?? 'ref';
      }),
    } as unknown as SecretStore;
    const ssh = {
      preflight: vi.fn(async (id: string): Promise<PreflightReport> => ({
        serverId: id,
        ok: true,
        checks: [],
        osId: 'ubuntu',
        osVersion: '24.04',
      })),
    } as unknown as SshService;
    return { deploy: new DeployService(store, ssh, secrets), store, stored };
  }

  it('blocks primary MAIN replacement while a parallel MAIN is attached', async () => {
    const { deploy } = makeDeployFixture();
    const candidate: ServerRecord = {
      ...PRIMARY_MAIN,
      id: '77777777-7777-4777-8777-777777777777',
      label: 'SPB-3',
      host: '203.0.113.12',
    };
    await expect(deploy.replaceMainServer(candidate.id)).rejects.toThrow(/параллельные MAIN/);
  });

  it('refuses to attach a parallel MAIN while the server-side cover-target agent is enabled', async () => {
    const { deploy } = makeDeployFixture();
    await expect(deploy.deployParallelMain(PARALLEL_MAIN.id)).rejects.toThrow(/Серверный агент cover target/);
  });

  it('reports a parallel MAIN as connected only when its deployment snapshot is ready, not merely on SSH readiness', async () => {
    const { deploy, stored } = makeDeployFixture();
    expect(await deploy.connectedParallelMainIds()).toEqual([PARALLEL_MAIN.id]);
    // Server status stays "ready" after an SSH test, but without a ready snapshot it is not connected to AUX.
    stored.delete(parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id));
    expect(await deploy.connectedParallelMainIds()).toEqual([]);
  });
});

describe('AutoRecoveryService with parallel MAINs', () => {
  function makeRecoveryFixture(settings: Partial<CascadeRecord['settings']> = {}) {
    const events: Array<{ level: string; title: string; message: string }> = [];
    const servers = [PRIMARY_MAIN, PARALLEL_MAIN, AUX];
    const cascade: CascadeRecord = {
      ...CASCADE,
      settings: { ...CASCADE.settings, ...settings },
    };
    const store = {
      getSettings: () => ({
        theme: 'dark',
        language: 'ru',
        monitorIntervalSec: 60,
        monitoringEnabled: true,
        autoCoverTarget: true,
        autoFailoverAux: false,
        serverSideCoverAuto: false,
        startMinimized: false,
        autoStart: false,
      }),
      getCascade: () => cascade,
      listServers: () => servers,
      getServer: (id: string) => servers.find((server) => server.id === id),
      addEvent: (level: string, title: string, message: string) => events.push({ level, title, message }),
    } as unknown as Store;
    return { store, events };
  }

  function multiHealth(clientFlowByMain: Record<string, boolean>) {
    return {
      servers: [
        { serverId: PRIMARY_MAIN.id, host: PRIMARY_MAIN.host, role: 'main', ok: true, checkedAt: 1 },
        { serverId: PARALLEL_MAIN.id, host: PARALLEL_MAIN.host, role: 'main-parallel', ok: true, checkedAt: 1 },
        { serverId: AUX.id, host: AUX.host, role: 'aux', ok: true, checkedAt: 1 },
      ],
      mains: [PRIMARY_MAIN, PARALLEL_MAIN].map((main) => ({
        serverId: main.id,
        host: main.host,
        primary: main.id === PRIMARY_MAIN.id,
        flow: {
          target: `${main.host} → ${AUX.host}:443`,
          kind: 'reality-handshake' as const,
          ok: clientFlowByMain[main.id] ?? false,
          detail: 'flow',
        },
        clientFlow: {
          target: `${main.host} · клиент → AUX`,
          kind: 'client-e2e' as const,
          ok: clientFlowByMain[main.id] ?? false,
          detail: 'e2e',
        },
      })),
      flow: { target: 'main', kind: 'reality-handshake' as const, ok: false, detail: 'flow' },
      clientFlow: { target: 'main', kind: 'client-e2e' as const, ok: false, detail: 'e2e' },
      ok: false,
      verdict: 'test',
      checkedAt: 1,
    };
  }

  it('switches the cover target on all MAINs when it is unreachable on only one of them', async () => {
    const { store, events } = makeRecoveryFixture({ clientCoverTarget: 'blocked.example.com' });
    const applied: string[] = [];
    const service = new AutoRecoveryService(store, {
      probe: async (serverId, sni) => ({
        ok: sni === 'blocked.example.com' || sni === 'yandex.ru'
          ? serverId === PRIMARY_MAIN.id
          : true,
      }) as never,
      applyCoverTarget: async (target) => {
        applied.push(target);
        return { previousTarget: 'blocked.example.com', target, sni: 'timeweb.com' };
      },
      applyAuxSni: async () => { throw new Error('AUX SNI must not be changed'); },
      replaceAux: async () => { throw new Error('unexpected AUX failover'); },
    });

    const note = await service.recover(multiHealth({ [PRIMARY_MAIN.id]: true, [PARALLEL_MAIN.id]: false }));
    // yandex.ru works only on primary, so the first common candidate is wildberries.ru.
    expect(applied).toEqual(['wildberries.ru']);
    expect(note).toContain('на всех MAIN');
    expect(events.some((event) => event.message.includes(PARALLEL_MAIN.host))).toBe(true);
  });

  it('switches AUX SNI on AUX and every MAIN when all MAINs can reach the cover target but the AUX leg fails', async () => {
    const { store } = makeRecoveryFixture({
      clientCoverTarget: 'working.example.com',
      auxSni: 'blocked-aux.example.com',
    });
    const applied: string[] = [];
    const service = new AutoRecoveryService(store, {
      probe: async (serverId, sni) => ({
        ok: serverId === AUX.id
          ? sni !== 'blocked-aux.example.com' && sni !== 'timeweb.com'
          : sni === 'working.example.com',
      }) as never,
      applyCoverTarget: async () => { throw new Error('MAIN cover target must not be changed'); },
      applyAuxSni: async (sni) => {
        applied.push(sni);
        return {} as CascadeRecord;
      },
      replaceAux: async () => { throw new Error('unexpected AUX failover'); },
    });

    const note = await service.recover(multiHealth({ [PRIMARY_MAIN.id]: false, [PARALLEL_MAIN.id]: false }));
    expect(applied).toEqual(['yandex.ru']);
    expect(note).toContain('на AUX и всех MAIN');
  });
});

describe('DeployService multi-MAIN SNI and cover-target changes', () => {
  function makeApplyFixture() {
    let cascade: CascadeRecord = structuredClone(CASCADE);
    const servers = [PRIMARY_MAIN, PARALLEL_MAIN, AUX];
    const stored = new Map<string, string>([
      [`cascade-deploy-${CASCADE_ID}`, JSON.stringify(readySnapshot(PRIMARY_MAIN.id))],
      [parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id), JSON.stringify(readySnapshot(PARALLEL_MAIN.id))],
    ]);
    const events: Array<{ level: string; title: string; message: string }> = [];
    const store = {
      getCascade: () => cascade,
      getServer: (id: string) => servers.find((server) => server.id === id),
      listServers: () => servers,
      getSettings: () => ({
        theme: 'dark', language: 'ru', monitorIntervalSec: 60, monitoringEnabled: false,
        startMinimized: false, autoStart: false, serverSideCoverAuto: false,
      }),
      saveCascade: vi.fn((mainServerId: string, auxServerId: string, settings: CascadeRecord['settings']) => {
        cascade = { ...cascade, mainServerId, auxServerId, settings: { ...settings } };
        return cascade;
      }),
      updateCascadeStatus: vi.fn((_id: string, status: CascadeRecord['status']) => {
        cascade = { ...cascade, status };
      }),
      addEvent: (level: string, title: string, message: string) => events.push({ level, title, message }),
    } as unknown as Store;
    const ssh = {
      execScript: vi.fn(async () => ({
        stdout: [
          'SNI_PROBE_DNS=203.0.113.50',
          'SNI_PROBE_TLS=TLSv1.3',
          'SNI_PROBE_ALPN=h2',
          'SNI_PROBE_VERIFY=Verify return code: 0 (ok)',
          'SNI_PROBE_SUBJECT=CN=example.com',
          'SNI_PROBE_ISSUER=CN=Test CA',
          'SNI_PROBE_NOT_AFTER=Dec 31 23:59:59 2027 GMT',
          'SNI_PROBE_LATENCY_MS=30',
          'SNI_PROBE_LATENCY_SAMPLES=30,30,30',
          'SNI_PROBE_SUCCESS_COUNT=3',
          'SNI_PROBE_ATTEMPT_COUNT=3',
          'SNI_PROBE_EXIT=0',
          'SNI_PROBE_DIAGNOSTICS=',
        ].join('\n'),
        stderr: '',
        code: 0,
      })),
      exec: vi.fn(async () => ({ stdout: '', stderr: '', code: 0 })),
    } as unknown as SshService;
    const secrets = {
      get: vi.fn(async (ref: string) => stored.get(ref)),
      put: vi.fn(async (value: string, ref?: string) => {
        if (ref) stored.set(ref, value);
        return ref ?? 'ref';
      }),
      delete: vi.fn((ref: string) => { stored.delete(ref); }),
      isPersistentEncryptionAvailable: vi.fn(async () => true),
    } as unknown as SecretStore;
    const deploy = new DeployService(store, ssh, secrets);
    return { deploy, store, secrets, stored, ssh, events, getCascade: () => cascade };
  }

  it('applies a new cover target to every active MAIN', async () => {
    const fixture = makeApplyFixture();
    const internals = fixture.deploy as unknown as {
      applyClientCoverTargetOnMain: (main: ServerRecord, cascade: CascadeRecord, aux: ServerRecord, target: string) => Promise<{ previousTarget: string; target: string; sni: string }>;
    };
    const calls: Array<{ host: string; target: string }> = [];
    internals.applyClientCoverTargetOnMain = vi.fn(async (main, _cascade, _aux, target) => {
      calls.push({ host: main.host, target });
      return { previousTarget: 'old.example.com', target, sni: 'example.com' };
    });

    await fixture.deploy.applyClientCoverTarget('new.example.com');
    expect(calls).toEqual([
      { host: PRIMARY_MAIN.host, target: 'new.example.com' },
      { host: PARALLEL_MAIN.host, target: 'new.example.com' },
    ]);
    expect(fixture.getCascade().settings.clientCoverTarget).toBe('new.example.com');
  });

  it('rolls back already changed MAINs when cover-target application fails on a later MAIN', async () => {
    const fixture = makeApplyFixture();
    const internals = fixture.deploy as unknown as {
      applyClientCoverTargetOnMain: (main: ServerRecord, cascade: CascadeRecord, aux: ServerRecord, target: string) => Promise<{ previousTarget: string; target: string; sni: string }>;
    };
    const calls: Array<{ host: string; target: string }> = [];
    internals.applyClientCoverTargetOnMain = vi.fn(async (main, _cascade, _aux, target) => {
      calls.push({ host: main.host, target });
      if (main.id === PARALLEL_MAIN.id && target === 'new.example.com') throw new Error('parallel panel rejected target');
      return { previousTarget: 'old.example.com', target, sni: 'example.com' };
    });

    await expect(fixture.deploy.applyClientCoverTarget('new.example.com')).rejects.toThrow('parallel panel rejected target');
    expect(calls).toEqual([
      { host: PRIMARY_MAIN.host, target: 'new.example.com' },
      { host: PARALLEL_MAIN.host, target: 'new.example.com' },
      { host: PRIMARY_MAIN.host, target: 'old.example.com' },
    ]);
    expect(fixture.getCascade().settings.clientCoverTarget).toBeUndefined();
  });

  it('updates client SNI on all active MAINs and persists both snapshots', async () => {
    const fixture = makeApplyFixture();
    const internals = fixture.deploy as unknown as {
      applyClientInboundSni: (...args: unknown[]) => Promise<void>;
    };
    internals.applyClientInboundSni = vi.fn(async () => undefined);

    await fixture.deploy.applySni('client', 'new.example.com');
    expect(internals.applyClientInboundSni).toHaveBeenCalledTimes(2);
    expect(vi.mocked(internals.applyClientInboundSni).mock.calls.map((call) => (call[0] as ServerRecord).host)).toEqual([
      PRIMARY_MAIN.host,
      PARALLEL_MAIN.host,
    ]);
    expect(fixture.getCascade().settings.clientSni).toBe('new.example.com');
  });

  it('updates AUX SNI and the aux outbound on every active MAIN, updating auxStage in all snapshots', async () => {
    const fixture = makeApplyFixture();
    const internals = fixture.deploy as unknown as {
      applyAuxInboundSni: (...args: unknown[]) => Promise<Record<string, unknown>>;
      applyMainAuxOutboundSni: (...args: unknown[]) => Promise<void>;
    };
    internals.applyAuxInboundSni = vi.fn(async () => ({ inbounds: [] }));
    internals.applyMainAuxOutboundSni = vi.fn(async () => undefined);

    await fixture.deploy.applySni('aux', 'new-aux.example.com');
    expect(internals.applyMainAuxOutboundSni).toHaveBeenCalledTimes(2);
    expect(vi.mocked(internals.applyMainAuxOutboundSni).mock.calls.map((call) => (call[0] as ServerRecord).host)).toEqual([
      PRIMARY_MAIN.host,
      PARALLEL_MAIN.host,
    ]);
    expect(fixture.getCascade().settings.auxSni).toBe('new-aux.example.com');
    for (const ref of [`cascade-deploy-${CASCADE_ID}`, parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id)]) {
      expect((JSON.parse(fixture.stored.get(ref)!) as DeploymentSecrets).auxStage?.sni).toBe('new-aux.example.com');
    }
  });

  it('restores AUX and rolls back earlier MAIN outbounds if a later MAIN rejects the new AUX SNI', async () => {
    const fixture = makeApplyFixture();
    const internals = fixture.deploy as unknown as {
      applyAuxInboundSni: (...args: unknown[]) => Promise<Record<string, unknown>>;
      applyMainAuxOutboundSni: (...args: unknown[]) => Promise<void>;
      restoreAuxInboundConfig: (...args: unknown[]) => Promise<void>;
    };
    internals.applyAuxInboundSni = vi.fn(async () => ({ inbounds: [] }));
    internals.restoreAuxInboundConfig = vi.fn(async () => undefined);
    const calls: Array<{ host: string; from: string; to: string }> = [];
    internals.applyMainAuxOutboundSni = vi.fn(async (main, _aux, _port, _snapshot, from, to) => {
      calls.push({ host: (main as ServerRecord).host, from: String(from), to: String(to) });
      if ((main as ServerRecord).id === PARALLEL_MAIN.id && to === 'new-aux.example.com') {
        throw new Error('parallel outbound rejected');
      }
    });

    await expect(fixture.deploy.applySni('aux', 'new-aux.example.com')).rejects.toThrow('parallel outbound rejected');
    expect(calls).toEqual([
      { host: PRIMARY_MAIN.host, from: 'example.com', to: 'new-aux.example.com' },
      { host: PARALLEL_MAIN.host, from: 'example.com', to: 'new-aux.example.com' },
      { host: PRIMARY_MAIN.host, from: 'new-aux.example.com', to: 'example.com' },
    ]);
    expect(internals.restoreAuxInboundConfig).toHaveBeenCalledTimes(1);
    expect(fixture.getCascade().settings.auxSni).toBe('example.com');
  });
});

describe('server-side agent on parallel MAINs', () => {
  function extractInstallFiles(script: string): Record<string, string> {
    const files: Record<string, string> = {};
    const re = /base64 -d > "\$dir\/([^"]+)" <<'CASCADE_B64_EOF'\n([^\n]+)\nCASCADE_B64_EOF/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(script))) {
      files[match[1]!] = Buffer.from(match[2]!, 'base64').toString('utf8');
    }
    return files;
  }

  it('installs one coordinated agent per active MAIN with distinct AUX key markers and shared config keys', async () => {
    const servers = [PRIMARY_MAIN, PARALLEL_MAIN, AUX];
    const stored = new Map<string, string>([
      [`cascade-deploy-${CASCADE_ID}`, JSON.stringify(readySnapshot(PRIMARY_MAIN.id))],
      [parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id), JSON.stringify(readySnapshot(PARALLEL_MAIN.id, {
        panelUsername: 'parallel-user',
        panelPassword: 'parallel-password',
        panelWebBasePath: 'parallel-path',
      }))],
    ]);
    let settings = {
      theme: 'dark',
      language: 'ru',
      monitorIntervalSec: 60,
      monitoringEnabled: true,
      autoCoverTarget: true,
      autoFailoverAux: true,
      serverSideCoverAuto: false,
      startMinimized: false,
      autoStart: false,
    };
    const events: Array<{ level: string; message: string }> = [];
    const store = {
      getCascade: () => CASCADE,
      getServer: (id: string) => servers.find((server) => server.id === id),
      listServers: () => servers,
      getSettings: () => settings,
      saveSettings: vi.fn((next: typeof settings) => { settings = next; }),
      addEvent: (level: string, _title: string, message: string) => events.push({ level, message }),
    } as unknown as Store;
    const installedScripts = new Map<string, string>();
    const setupScripts: Array<{ serverId: string; script: string }> = [];
    const execScript = vi.fn(async (serverId: string, script: string) => {
      if (script.includes('ssh-keygen -q -t ed25519')) {
        const key = serverId === PRIMARY_MAIN.id ? 'A'.repeat(68) : 'B'.repeat(68);
        return { stdout: `CASCADE_AUX_PUBLIC_KEY=ssh-ed25519 ${key}\n`, stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AUX_AUTH_PY')) {
        setupScripts.push({ serverId, script });
        return { stdout: 'CASCADE_AUX_AGENT_SETUP=1\n', stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AUX_ACCESS_OK=1')) {
        return {
          stdout: `CASCADE_AUX_SNI=${CASCADE.settings.auxSni}\nCASCADE_AUX_EGRESS_IP=${AUX.host}\nCASCADE_AUX_ACCESS_OK=1\n`,
          stderr: '',
          code: 0,
        };
      }
      if (script.includes('systemctl enable cascade-cover-auto.service')) {
        installedScripts.set(serverId, script);
        return { stdout: 'CASCADE_COVER_AUTO_INSTALLED=1\n', stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AGENT_STATE_BEGIN')) {
        return {
          stdout: [
            'CASCADE_AGENT_ACTIVE=active',
            'CASCADE_AGENT_INSTALLED=1',
            'CASCADE_AGENT_VERSION=13',
            'CASCADE_AGENT_STATE_BEGIN',
            '{}',
            'CASCADE_AGENT_STATE_END',
            'CASCADE_AGENT_EVENTS_BEGIN',
            '',
            'CASCADE_AGENT_EVENTS_END',
          ].join('\n'),
          stderr: '',
          code: 0,
        };
      }
      return { stdout: '', stderr: '', code: 0 };
    });
    const ssh = {
      execScript,
      hostKnownHostsLine: vi.fn(async () => 'known-host-aux'),
    } as unknown as SshService;
    const secrets = {
      get: vi.fn(async (ref: string) => stored.get(ref)),
      put: vi.fn(async (value: string, ref?: string) => {
        if (ref) stored.set(ref, value);
        return ref ?? 'ref';
      }),
      delete: vi.fn(),
      isPersistentEncryptionAvailable: vi.fn(async () => true),
    } as unknown as SecretStore;
    const deploy = new DeployService(store, ssh, secrets);

    await deploy.installCoverAutoAgent(60);

    expect(installedScripts.has(PRIMARY_MAIN.id)).toBe(true);
    expect(installedScripts.has(PARALLEL_MAIN.id)).toBe(true);
    const primaryConfig = JSON.parse(extractInstallFiles(installedScripts.get(PRIMARY_MAIN.id)!)['config.json']!) as Record<string, unknown>;
    const parallelConfig = JSON.parse(extractInstallFiles(installedScripts.get(PARALLEL_MAIN.id)!)['config.json']!) as Record<string, unknown>;
    expect(primaryConfig.username).toBe('panel-user');
    expect(parallelConfig.username).toBe('parallel-user');
    expect(parallelConfig.password).toBe('parallel-password');
    expect(primaryConfig.clientUuid).toBe(parallelConfig.clientUuid);
    expect(primaryConfig.auxPublicKey).toBe(parallelConfig.auxPublicKey);
    expect(primaryConfig.autoFailoverAux).toBe(false);
    expect(parallelConfig.autoFailoverAux).toBe(false);
    expect(primaryConfig.standbys).toEqual([]);
    expect(parallelConfig.standbys).toEqual([]);
    const setupForAux = setupScripts.filter((item) => item.serverId === AUX.id);
    expect(setupForAux).toHaveLength(2);
    expect(setupForAux.some((item) => item.script.includes(`cascade-cover-auto-${CASCADE_ID}`))).toBe(true);
    expect(setupForAux.some((item) => item.script.includes(`cascade-cover-auto-${CASCADE_ID}-${PARALLEL_MAIN.id}`))).toBe(true);
    expect(settings.serverSideCoverAuto).toBe(true);
    expect(settings.autoFailoverAux).toBe(false);
    expect(events.some((event) => event.level === 'warning' && event.message.includes('нескольких MAIN'))).toBe(true);
    const primaryAgent = extractInstallFiles(installedScripts.get(PRIMARY_MAIN.id)!)['agent.py']!;
    const parallelAgent = extractInstallFiles(installedScripts.get(PARALLEL_MAIN.id)!)['agent.py']!;
    expect(primaryAgent).toContain('aux_get_shared_target');
    expect(parallelAgent).toContain('aux_set_shared_target');
  });
});

describe('DeployService.exposeMainPanel for parallel MAIN', () => {
  function makeExposeFixture(result: { stdout: string; stderr: string; code: number | null | undefined }) {
    const parallelInfo = {
      status: 'ready' as const,
      clientLink: 'vless://parallel',
      clientQr: 'data:image/png;base64,parallel',
      clientUuid: '55555555-5555-4555-8555-555555555555',
      mainHost: 'plvpn.ru',
      clientPort: 443,
      auxHost: AUX.host,
      auxPort: 443,
      panelPort: 29043,
      panelBasePath: 'parallel-path',
      panelUsername: 'parallel-user',
      panelPassword: 'parallel-password',
      deployedAt: 2,
      note: 'ok',
    };
    const baseSnapshot = readySnapshot(PRIMARY_MAIN.id);
    const parallelSnapshot = readySnapshot(PARALLEL_MAIN.id, {
      panelUsername: 'parallel-user',
      panelPassword: 'parallel-password',
      panelWebBasePath: 'parallel-path',
      deployInfo: parallelInfo,
    });
    const stored = new Map<string, string>([
      [`cascade-deploy-${CASCADE_ID}`, JSON.stringify(baseSnapshot)],
      [parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id), JSON.stringify(parallelSnapshot)],
    ]);
    const servers = [PRIMARY_MAIN, PARALLEL_MAIN, AUX];
    const store = {
      getCascade: () => CASCADE,
      getServer: (id: string) => servers.find((server) => server.id === id),
      listServers: () => servers,
      addEvent: vi.fn(),
    } as unknown as Store;
    const execScript = vi.fn(async (..._args: unknown[]) => result);
    const ssh = { execScript } as unknown as SshService;
    const secrets = {
      get: vi.fn(async (ref: string) => stored.get(ref)),
      put: vi.fn(async (value: string, ref?: string) => {
        if (ref) stored.set(ref, value);
        return ref ?? 'ref';
      }),
    } as unknown as SecretStore;
    return { deploy: new DeployService(store, ssh, secrets), stored, execScript, baseSnapshot, parallelInfo };
  }

  it('opens the panel only on the selected parallel MAIN and stores its public URL in its own snapshot', async () => {
    const fixture = makeExposeFixture({ stdout: 'PANEL_PUBLIC_OK mode=self-signed\n', stderr: '', code: 0 });
    const access = await fixture.deploy.exposeMainPanel(PARALLEL_MAIN.id);
    expect(access).toMatchObject({
      url: `https://${PARALLEL_MAIN.host}:29043/parallel-path/`,
      username: 'parallel-user',
      password: 'parallel-password',
      certificate: 'self-signed',
    });
    const script = String(fixture.execScript.mock.calls[0]![1]);
    expect(script).toContain('CURRENT_STEP=\'configure-panel\'');
    expect(script).toContain('listenIP 0.0.0.0');
    expect(script).toContain('timeout 90');
    expect(script).toContain('</dev/null');
    expect(script).toContain('CASCADE_PANEL_FAILED_STEP');
    const savedParallel = JSON.parse(fixture.stored.get(parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id))!) as DeploymentSecrets;
    expect(savedParallel.deployInfo?.publicPanelUrl).toBe(`https://${PARALLEL_MAIN.host}:29043/parallel-path/`);
    expect(savedParallel.deployInfo?.panelExposed).toBe(true);
    expect(savedParallel.panelPublic?.port).toBe(29043);
    const savedPrimary = JSON.parse(fixture.stored.get(`cascade-deploy-${CASCADE_ID}`)!) as DeploymentSecrets;
    expect(savedPrimary.panelPublic).toBeUndefined();
  });

  it('reports the failed step and exit code instead of "код undefined"', async () => {
    const fixture = makeExposeFixture({
      stdout: '',
      stderr: 'CASCADE_PANEL_FAILED_STEP=restart-x-ui\nCASCADE_PANEL_EXIT_CODE=1\nx-ui failed to restart\n',
      code: 1,
    });
    await expect(fixture.deploy.exposeMainPanel(PARALLEL_MAIN.id)).rejects.toThrow(/Шаг «restart-x-ui», код 1: x-ui failed to restart/);
  });

  it('reports "код неизвестен" with command output when SSH closes without an exit code', async () => {
    const fixture = makeExposeFixture({ stdout: '', stderr: 'remote shell closed\n', code: undefined });
    await expect(fixture.deploy.exposeMainPanel(PARALLEL_MAIN.id)).rejects.toThrow(/код неизвестен: remote shell closed/);
  });
});

describe('DeployService.deployParallelMain orchestration', () => {
  interface MainContext {
    cascade: CascadeRecord;
    main: ServerRecord;
    aux: ServerRecord;
    ref: string;
    snapshot: DeploymentSecrets;
    primary: boolean;
  }

  function setup(overrides: { serverSideCoverAuto?: boolean } = {}) {
    const baseSnapshot = readySnapshot(PRIMARY_MAIN.id);
    const stored = new Map<string, string>([
      [`cascade-deploy-${CASCADE_ID}`, JSON.stringify(baseSnapshot)],
    ]);
    const servers: ServerRecord[] = [
      PRIMARY_MAIN,
      { ...PARALLEL_MAIN, status: 'new' },
      AUX,
    ];
    const calls: Array<{ method: string; args: unknown[] }> = [];
    const store = {
      getCascade: () => CASCADE,
      getServer: (id: string) => servers.find((server) => server.id === id),
      listServers: () => servers,
      getSettings: () => ({
        theme: 'dark',
        language: 'ru',
        monitorIntervalSec: 60,
        monitoringEnabled: false,
        startMinimized: false,
        autoStart: false,
        serverSideCoverAuto: overrides.serverSideCoverAuto ?? false,
      }),
      updateServerStatus: vi.fn(),
      setServerRole: vi.fn(),
      addEvent: vi.fn(),
      saveCascade: vi.fn(),
      getActiveProfile: () => ({ id: 'profile-1', name: 'Test', createdAt: 1, active: true }),
    } as unknown as Store;
    const execScript = vi.fn(async (_id: string, command: string) => {
      calls.push({ method: 'execScript', args: [command] });
      return { stdout: 'AUX_FIREWALL_SYNCED=1\n', stderr: '', code: 0 };
    });
    const exec = vi.fn(async (_id: string, command: string) => {
      calls.push({ method: 'exec', args: [command] });
      return { stdout: 'AUX_FIREWALL_OK\n', stderr: '', code: 0 };
    });
    const ssh = { exec, execScript } as unknown as SshService;
    const secrets = {
      get: vi.fn(async (ref: string) => stored.get(ref)),
      put: vi.fn(async (value: string, ref?: string) => {
        if (ref) stored.set(ref, value);
        return ref ?? 'ref';
      }),
      delete: vi.fn((ref: string) => {
        stored.delete(ref);
      }),
      isPersistentEncryptionAvailable: vi.fn(async () => true),
    } as unknown as SecretStore;
    const deploy = new DeployService(store, ssh, secrets);
    const internals = deploy as unknown as {
      deployMainOnlyWithContext: (ctx: MainContext) => Promise<MainDeployState>;
      deployStage3WithContext: (ctx: MainContext) => Promise<Stage3DeployState>;
      replicateClientsToParallelMain: (primary: ServerRecord, parallel: ServerRecord) => Promise<number>;
    };
    internals.deployMainOnlyWithContext = vi.fn(async (ctx: MainContext) => {
      ctx.snapshot.mainStage = {
        status: 'ready',
        version: 'v3.12.0',
        host: ctx.main.host,
        panelPort: 29043,
        clientPort: 443,
        startedAt: 1,
        finishedAt: 2,
        message: 'Stage 2 ready',
      };
      const ready: MainDeployState = ctx.snapshot.mainStage;
      await secrets.put(JSON.stringify(ctx.snapshot), ctx.ref);
      return ready;
    });
    internals.deployStage3WithContext = vi.fn(async (ctx: MainContext) => {
      const ready: Stage3DeployState = {
        status: 'ready',
        host: ctx.main.host,
        auxHost: ctx.aux.host,
        clientPort: 443,
        settingsHash: 'hash',
        startedAt: 1,
        finishedAt: 2,
        message: 'Stage 3 ready',
      };
      ctx.snapshot.stage3 = ready;
      ctx.snapshot.deployInfo = {
        status: 'ready',
        clientLink: 'vless://redacted',
        clientQr: 'data:image/png;base64,redacted',
        clientUuid: ctx.snapshot.clientUuid,
        mainHost: ctx.main.host,
        clientPort: 443,
        auxHost: ctx.aux.host,
        auxPort: 443,
        panelPort: 29043,
        panelBasePath: ctx.snapshot.panelWebBasePath,
        panelUsername: ctx.snapshot.panelUsername,
        panelPassword: ctx.snapshot.panelPassword,
        deployedAt: 2,
        note: 'ok',
      };
      await secrets.put(JSON.stringify(ctx.snapshot), ctx.ref);
      return ready;
    });
    internals.replicateClientsToParallelMain = vi.fn(async () => 1);
    return { deploy, stored, baseSnapshot, execScript, exec, internals, store, secrets, servers };
  }

  it('copies shared keys into a separate panel snapshot, allows both IPs on AUX and keeps the primary snapshot intact', async () => {
    const { deploy, stored, baseSnapshot, internals, exec, execScript } = setup();
    const result = await deploy.deployParallelMain(PARALLEL_MAIN.id);

    expect(result.serverId).toBe(PARALLEL_MAIN.id);
    const parallelRef = parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id);
    const savedParallel = JSON.parse(stored.get(parallelRef)!) as DeploymentSecrets;
    expect(savedParallel.mainServerId).toBe(PARALLEL_MAIN.id);
    expect(savedParallel.clientUuid).toBe(baseSnapshot.clientUuid);
    expect(savedParallel.clientPrivateKey).toBe(baseSnapshot.clientPrivateKey);
    expect(savedParallel.clientPublicKey).toBe(baseSnapshot.clientPublicKey);
    expect(savedParallel.clientShortId).toBe(baseSnapshot.clientShortId);
    expect(savedParallel.auxUuid).toBe(baseSnapshot.auxUuid);
    expect(savedParallel.auxPublicKey).toBe(baseSnapshot.auxPublicKey);
    expect(savedParallel.panelUsername).not.toBe(baseSnapshot.panelUsername);
    expect(savedParallel.panelPassword).not.toBe(baseSnapshot.panelPassword);
    expect(JSON.parse(stored.get(`cascade-deploy-${CASCADE_ID}`)!).mainServerId).toBe(PRIMARY_MAIN.id);

    const stage2Ctx = vi.mocked(internals.deployMainOnlyWithContext).mock.calls[0]![0];
    const stage3Ctx = vi.mocked(internals.deployStage3WithContext).mock.calls[0]![0];
    expect(stage2Ctx.primary).toBe(false);
    expect(stage2Ctx.ref).toBe(parallelRef);
    expect(stage3Ctx.ref).toBe(parallelRef);
    expect(stage2Ctx.main.id).toBe(PARALLEL_MAIN.id);
    expect(internals.replicateClientsToParallelMain).toHaveBeenCalledWith(
      expect.objectContaining({ id: PRIMARY_MAIN.id }),
      expect.objectContaining({ id: PARALLEL_MAIN.id }),
    );

    const syncCommand = String(execScript.mock.calls[0]![1]);
    expect(syncCommand).toContain("allowed_ips=('203.0.113.10' '203.0.113.11')");
    const verifyCommand = String(exec.mock.calls[0]![1]);
    expect(verifyCommand).toContain("('203.0.113.10' '203.0.113.11')");
  });

  it('rolls AUX firewall back to only the previous MAIN and marks the server degraded when deployment fails', async () => {
    const { deploy, internals, execScript, store } = setup();
    vi.mocked(internals.deployMainOnlyWithContext).mockRejectedValueOnce(new Error('panel install failed'));

    await expect(deploy.deployParallelMain(PARALLEL_MAIN.id)).rejects.toThrow(/Параллельный MAIN не подключён/);
    expect(execScript).toHaveBeenCalledTimes(2);
    expect(String(execScript.mock.calls[0]![1])).toContain("('203.0.113.10' '203.0.113.11')");
    expect(String(execScript.mock.calls[1]![1])).toContain("allowed_ips=('203.0.113.10')");
    expect(store.updateServerStatus).toHaveBeenCalledWith(PARALLEL_MAIN.id, 'degraded', 'panel install failed');
  });

  it('detach removes only the parallel IP from AUX and deletes its snapshot', async () => {
    const { deploy, stored, execScript, store } = setup();
    const parallelRef = parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id);
    stored.set(parallelRef, JSON.stringify(readySnapshot(PARALLEL_MAIN.id)));
    await deploy.detachParallelMain(PARALLEL_MAIN.id);

    const syncCommand = String(execScript.mock.calls[0]![1]);
    expect(syncCommand).toContain("allowed_ips=('203.0.113.10')");
    expect(syncCommand).not.toContain("'203.0.113.11'");
    expect(stored.has(parallelRef)).toBe(false);
    expect(store.setServerRole).toHaveBeenCalledWith(PARALLEL_MAIN.id, 'retired');
    expect(store.updateServerStatus).toHaveBeenCalledWith(PARALLEL_MAIN.id, 'retired');
    expect(stored.has(`cascade-deploy-${CASCADE_ID}`)).toBe(true);
  });

  it('re-copies clients to an attached parallel MAIN after verifying both MAINs are allowed on AUX', async () => {
    const { deploy, stored, internals, exec } = setup();
    const parallelRef = parallelMainSecretRef(CASCADE_ID, PARALLEL_MAIN.id);
    stored.set(parallelRef, JSON.stringify(readySnapshot(PARALLEL_MAIN.id)));
    vi.mocked(internals.replicateClientsToParallelMain).mockResolvedValueOnce(3);

    const result = await deploy.syncParallelMainClients(PARALLEL_MAIN.id);
    expect(result).toEqual({ syncedClients: 3 });
    expect(String(exec.mock.calls[0]![1])).toContain("('203.0.113.10' '203.0.113.11')");
    expect(internals.replicateClientsToParallelMain).toHaveBeenCalledWith(
      expect.objectContaining({ id: PRIMARY_MAIN.id }),
      expect.objectContaining({ id: PARALLEL_MAIN.id }),
    );
  });
});
