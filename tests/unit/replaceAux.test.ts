import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {
  AppSettings,
  AuxDeployState,
  CascadeRecord,
  CascadeSettings,
  PreflightReport,
  ServerRecord,
  SniProbeResult,
  SniScanResult,
  Stage3DeployState
} from '@shared/types';
import { DEFAULT_APP_SETTINGS } from '@shared/types';
import {
  DEPLOY_SECRET_PREFIX,
  DeployService,
  MainOutboundSwitchError,
  type DeploymentSecrets
} from '@main/services/deployService';
import { PanelApiClient, type PanelInbound } from '@main/services/panelApiClient';
import type { SecretStore } from '@main/services/secretStore';
import type { SshService } from '@main/services/sshService';
import type { SniScannerService } from '@main/services/sniScanner';
import type { Store } from '@main/services/store';
import { buildAuxOutbound, buildClientInbound } from '@main/builders/mainCascade';

vi.mock('electron', () => ({
  app: { getPath: () => '' },
  safeStorage: {}
}));

afterEach(() => {
  vi.restoreAllMocks();
});

const MAIN_ID = '11111111-1111-4111-8111-111111111111';
const OLD_AUX_ID = '22222222-2222-4222-8222-222222222222';
const NEW_AUX_ID = '33333333-3333-4333-8333-333333333333';
const CASCADE_ID = '44444444-4444-4444-8444-444444444444';

const settings: CascadeSettings = {
  clientPort: 443,
  auxPort: 8443,
  panelPort: 2053,
  clientSni: 'timeweb.com',
  auxSni: 'www.microsoft.com',
  blockBittorrent: true,
  useGeoTags: true,
  dnsRouting: false,
  forceDirectDomains: [],
  forceAuxDomains: [],
  fallbackToMain: false
};

function auxStage(host: string): AuxDeployState {
  return {
    status: 'ready',
    version: 'v26.11.9',
    host,
    port: settings.auxPort,
    sni: settings.auxSni,
    startedAt: 1,
    finishedAt: 2,
    message: `AUX ${host} готов`
  };
}

function makePreflightReport(overrides: Partial<PreflightReport> = {}): PreflightReport {
  return {
    serverId: NEW_AUX_ID,
    ok: true,
    checks: [
      { key: 'root', label: 'Root-доступ', ok: true, value: 'uid=0' },
      { key: 'os', label: 'Операционная система', ok: true, value: 'Ubuntu 24.04 LTS (24.04)' },
      { key: 'arch', label: 'Архитектура', ok: true, value: 'amd64' },
      { key: 'resources', label: 'Ресурсы', ok: true, value: '2 vCPU · 2048 MiB RAM' },
      { key: 'swap', label: 'SWAP', ok: true, value: '1024 MiB' }
    ],
    osId: 'ubuntu',
    osName: 'Ubuntu 24.04 LTS',
    osVersion: '24.04',
    arch: 'amd64',
    virtualization: 'kvm',
    sshPort: 22,
    cpuCount: 2,
    memoryMb: 2048,
    swapMb: 1024,
    diskFreeGb: 15,
    diskTotalGb: 20,
    diskDeviceGb: 20,
    diskFsTotalGib: 20,
    listeningPorts: [],
    xrayInstalled: false,
    xuiInstalled: false,
    ...overrides
  };
}

const SNI_SUCCESS_OUTPUT = [
  'SNI_PROBE_DNS=104.18.26.120',
  'SNI_PROBE_TLS=TLSv1.3',
  'SNI_PROBE_ALPN=h2',
  'SNI_PROBE_VERIFY=Verify return code: 0 (ok)',
  'SNI_PROBE_SUBJECT=CN=www.microsoft.com',
  'SNI_PROBE_ISSUER=CN=Test CA',
  'SNI_PROBE_NOT_AFTER=Dec 31 23:59:59 2027 GMT',
  'SNI_PROBE_LATENCY_MS=42',
  'SNI_PROBE_LATENCY_SAMPLES=40,42,44',
  'SNI_PROBE_SUCCESS_COUNT=3',
  'SNI_PROBE_ATTEMPT_COUNT=3',
  'SNI_PROBE_EXIT=0',
  'SNI_PROBE_DIAGNOSTICS='
].join('\n');

const SNI_FAILED_OUTPUT = [
  'SNI_PROBE_DNS=104.18.26.120',
  'SNI_PROBE_TLS=',
  'SNI_PROBE_ALPN=',
  'SNI_PROBE_VERIFY=',
  'SNI_PROBE_SUBJECT=',
  'SNI_PROBE_ISSUER=',
  'SNI_PROBE_NOT_AFTER=',
  'SNI_PROBE_LATENCY_MS=0',
  'SNI_PROBE_LATENCY_SAMPLES=0,0,0',
  'SNI_PROBE_SUCCESS_COUNT=0',
  'SNI_PROBE_ATTEMPT_COUNT=3',
  'SNI_PROBE_EXIT=1',
  'SNI_PROBE_DIAGNOSTICS=connect: Connection refused'
].join('\n');

function makeHarness(options: { scanner?: SniScannerService } = {}) {
  const main: ServerRecord = {
    id: MAIN_ID,
    label: 'MAIN',
    role: 'main',
    host: '203.0.113.10',
    sshPort: 22,
    sshUser: 'root',
    hostKeyFingerprint: 'fp-main',
    status: 'ready',
    createdAt: 1,
    hasPassword: true
  };
  const oldAux: ServerRecord = {
    id: OLD_AUX_ID,
    label: 'AUX',
    role: 'aux',
    host: '203.0.113.20',
    sshPort: 22,
    sshUser: 'root',
    hostKeyFingerprint: 'fp-old-aux',
    status: 'ready',
    createdAt: 2,
    hasPassword: true
  };
  const newAux: ServerRecord = {
    id: NEW_AUX_ID,
    label: 'AUX standby',
    role: 'aux-standby',
    host: '203.0.113.21',
    sshPort: 22,
    sshUser: 'root',
    hostKeyFingerprint: 'fp-new-aux',
    status: 'new',
    createdAt: 3,
    hasPassword: true
  };

  let cascade: CascadeRecord = {
    id: CASCADE_ID,
    name: 'Test',
    mainServerId: MAIN_ID,
    auxServerId: OLD_AUX_ID,
    settings: structuredClone(settings),
    status: 'ready',
    createdAt: 1
  };
  const servers = new Map<string, ServerRecord>([
    [MAIN_ID, main],
    [OLD_AUX_ID, oldAux],
    [NEW_AUX_ID, newAux]
  ]);
  const events: Array<{ level: string; title: string; message: string }> = [];
  const appSettings: AppSettings = {
    ...DEFAULT_APP_SETTINGS,
    serverSideCoverAuto: false,
    autoCoverTarget: false
  };
  const store = {
    getCascade: () => cascade,
    getServer: (id: string) => {
      const server = servers.get(id);
      return server ? { ...server } : undefined;
    },
    listServers: () => [...servers.values()].map((server) => ({ ...server })),
    saveCascade: (mainServerId: string, auxServerId: string, nextSettings: CascadeSettings) => {
      cascade = {
        ...cascade,
        mainServerId,
        auxServerId,
        settings: structuredClone(nextSettings),
        status: 'draft'
      };
      return cascade;
    },
    updateCascadeStatus: (id: string, status: CascadeRecord['status']) => {
      if (id === cascade.id) cascade = { ...cascade, status };
    },
    setServerRole: (id: string, role: ServerRecord['role']) => {
      const server = servers.get(id);
      if (server) server.role = role;
    },
    updateServerStatus: (id: string, status: ServerRecord['status'], error?: string) => {
      const server = servers.get(id);
      if (!server) return;
      server.status = status;
      server.lastError = error;
    },
    addEvent: (level: string, title: string, message: string) => {
      events.push({ level, title, message });
    },
    getSettings: () => appSettings,
    saveSettings: (next: AppSettings) => {
      Object.assign(appSettings, next);
    }
  };
  const ssh = {
    exec: vi.fn(async (_id: string, _command: string, _timeoutMs?: number) => ({ stdout: '', stderr: '', code: 0 })),
    execScript: vi.fn(async (
      _id: string,
      script: string,
      _timeoutMs?: number,
      _options?: { allowNonZeroExit?: boolean }
    ) => {
      if (script.includes('systemctl stop cascade-cover-auto.service')) {
        return { stdout: 'CASCADE_AGENT_PAUSED=1', stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AUX_AGENT_CLEANED')) {
        return { stdout: 'CASCADE_AUX_AGENT_CLEANED=1', stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    }),
    withLocalForward: vi.fn(async (
      _id: string,
      _port: number,
      callback: (origin: string) => Promise<unknown>
    ) => callback('http://127.0.0.1:2053')),
    preflight: vi.fn(async (_id: string) => makePreflightReport()),
    applyScriptAndVerify: vi.fn(async () => 'CASCADE_HARDENING_OK'),
    hostKnownHostsLine: vi.fn(async (id: string) => `known-host-${id} ssh-ed25519 AAAA`)
  };
  const secretRef = `${DEPLOY_SECRET_PREFIX}${CASCADE_ID}`;
  const initialSnapshot: DeploymentSecrets = {
    schema: 1,
    cascadeId: CASCADE_ID,
    mainServerId: MAIN_ID,
    auxServerId: OLD_AUX_ID,
    clientUuid: '55555555-5555-4555-8555-555555555555',
    clientPrivateKey: 'client-private-key',
    clientPublicKey: 'client-public-key-0123456789',
    clientShortId: '0123456789abcdef',
    auxUuid: '66666666-6666-4666-8666-666666666666',
    auxPrivateKey: 'aux-private-key',
    auxPublicKey: 'aux-public-key-0123456789abc',
    auxShortId: 'fedcba9876543210',
    panelUsername: 'panel-user',
    panelPassword: 'panel-password',
    panelWebBasePath: 'panel-path',
    createdAt: 1,
    auxStage: auxStage(oldAux.host),
    mainStage: {
      status: 'ready',
      version: 'v3.12.0',
      host: main.host,
      panelPort: settings.panelPort,
      clientPort: settings.clientPort,
      startedAt: 1,
      finishedAt: 2,
      message: 'MAIN готов'
    },
    deployInfo: {
      status: 'ready',
      clientLink: 'vless://hidden',
      clientQr: 'data:image/png;base64,hidden',
      clientUuid: '55555555-5555-4555-8555-555555555555',
      mainHost: main.host,
      clientPort: settings.clientPort,
      auxHost: oldAux.host,
      auxPort: settings.auxPort,
      panelPort: settings.panelPort,
      panelBasePath: 'panel-path',
      panelUsername: 'panel-user',
      panelPassword: 'panel-password',
      deployedAt: 3,
      note: 'ready'
    },
    stage3: {
      status: 'ready',
      host: main.host,
      auxHost: oldAux.host,
      clientPort: settings.clientPort,
      settingsHash: createHash('sha256').update(JSON.stringify(settings)).digest('hex'),
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 готов'
    }
  };
  const secretsMap = new Map<string, string>([[secretRef, JSON.stringify(initialSnapshot)]]);
  const secrets = {
    isPersistentEncryptionAvailable: vi.fn(async () => true),
    get: vi.fn(async (ref: string) => secretsMap.get(ref)),
    put: vi.fn(async (value: string, ref = 'generated') => {
      secretsMap.set(ref, value);
      return ref;
    })
  };
  const deploy = new DeployService(
    store as unknown as Store,
    ssh as unknown as SshService,
    secrets as unknown as SecretStore,
    () => undefined,
    options.scanner
  );
  const internals = deploy as unknown as {
    applyMainAuxOutboundHost: ReturnType<typeof vi.fn>;
    verifyAuxDirectDataPath: ReturnType<typeof vi.fn>;
  };

  return {
    deploy,
    internals,
    secrets,
    secretsMap,
    secretRef,
    initialSnapshot,
    store,
    servers,
    events,
    ssh,
    cascade: () => cascade
  };
}

function readSnapshot(secretsMap: Map<string, string>, ref: string): DeploymentSecrets {
  return JSON.parse(secretsMap.get(ref)!) as DeploymentSecrets;
}

function mockAuxStageSuccess(
  deploy: DeployService,
  harness: ReturnType<typeof makeHarness>,
  options: { auxId?: string; retiredId?: string; host?: string } = {}
): AuxDeployState {
  const auxId = options.auxId ?? NEW_AUX_ID;
  const retiredId = options.retiredId ?? OLD_AUX_ID;
  const host = options.host ?? harness.servers.get(auxId)?.host ?? '203.0.113.21';
  const state = auxStage(host);
  vi.spyOn(
    deploy as unknown as { verifyAuxDirectDataPath: () => Promise<{ auxEgressIp: string; clientChainIp: string }> },
    'verifyAuxDirectDataPath'
  ).mockResolvedValue({ auxEgressIp: host, clientChainIp: host });
  vi.spyOn(deploy, 'deployAuxOnly').mockImplementation(async () => {
    expect(harness.cascade().auxServerId).toBe(auxId);
    expect(harness.servers.get(retiredId)?.role).toBe('retired');
    expect(harness.servers.get(auxId)?.role).toBe('aux');
    const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(snapshot.auxServerId).toBe(auxId);
    expect(snapshot.auxStage).toBeUndefined();
    expect(snapshot.auxUuid).toBe(harness.initialSnapshot.auxUuid);
    expect(snapshot.auxPrivateKey).toBe(harness.initialSnapshot.auxPrivateKey);
    expect(snapshot.auxPublicKey).toBe(harness.initialSnapshot.auxPublicKey);
    expect(snapshot.auxShortId).toBe(harness.initialSnapshot.auxShortId);
    expect(snapshot.clientUuid).toBe(harness.initialSnapshot.clientUuid);
    snapshot.auxStage = state;
    harness.secretsMap.set(harness.secretRef, JSON.stringify(snapshot));
    return state;
  });
  return state;
}

/** Simulate a completed AUX replacement: NEW_AUX is active and OLD_AUX is retired. */
function setupReturnedAuxState(harness: ReturnType<typeof makeHarness>): void {
  const oldAux = harness.servers.get(OLD_AUX_ID)!;
  const newAux = harness.servers.get(NEW_AUX_ID)!;
  oldAux.role = 'retired';
  oldAux.status = 'retired';
  newAux.role = 'aux';
  newAux.status = 'ready';
  harness.store.saveCascade(MAIN_ID, NEW_AUX_ID, settings);
  harness.store.updateCascadeStatus(CASCADE_ID, 'ready');
  const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
  snapshot.auxServerId = NEW_AUX_ID;
  snapshot.auxStage = auxStage(newAux.host);
  snapshot.deployInfo = { ...snapshot.deployInfo!, auxHost: newAux.host };
  snapshot.stage3 = { ...snapshot.stage3!, auxHost: newAux.host };
  harness.secretsMap.set(harness.secretRef, JSON.stringify(snapshot));
}

function stubAuxPrecheckCommands(
  harness: ReturnType<typeof makeHarness>,
  options: {
    listening?: boolean;
    xrayVersion?: string;
    tcp?: boolean;
    icmp?: boolean;
    sniOutput?: string;
    opensslOk?: boolean;
    egressIp?: string;
    dataPathIp?: string;
  } = {}
): void {
  const listening = options.listening ?? false;
  const egressIp = options.egressIp ?? '203.0.113.21';
  harness.ssh.preflight.mockResolvedValue(
    makePreflightReport({
      listeningPorts: listening ? [String(settings.auxPort)] : [],
      xrayInstalled: (options.xrayVersion ?? 'none') !== 'none'
    })
  );
  harness.ssh.exec.mockImplementation(async (_serverId: string, command: string) => {
    if (command.includes('api.ipify.org')) {
      return { stdout: `${egressIp}\n`, stderr: '', code: 0 };
    }
    if (command.includes('INSTALLED_XRAY_VERSION')) {
      return { stdout: `INSTALLED_XRAY_VERSION=${options.xrayVersion ?? 'none'}\n`, stderr: '', code: 0 };
    }
    if (command.includes("ss -ltnp 'sport = :")) {
      return {
        stdout: listening ? 'LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("xray",pid=1,fd=3))\n' : '',
        stderr: '',
        code: 0
      };
    }
    if (command.includes('openssl s_client')) {
      return {
        stdout: options.opensslOk === false ? 'Protocol : TLSv1.2\n' : 'Protocol : TLSv1.3\nALPN protocol: h2\n',
        stderr: '',
        code: 0
      };
    }
    if (command.includes('AUX_NET_TCP')) {
      return {
        stdout: `AUX_NET_TCP=${(options.tcp ?? true) ? 1 : 0}\nAUX_NET_ICMP=${(options.icmp ?? true) ? 1 : 0}\n`,
        stderr: '',
        code: 0
      };
    }
    return { stdout: '', stderr: '', code: 0 };
  });
  harness.ssh.execScript.mockImplementation(async (_serverId: string, script: string) => {
    if (script.includes('CASCADE_AUX_E2E_OK')) {
      return {
        stdout: `CASCADE_AUX_E2E_CLIENT_IP=${options.dataPathIp ?? egressIp}\nCASCADE_AUX_E2E_OK=1\n`,
        stderr: '',
        code: 0
      };
    }
    if (script.includes('SNI_PROBE_')) {
      return { stdout: options.sniOutput ?? SNI_SUCCESS_OUTPUT, stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_AUX_AGENT_CLEANED')) {
      return { stdout: 'CASCADE_AUX_AGENT_CLEANED=1', stderr: '', code: 0 };
    }
    return { stdout: '', stderr: '', code: 0 };
  });
}

describe('replaceAuxServer', () => {
  it('prepares the new AUX, switches MAIN outbound, verifies Stage 3, and retires the old AUX', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    const preparedState = mockAuxStageSuccess(deploy, harness);
    internals.applyMainAuxOutboundHost = vi.fn(async (
      _main: ServerRecord,
      _oldAux: ServerRecord,
      _newAux: ServerRecord,
      panelPort: number,
      snapshot: DeploymentSecrets
    ) => {
      expect(panelPort).toBe(settings.panelPort);
      expect(snapshot.auxServerId).toBe(NEW_AUX_ID);
      expect(snapshot.auxUuid).toBe(harness.initialSnapshot.auxUuid);
    });
    const stage3State: Stage3DeployState = {
      status: 'ready',
      host: '203.0.113.10',
      auxHost: '203.0.113.21',
      clientPort: settings.clientPort,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 проверен'
    };
    const stage3Spy = vi.spyOn(deploy, 'deployStage3').mockImplementation(async () => {
      const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
      expect(snapshot.deployInfo?.auxHost).toBe('203.0.113.21');
      expect(snapshot.stage3?.auxHost).toBe('203.0.113.20');
      return stage3State;
    });
    const poolSpy = vi.spyOn(deploy, 'saveCoverPoolOnMain').mockResolvedValue(true);

    const result = await deploy.replaceAuxServer(NEW_AUX_ID);

    expect(result).toEqual({ aux: preparedState, stage3: stage3State });
    expect(internals.verifyAuxDirectDataPath).toHaveBeenCalledTimes(1);
    expect(internals.applyMainAuxOutboundHost).toHaveBeenCalledTimes(1);
    expect(internals.verifyAuxDirectDataPath.mock.invocationCallOrder[0]!).toBeLessThan(
      internals.applyMainAuxOutboundHost.mock.invocationCallOrder[0]!
    );
    expect(internals.applyMainAuxOutboundHost.mock.invocationCallOrder[0]!).toBeLessThan(
      stage3Spy.mock.invocationCallOrder[0]!
    );
    expect(poolSpy).toHaveBeenCalledTimes(1);
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.ssh.execScript).toHaveBeenCalledWith(
      OLD_AUX_ID,
      expect.stringContaining('CASCADE_AUX_AGENT_CLEANED'),
      30000,
      { allowNonZeroExit: true }
    );
    const finalSnapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(finalSnapshot.auxServerId).toBe(NEW_AUX_ID);
    expect(finalSnapshot.auxUuid).toBe(harness.initialSnapshot.auxUuid);
    expect(finalSnapshot.clientUuid).toBe(harness.initialSnapshot.clientUuid);
    expect(finalSnapshot.deployInfo?.auxHost).toBe('203.0.113.21');
    expect(harness.events.some((event) => event.level === 'success' && event.title === 'Замена AUX')).toBe(true);
  });

  it('rescans SNI neighbors and updates the pool after AUX replacement', async () => {
    const scanResults: SniScanResult[] = [
      {
        ip: '203.0.113.30', domain: 'fresh-slow.example', tls: 'TLSv1.3', alpn: 'h2',
        curve: 'X25519', certDomain: 'fresh-slow.example', issuer: 'Test CA', latencyMs: 30
      },
      {
        ip: '203.0.113.31', domain: 'fresh-fast.example', tls: 'TLSv1.3', alpn: 'h2',
        curve: 'X25519', certDomain: 'fresh-fast.example', issuer: 'Test CA', latencyMs: 15
      }
    ];
    const scan = vi.fn(async (cidr: string, onProgress: (progress: any) => void) => {
      onProgress({ cidr, scanned: 256, total: 256, found: scanResults.length });
      return scanResults;
    });
    const scanner = { scan, cancel: vi.fn() } as unknown as SniScannerService;
    const harness = makeHarness({ scanner });
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    internals.applyMainAuxOutboundHost = vi.fn(async () => undefined);
    vi.spyOn(deploy, 'deployStage3').mockResolvedValue({
      status: 'ready',
      host: '203.0.113.10',
      auxHost: '203.0.113.21',
      clientPort: settings.clientPort,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 проверен'
    });
    const probe = (serverId: string, domain: string, latencyMs: number): SniProbeResult => ({
      serverId,
      serverLabel: serverId,
      sni: domain,
      ok: true,
      dnsAddresses: [],
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
      certificateVerified: true,
      verification: 'Verify return code: 0 (ok)',
      certificateSubject: domain,
      certificateIssuer: 'Test CA',
      certificateNotAfter: '',
      latencyMs,
      latencySamplesMs: [latencyMs],
      successCount: 3,
      attemptCount: 3,
      diagnostics: null,
      message: 'ok',
      checkedAt: 1
    });
    const probeBatch = vi.spyOn(deploy, 'probeSniBatch').mockImplementation(async (serverId, domains) =>
      domains.map((domain) => probe(serverId, domain, domain.includes('fast') ? 10 : 25))
    );
    const originalExecScript = harness.ssh.execScript.getMockImplementation();
    harness.ssh.execScript.mockImplementation(async (serverId, script, timeout, opts) => {
      if (script.includes('CASCADE_COVER_POOL_SAVED=1')) {
        return { stdout: 'CASCADE_COVER_POOL_SAVED=1\n', stderr: '', code: 0 };
      }
      return originalExecScript!(serverId, script, timeout, opts);
    });

    await deploy.replaceAuxServer(NEW_AUX_ID);

    expect(scan).toHaveBeenCalledTimes(1);
    expect(scan).toHaveBeenCalledWith('203.0.113.0/24', expect.any(Function));
    expect(probeBatch).toHaveBeenCalledWith(MAIN_ID, ['fresh-fast.example', 'fresh-slow.example']);
    expect(probeBatch).toHaveBeenCalledWith(NEW_AUX_ID, ['fresh-fast.example', 'fresh-slow.example']);
    expect(harness.cascade().settings.coverTargetCandidates).toEqual([
      'fresh-fast.example',
      'fresh-slow.example'
    ]);
    const poolCall = harness.ssh.execScript.mock.calls.find(([, script]) =>
      String(script).includes('CASCADE_COVER_POOL_SAVED=1')
    );
    expect(poolCall).toBeTruthy();
    const encoded = String(poolCall![1]).match(/<<'CASCADE_POOL_EOF'\n([^\n]+)\nCASCADE_POOL_EOF/)?.[1] ?? '';
    const pool = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')) as { candidates: string[] };
    expect(pool.candidates).toEqual(expect.arrayContaining(['fresh-fast.example', 'fresh-slow.example', 'timeweb.com']));
    expect(harness.events.some((event) =>
      event.level === 'success' && event.title === 'Скан SNI после смены AUX'
    )).toBe(true);
  });

  it('returns the cascade to a retired old AUX and retires the current AUX', async () => {
    const harness = makeHarness();
    setupReturnedAuxState(harness);
    const { deploy, internals } = harness;
    const preparedState = mockAuxStageSuccess(deploy, harness, {
      auxId: OLD_AUX_ID,
      retiredId: NEW_AUX_ID,
      host: '203.0.113.20'
    });
    internals.applyMainAuxOutboundHost = vi.fn(async (
      _main: ServerRecord,
      oldAux: ServerRecord,
      newAux: ServerRecord,
      panelPort: number,
      snapshot: DeploymentSecrets
    ) => {
      expect(oldAux.id).toBe(NEW_AUX_ID);
      expect(newAux.id).toBe(OLD_AUX_ID);
      expect(panelPort).toBe(settings.panelPort);
      expect(snapshot.auxServerId).toBe(OLD_AUX_ID);
      expect(snapshot.auxUuid).toBe(harness.initialSnapshot.auxUuid);
    });
    const stage3State: Stage3DeployState = {
      status: 'ready',
      host: '203.0.113.10',
      auxHost: '203.0.113.20',
      clientPort: settings.clientPort,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 проверен'
    };
    vi.spyOn(deploy, 'deployStage3').mockResolvedValue(stage3State);
    vi.spyOn(deploy, 'saveCoverPoolOnMain').mockResolvedValue(true);

    const result = await deploy.replaceAuxServer(OLD_AUX_ID);

    expect(result).toEqual({ aux: preparedState, stage3: stage3State });
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: OLD_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.ssh.execScript).toHaveBeenCalledWith(
      NEW_AUX_ID,
      expect.stringContaining('CASCADE_AUX_AGENT_CLEANED'),
      30000,
      { allowNonZeroExit: true }
    );
    const finalSnapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(finalSnapshot.auxServerId).toBe(OLD_AUX_ID);
    expect(finalSnapshot.auxUuid).toBe(harness.initialSnapshot.auxUuid);
    expect(finalSnapshot.clientUuid).toBe(harness.initialSnapshot.clientUuid);
    expect(finalSnapshot.deployInfo?.auxHost).toBe('203.0.113.20');
    expect(harness.events.some((event) => event.level === 'success' && event.title === 'Замена AUX')).toBe(true);
  });

  it('restores the current AUX and keeps a retired return candidate selectable when Stage 1 fails', async () => {
    const harness = makeHarness();
    setupReturnedAuxState(harness);
    const before = readSnapshot(harness.secretsMap, harness.secretRef);
    const { deploy, internals } = harness;
    vi.spyOn(deploy, 'deployAuxOnly').mockRejectedValue(new Error('return preflight failed'));
    internals.applyMainAuxOutboundHost = vi.fn();

    await expect(deploy.replaceAuxServer(OLD_AUX_ID)).rejects.toThrow(/оставлен на старом AUX/);

    expect(internals.applyMainAuxOutboundHost).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'degraded' });
    expect(harness.servers.get(OLD_AUX_ID)?.lastError).toContain('return preflight failed');
    expect(readSnapshot(harness.secretsMap, harness.secretRef)).toEqual(before);
  });

  it('rolls back selection and roles when Stage 1 on the new AUX fails', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    vi.spyOn(deploy, 'deployAuxOnly').mockRejectedValue(new Error('preflight failed'));
    internals.applyMainAuxOutboundHost = vi.fn();

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/оставлен на старом AUX/);

    expect(internals.applyMainAuxOutboundHost).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: OLD_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({
      role: 'aux',
      status: 'ready',
      lastError: undefined
    });
    expect(harness.servers.get(NEW_AUX_ID)?.role).toBe('aux-standby');
    expect(harness.servers.get(NEW_AUX_ID)?.status).toBe('degraded');
    expect(harness.servers.get(NEW_AUX_ID)?.lastError).toContain('preflight failed');
    expect(readSnapshot(harness.secretsMap, harness.secretRef)).toEqual(harness.initialSnapshot);
  });

  it('returns the cascade to the old AUX when MAIN outbound switch fails and rollback is confirmed', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    internals.applyMainAuxOutboundHost = vi.fn(async () => {
      throw new MainOutboundSwitchError('MAIN → AUX probe failed', true);
    });

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/каскад оставлен на старом AUX/);

    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: OLD_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(NEW_AUX_ID)?.role).toBe('aux-standby');
    expect(harness.servers.get(NEW_AUX_ID)?.status).toBe('degraded');
    expect(harness.servers.get(NEW_AUX_ID)?.lastError).toContain('MAIN → AUX probe failed');
    expect(readSnapshot(harness.secretsMap, harness.secretRef)).toEqual(harness.initialSnapshot);
  });

  it('keeps the new AUX in the cascade and requires manual MAIN verification when rollback is unconfirmed', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    internals.applyMainAuxOutboundHost = vi.fn(async () => {
      throw new MainOutboundSwitchError('rollback could not be verified', false);
    });

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/проверьте MAIN вручную/);

    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'incomplete'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.servers.get(NEW_AUX_ID)?.role).toBe('aux');
    expect(harness.servers.get(NEW_AUX_ID)?.status).toBe('degraded');
    const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(snapshot.auxServerId).toBe(NEW_AUX_ID);
    expect(snapshot.auxStage?.host).toBe('203.0.113.21');
    expect(snapshot.deployInfo?.auxHost).toBe('203.0.113.21');
  });

  it('returns the cascade to the old AUX when real data flow to the new AUX fails before the MAIN switch', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    internals.verifyAuxDirectDataPath = vi.fn(async () => {
      throw new Error('data path failed');
    });
    internals.applyMainAuxOutboundHost = vi.fn();

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/не прошёл проверку данных/);

    expect(internals.applyMainAuxOutboundHost).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: OLD_AUX_ID,
      status: 'ready'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(NEW_AUX_ID)?.role).toBe('aux-standby');
    expect(harness.servers.get(NEW_AUX_ID)?.status).toBe('degraded');
    expect(harness.servers.get(NEW_AUX_ID)?.lastError).toContain('data path failed');
    expect(readSnapshot(harness.secretsMap, harness.secretRef)).toEqual(harness.initialSnapshot);
  });

  it('keeps the cascade on the new AUX when Stage 3 fails after the switch', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    internals.applyMainAuxOutboundHost = vi.fn(async () => undefined);
    let snapshotSeenByStage3: DeploymentSecrets | undefined;
    vi.spyOn(deploy, 'deployStage3').mockImplementation(async () => {
      snapshotSeenByStage3 = readSnapshot(harness.secretsMap, harness.secretRef);
      throw new Error('E2E failed');
    });

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/Повторите Stage 3/);

    expect(snapshotSeenByStage3?.auxServerId).toBe(NEW_AUX_ID);
    expect(snapshotSeenByStage3?.deployInfo?.auxHost).toBe('203.0.113.21');
    expect(harness.cascade()).toMatchObject({
      auxServerId: NEW_AUX_ID,
      status: 'incomplete'
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux', status: 'degraded' });
    expect(harness.servers.get(NEW_AUX_ID)?.lastError).toContain('E2E failed');
  });

  it('pauses the cover-auto agent before MAIN mutations and resumes it after reinstalling for the new AUX', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    harness.store.getSettings().serverSideCoverAuto = true;
    mockAuxStageSuccess(deploy, harness);
    const order: string[] = [];
    internals.applyMainAuxOutboundHost = vi.fn(async () => {
      order.push('switch');
    });
    const stage3State: Stage3DeployState = {
      status: 'ready',
      host: '203.0.113.10',
      auxHost: '203.0.113.21',
      clientPort: settings.clientPort,
      settingsHash: 'hash',
      startedAt: 1,
      finishedAt: 2,
      rollbackConfirmed: true,
      message: 'Stage 3 проверен'
    };
    vi.spyOn(deploy, 'deployStage3').mockImplementation(async () => {
      order.push('stage3');
      return stage3State;
    });
    vi.spyOn(deploy, 'saveCoverPoolOnMain').mockResolvedValue(true);
    vi.spyOn(deploy, 'installCoverAutoAgent').mockImplementation(async () => {
      order.push('install-agent');
      const pause = (deploy as unknown as { coverAutoPause: Map<string, { depth: number }> }).coverAutoPause.get(MAIN_ID);
      expect(pause?.depth ?? 0).toBeGreaterThan(0);
      return {
        installed: true,
        active: true,
        agentVersion: 1,
        originalTarget: 'timeweb.com',
        currentTarget: 'timeweb.com',
        originalAuxSni: settings.auxSni,
        currentAuxSni: settings.auxSni,
        events: []
      };
    });
    harness.ssh.exec.mockImplementation(async (serverId: string, command: string) => {
      if (serverId === MAIN_ID && command.includes('systemctl start cascade-cover-auto.service')) {
        order.push('resume');
      }
      return { stdout: '', stderr: '', code: 0 };
    });
    harness.ssh.execScript.mockImplementation(async (serverId: string, script: string) => {
      if (serverId === MAIN_ID && script.includes('systemctl stop cascade-cover-auto.service')) {
        order.push('pause');
        return { stdout: 'CASCADE_AGENT_PAUSED=1', stderr: '', code: 0 };
      }
      if (serverId === OLD_AUX_ID && script.includes('CASCADE_AUX_AGENT_CLEANED')) {
        order.push('cleanup-old');
        return { stdout: 'CASCADE_AUX_AGENT_CLEANED=1', stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    });

    await deploy.replaceAuxServer(NEW_AUX_ID);

    expect(order).toEqual(['pause', 'switch', 'stage3', 'install-agent', 'cleanup-old', 'resume']);
  });

  it('resumes the cover-auto agent when the MAIN outbound switch fails and is rolled back', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    mockAuxStageSuccess(deploy, harness);
    const starts: string[] = [];
    harness.ssh.exec.mockImplementation(async (serverId: string, command: string) => {
      if (serverId === MAIN_ID && command.includes('systemctl start cascade-cover-auto.service')) {
        starts.push(command);
      }
      return { stdout: '', stderr: '', code: 0 };
    });
    internals.applyMainAuxOutboundHost = vi.fn(async () => {
      throw new MainOutboundSwitchError('MAIN → AUX probe failed', true);
    });

    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/каскад оставлен на старом AUX/);

    expect(starts).toHaveLength(1);
    expect(harness.cascade()).toMatchObject({ auxServerId: OLD_AUX_ID, status: 'ready' });
  });

  it('rejects a parallel AUX replacement and a replacement during an active deployment', async () => {
    const harness = makeHarness();
    const { deploy, internals } = harness;
    let entered!: () => void;
    const enteredDeploy = new Promise<void>((resolve) => { entered = resolve; });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    vi.spyOn(deploy, 'deployAuxOnly').mockImplementation(async () => {
      entered();
      await gate;
      throw new Error('deployAuxOnly stopped for the test');
    });
    internals.verifyAuxDirectDataPath = vi.fn();
    internals.applyMainAuxOutboundHost = vi.fn();

    const first = deploy.replaceAuxServer(NEW_AUX_ID);
    const firstOutcome = first.then(
      () => { throw new Error('ожидалось отклонение replaceAuxServer'); },
      (error: unknown) => error as Error
    );
    await enteredDeploy;
    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/уже выполняется/);
    release();
    expect((await firstOutcome).message).toMatch(/оставлен на старом AUX/);
    expect(internals.applyMainAuxOutboundHost).not.toHaveBeenCalled();

    harness.store.updateCascadeStatus(CASCADE_ID, 'deploying');
    await expect(deploy.replaceAuxServer(NEW_AUX_ID)).rejects.toThrow(/уже выполняет развёртывание/);
  });
});

function setupStage3Fixture(
  harness: ReturnType<typeof makeHarness>,
  options: { e2eFails?: boolean } = {}
) {
  const staleSettings: CascadeSettings = {
    ...settings,
    clientSni: 'timeweb.com',
    clientCoverTarget: 'kegli.taranov.online'
  };
  const actualTarget = 'timeweb.com';
  const newAux = harness.servers.get(NEW_AUX_ID)!;
  harness.servers.get(OLD_AUX_ID)!.role = 'retired';
  harness.servers.get(OLD_AUX_ID)!.status = 'retired';
  newAux.role = 'aux';
  newAux.status = 'degraded';
  harness.store.saveCascade(MAIN_ID, NEW_AUX_ID, staleSettings);
  harness.store.updateCascadeStatus(CASCADE_ID, 'incomplete');

  const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
  snapshot.auxServerId = NEW_AUX_ID;
  snapshot.auxStage = auxStage(newAux.host);
  snapshot.deployInfo = { ...snapshot.deployInfo!, status: 'ready', auxHost: newAux.host };
  snapshot.stage3 = {
    status: 'incomplete',
    host: '203.0.113.10',
    auxHost: newAux.host,
    clientPort: settings.clientPort,
    settingsHash: createHash('sha256').update(JSON.stringify(staleSettings)).digest('hex'),
    startedAt: 1,
    finishedAt: 2,
    rollbackConfirmed: false,
    message: 'Автоматический откат НЕ подтверждён'
  };
  harness.secretsMap.set(harness.secretRef, JSON.stringify(snapshot));

  // Legacy ready MAIN: enabled RAW inbound whose actual Reality cover
  // target differs from the stale cascade.settings.clientCoverTarget.
  const inbound = buildClientInbound({
    port: settings.clientPort,
    uuid: snapshot.clientUuid,
    privateKey: snapshot.clientPrivateKey,
    publicKey: snapshot.clientPublicKey,
    shortId: snapshot.clientShortId,
    sni: staleSettings.clientSni,
    targetHost: actualTarget,
    enabled: true
  });
  inbound.id = 7;
  (inbound.settings as Record<string, unknown>).clients = [
    { id: snapshot.clientUuid, email: 'cascade-first', enable: true }
  ];
  (inbound.streamSettings as Record<string, unknown>).network = 'raw';

  const initialTemplate = {
    outbounds: [
      { tag: 'direct', protocol: 'freedom' },
      { tag: 'blocked', protocol: 'blackhole' },
      buildAuxOutbound({
        host: newAux.host,
        port: staleSettings.auxPort,
        uuid: snapshot.auxUuid,
        publicKey: snapshot.auxPublicKey,
        shortId: snapshot.auxShortId,
        sni: staleSettings.auxSni
      })
    ]
  };
  let inboundState = structuredClone(inbound) as PanelInbound;
  let templateState: Record<string, unknown> = structuredClone(initialTemplate);
  let clientFlow = '';

  vi.spyOn(PanelApiClient.prototype, 'login').mockResolvedValue(undefined);
  vi.spyOn(PanelApiClient.prototype, 'getPanelSettings').mockResolvedValue({ subEnable: false, subPort: 0 });
  vi.spyOn(PanelApiClient.prototype, 'listInbounds').mockImplementation(async () => [structuredClone(inboundState)]);
  vi.spyOn(PanelApiClient.prototype, 'getAssembledConfig').mockImplementation(async () => ({
    ...structuredClone(templateState),
    inbounds: inboundState.enable === true ? [structuredClone(inboundState)] : []
  }));
  vi.spyOn(PanelApiClient.prototype, 'getXrayTemplate').mockImplementation(async () => ({
    template: structuredClone(templateState),
    outboundTestUrl: 'https://example.com'
  }));
  vi.spyOn(PanelApiClient.prototype, 'updateXrayTemplate').mockImplementation(async (template) => {
    templateState = structuredClone(template);
  });
  vi.spyOn(PanelApiClient.prototype, 'restartXray').mockResolvedValue(undefined);
  vi.spyOn(PanelApiClient.prototype, 'updateInbound').mockImplementation(async (id, next) => {
    expect(id).toBe(7);
    inboundState = { ...structuredClone(next), id } as PanelInbound;
  });
  vi.spyOn(PanelApiClient.prototype, 'setInboundEnabled').mockImplementation(async (id, enabled) => {
    expect(id).toBe(7);
    inboundState = { ...inboundState, enable: enabled };
  });
  vi.spyOn(PanelApiClient.prototype, 'updateClientFlow').mockImplementation(async (_email, _inboundId, flow) => {
    clientFlow = flow;
    const nextSettings = structuredClone(inboundState.settings) as Record<string, unknown>;
    const clients = Array.isArray(nextSettings.clients)
      ? nextSettings.clients as Array<Record<string, unknown>>
      : [];
    if (clients[0]) {
      if (flow) clients[0].flow = flow;
      else delete clients[0].flow;
    }
    nextSettings.clients = clients;
    inboundState.settings = nextSettings;
  });
  vi.spyOn(PanelApiClient.prototype, 'getClientByEmail').mockImplementation(async () => ({
    client: { id: 1, uuid: snapshot.clientUuid, email: 'cascade-first', flow: clientFlow },
    inboundIds: [7],
    usedTraffic: 0,
    traffic: { up: 0, down: 0 }
  }));

  const order: string[] = [];
  harness.ssh.preflight.mockResolvedValue(makePreflightReport());
  harness.ssh.exec.mockImplementation(async (serverId: string, command: string) => {
    if (serverId === MAIN_ID) {
      if (command.includes('openssl s_client')) {
        return { stdout: 'Protocol : TLSv1.3\nALPN protocol: h2\n', stderr: '', code: 0 };
      }
      if (command.includes('CASCADE_MAIN_CLIENT_FIREWALL_OK')) {
        return { stdout: 'CASCADE_MAIN_CLIENT_FIREWALL_OK=1\n', stderr: '', code: 0 };
      }
      if (command.includes('MAIN_CLIENT_LISTENER_OK')) {
        return { stdout: 'MAIN_CLIENT_LISTENER_OK=1\n', stderr: '', code: 0 };
      }
      if (command.includes('PANEL_PRIVATE=yes')) {
        return { stdout: 'PANEL_PRIVATE=yes\n', stderr: '', code: 0 };
      }
      if (command.includes('CASCADE_GEODATA_OK')) {
        return { stdout: 'CASCADE_GEODATA_OK\n', stderr: '', code: 0 };
      }
      if (command.includes('x-ui/bin/config.json')) {
        return { stdout: '', stderr: '', code: 0 };
      }
      if (command.includes('systemctl start cascade-cover-auto.service')) {
        order.push('resume-agent');
      }
      return { stdout: '', stderr: '', code: 0 };
    }
    if (serverId === NEW_AUX_ID) {
      if (command.includes('XRAY_VERSION=')) {
        return { stdout: 'XRAY_VERSION=26.11.9\nXRAY_SERVICE_USER=xray\n', stderr: '', code: 0 };
      }
      if (command.includes('AUX_FIREWALL_OK')) {
        return { stdout: 'AUX_FIREWALL_OK\n', stderr: '', code: 0 };
      }
      if (command.includes('api.ipify.org')) {
        return { stdout: '203.0.113.21\n', stderr: '', code: 0 };
      }
    }
    return { stdout: '', stderr: '', code: 0 };
  });
  harness.ssh.execScript.mockImplementation(async (serverId: string, script: string) => {
    if (serverId === MAIN_ID && script.includes('systemctl stop cascade-cover-auto.service')) {
      order.push('pause-agent');
      return { stdout: 'CASCADE_AGENT_PAUSED=1', stderr: '', code: 0 };
    }
    if (serverId === MAIN_ID && script.includes('CASCADE_STAGE3_E2E_CONFIG_EOF_4A9D7C')) {
      if (options.e2eFails) {
        return { stdout: '', stderr: 'CASCADE_E2E_EXIT=1 connection refused\n', code: 1 };
      }
      return { stdout: 'CASCADE_E2E_CLIENT_IP=203.0.113.21\nCASCADE_E2E_OK=1\n', stderr: '', code: 0 };
    }
    return { stdout: '', stderr: '', code: 0 };
  });

  return {
    staleSettings,
    actualTarget,
    snapshot,
    order,
    getInboundState: () => inboundState,
    getTemplateState: () => templateState
  };
}

describe('deployStage3 recovery and cover target sync', () => {
  it('recovers a previously ready cascade with legacy RAW inbound, uses the real cover target from the inbound, and syncs stale settings', async () => {
    const harness = makeHarness();
    const fixture = setupStage3Fixture(harness);

    const ready = await harness.deploy.deployStage3();

    expect(ready).toMatchObject({
      status: 'ready',
      auxHost: '203.0.113.21',
      rollbackConfirmed: true
    });
    expect(fixture.order).toEqual(['pause-agent', 'resume-agent']);
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'ready',
      settings: { clientSni: 'timeweb.com', clientCoverTarget: fixture.actualTarget }
    });
    expect(ready.settingsHash).toBe(
      createHash('sha256').update(JSON.stringify(harness.cascade().settings)).digest('hex')
    );
    expect(fixture.getInboundState()).toMatchObject({
      enable: true,
      streamSettings: {
        network: 'tcp',
        realitySettings: { target: 'timeweb.com:443' }
      }
    });
    const finalSnapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(finalSnapshot.stage3).toMatchObject({
      status: 'ready',
      auxHost: '203.0.113.21',
      rollbackConfirmed: true
    });
    expect(finalSnapshot.stage3?.settingsHash).toBe(ready.settingsHash);
    expect(finalSnapshot.clientUuid).toBe(fixture.snapshot.clientUuid);
    expect(finalSnapshot.clientPrivateKey).toBe(fixture.snapshot.clientPrivateKey);
    expect(finalSnapshot.clientShortId).toBe(fixture.snapshot.clientShortId);
    expect(finalSnapshot.auxUuid).toBe(fixture.snapshot.auxUuid);
    expect(harness.events.some((event) =>
      event.title === 'Stage 3: состояние MAIN проверено' &&
      event.message.includes('ранее готового каскада')
    )).toBe(true);
    expect(harness.events.some((event) => event.title === 'Cover target MAIN синхронизирован')).toBe(true);
  });

  it('confirms rollback of a legacy RAW ready cascade even when settings.clientCoverTarget is stale', async () => {
    const harness = makeHarness();
    const fixture = setupStage3Fixture(harness, { e2eFails: true });

    await expect(harness.deploy.deployStage3()).rejects.toThrow(/Предыдущая конфигурация восстановлена/);

    expect(fixture.order).toEqual(['pause-agent', 'resume-agent']);
    expect(fixture.getInboundState()).toMatchObject({
      enable: true,
      streamSettings: {
        network: 'raw',
        realitySettings: { target: 'timeweb.com:443' }
      }
    });
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'ready',
      settings: { clientCoverTarget: 'kegli.taranov.online' }
    });
    const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(snapshot.stage3).toMatchObject({
      status: 'incomplete',
      rollbackConfirmed: true
    });
    expect(snapshot.deployInfo).toMatchObject({ status: 'ready', auxHost: '203.0.113.21' });
    expect(harness.servers.get(MAIN_ID)?.status).toBe('ready');
    expect(harness.events.some((event) => event.title === 'Этап 3 не завершён' && event.level === 'warning')).toBe(true);
  });

  it('does not overwrite cascade settings from cover-auto status while the agent is paused', async () => {
    const harness = makeHarness();
    const paused = await harness.deploy.pauseCoverAutoAgent();
    expect(paused).toBe(true);
    const statusOutput = [
      'CASCADE_AGENT_ACTIVE=inactive',
      'CASCADE_AGENT_INSTALLED=1',
      'CASCADE_AGENT_VERSION=1',
      'CASCADE_AGENT_STATE_BEGIN',
      JSON.stringify({
        originalTarget: settings.clientSni,
        currentTarget: 'other.example.com',
        originalAuxSni: settings.auxSni,
        currentAuxSni: 'other-aux.example.com'
      }),
      'CASCADE_AGENT_STATE_END',
      'CASCADE_AGENT_EVENTS_BEGIN',
      '',
      'CASCADE_AGENT_EVENTS_END'
    ].join('\n');
    harness.ssh.execScript.mockImplementation(async (_serverId: string, script: string) => {
      if (script.includes('CASCADE_AGENT_STATE_BEGIN')) {
        return { stdout: statusOutput, stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    });
    const eventsBefore = harness.events.length;

    const status = await harness.deploy.getCoverAutoStatus();

    expect(status.currentTarget).toBe('other.example.com');
    expect(harness.cascade().settings.clientCoverTarget).toBeUndefined();
    expect(harness.cascade().settings.auxSni).toBe(settings.auxSni);
    expect(harness.events).toHaveLength(eventsBefore);
    await harness.deploy.resumeCoverAutoAgent();
  });
});

describe('rebootIfRequired', () => {
  it('waits for the kernel boot_id to change instead of trusting an early SSH response during shutdown', async () => {
    const harness = makeHarness();
    const main = harness.servers.get(MAIN_ID)!;
    main.status = 'provisioning';
    const calls: string[] = [];
    let bootPolls = 0;
    harness.ssh.exec.mockImplementation(async (_id: string, command: string) => {
      calls.push(command);
      if (command.includes('reboot-required')) {
        return { stdout: 'REBOOT=yes\n', stderr: '', code: 0 };
      }
      if (command.includes('cat /proc/sys/kernel/random/boot_id')) {
        bootPolls += 1;
        if (bootPolls === 1) return { stdout: 'boot-old\n', stderr: '', code: 0 };
        if (bootPolls === 2) return { stdout: 'boot-old\n', stderr: '', code: 0 };
        if (bootPolls === 3) throw new Error('SSH-соединение закрыто во время перезагрузки');
        return { stdout: 'boot-new\n', stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    });
    const internals = harness.deploy as unknown as {
      rebootIfRequired(server: ServerRecord, pollMs?: number, timeoutMs?: number): Promise<void>;
    };

    await internals.rebootIfRequired(main, 5, 1000);

    expect(bootPolls).toBe(4);
    expect(calls.some((command) => command.includes('systemctl reboot'))).toBe(true);
    expect(main.status).toBe('ready');
  });
});

describe('precheckAuxReplacement', () => {
  it('allows prechecking a retired old AUX for return to the cascade', async () => {
    const harness = makeHarness();
    setupReturnedAuxState(harness);
    stubAuxPrecheckCommands(harness, {
      listening: true,
      xrayVersion: '26.11.9',
      egressIp: '203.0.113.20'
    });

    const report = await harness.deploy.precheckAuxReplacement(OLD_AUX_ID);

    expect(report).toMatchObject({
      serverId: OLD_AUX_ID,
      serverLabel: 'AUX',
      host: '203.0.113.20',
      ok: true,
      dataPathChecked: true,
      egressIp: '203.0.113.20'
    });
    expect(report.message).toContain('данные через него идут');
    expect(harness.secrets.put).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({ auxServerId: NEW_AUX_ID, status: 'ready' });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
  });

  it('checks a clean candidate AUX read-only and warns that data flow is verified after Stage 1', async () => {
    const harness = makeHarness();
    stubAuxPrecheckCommands(harness, { listening: false });

    const report = await harness.deploy.precheckAuxReplacement(NEW_AUX_ID);

    expect(report).toMatchObject({
      serverId: NEW_AUX_ID,
      ok: true,
      dataPathChecked: false,
      egressIp: '203.0.113.21'
    });
    const byKey = new Map(report.checks.map((check) => [check.key, check]));
    expect(byKey.get('port')?.value).toBe('свободен');
    expect(byKey.get('xray-version')?.value).toBe('не установлен');
    expect(byKey.get('aux-sni')?.ok).toBe(true);
    expect(byKey.get('public-ip')?.value).toBe('203.0.113.21');
    expect(byKey.get('peer-ip')?.ok).toBe(true);
    expect(byKey.get('main-to-aux-network')?.ok).toBe(true);
    expect(byKey.get('aux-data-path')?.ok).toBe('warning');
    expect(byKey.get('aux-data-path')?.value).toContain('после Stage 1');
    expect(report.message).toContain('после Stage 1');
    expect(harness.secrets.put).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({ auxServerId: OLD_AUX_ID, status: 'ready' });
    expect(harness.servers.get(OLD_AUX_ID)?.role).toBe('aux');
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux-standby', status: 'new' });
    expect(harness.ssh.execScript.mock.calls.some(([, script]) => String(script).includes('CASCADE_AUX_E2E_OK'))).toBe(false);
  });

  it('verifies TLS and real data flow when the candidate AUX already runs Xray', async () => {
    const harness = makeHarness();
    stubAuxPrecheckCommands(harness, { listening: true, xrayVersion: '26.11.9' });

    const report = await harness.deploy.precheckAuxReplacement(NEW_AUX_ID);

    expect(report.ok).toBe(true);
    expect(report.dataPathChecked).toBe(true);
    expect(report.message).toContain('данные через него идут');
    const byKey = new Map(report.checks.map((check) => [check.key, check]));
    expect(byKey.get('port')?.value).toBe('слушается xray');
    expect(byKey.get('aux-tls')?.ok).toBe(true);
    expect(byKey.get('aux-data-path')?.ok).toBe(true);
    expect(byKey.get('aux-data-path')?.value).toContain('203.0.113.21');
    const directCall = harness.ssh.execScript.mock.calls.find(([, script]) =>
      String(script).includes('CASCADE_AUX_E2E_OK')
    );
    expect(directCall).toBeTruthy();
    expect(harness.secrets.put).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({ auxServerId: OLD_AUX_ID, status: 'ready' });
  });

  it('reports blocking precheck failures without changing servers or the cascade', async () => {
    const harness = makeHarness();
    stubAuxPrecheckCommands(harness, {
      listening: false,
      xrayVersion: '27.0.0',
      sniOutput: SNI_FAILED_OUTPUT,
      tcp: false,
      icmp: false
    });

    const report = await harness.deploy.precheckAuxReplacement(NEW_AUX_ID);

    expect(report.ok).toBe(false);
    expect(report.dataPathChecked).toBe(false);
    const byKey = new Map(report.checks.map((check) => [check.key, check]));
    expect(byKey.get('xray-version')?.ok).toBe(false);
    expect(byKey.get('xray-version')?.detail).toContain('понижение запрещено');
    expect(byKey.get('aux-sni')?.ok).toBe(false);
    expect(byKey.get('main-to-aux-network')?.ok).toBe(false);
    expect(report.message).toContain('не прошёл проверку');
    expect(harness.secrets.put).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({ auxServerId: OLD_AUX_ID, status: 'ready' });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux-standby', status: 'new' });
  });

  it('reports a failed real data-path check when traffic does not exit through the candidate AUX', async () => {
    const harness = makeHarness();
    stubAuxPrecheckCommands(harness, { listening: true, dataPathIp: '198.51.100.99' });

    const report = await harness.deploy.precheckAuxReplacement(NEW_AUX_ID);

    expect(report.ok).toBe(false);
    expect(report.dataPathChecked).toBe(false);
    const dataPath = report.checks.find((check) => check.key === 'aux-data-path');
    expect(dataPath?.ok).toBe(false);
    expect(dataPath?.detail).toContain('198.51.100.99');
    expect(harness.secrets.put).not.toHaveBeenCalled();
    expect(harness.cascade()).toMatchObject({ auxServerId: OLD_AUX_ID, status: 'ready' });
  });
});

function extractCoverAutoInstallFiles(script: string): Record<string, string> {
  const files: Record<string, string> = {};
  const re = /base64 -d > "\$dir\/([^"]+)" <<'CASCADE_B64_EOF'\n([^\n]+)\nCASCADE_B64_EOF/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(script))) {
    files[match[1]!] = Buffer.from(match[2]!, 'base64').toString('utf8');
  }
  return files;
}

function coverAutoStatusOutput(
  state: Record<string, unknown>,
  options: { version?: number; installed?: boolean; active?: boolean } = {}
): string {
  return [
    `CASCADE_AGENT_ACTIVE=${options.active === false ? 'inactive' : 'active'}`,
    `CASCADE_AGENT_INSTALLED=${options.installed === false ? '0' : '1'}`,
    `CASCADE_AGENT_VERSION=${options.version ?? 12}`,
    'CASCADE_AGENT_STATE_BEGIN',
    JSON.stringify(state),
    'CASCADE_AGENT_STATE_END',
    'CASCADE_AGENT_EVENTS_BEGIN',
    '',
    'CASCADE_AGENT_EVENTS_END'
  ].join('\n');
}

function stubCoverAutoAgentInstall(
  harness: ReturnType<typeof makeHarness>,
  options: { standbyAlreadyPrepared?: boolean } = {}
): { prepareStandby: () => void } {
  let standbyPrepared = options.standbyAlreadyPrepared === true;
  harness.ssh.hostKnownHostsLine.mockImplementation(async (id: string) => `known-host-${id} ssh-ed25519 AAAA`);
  harness.ssh.applyScriptAndVerify.mockResolvedValue('CASCADE_HARDENING_OK');
  harness.ssh.preflight.mockResolvedValue(makePreflightReport());
  let installedMainScript = '';
  harness.ssh.execScript.mockImplementation(async (serverId: string, script: string) => {
    if (script.includes('ssh-keygen -q -t ed25519')) {
      return {
        stdout: `CASCADE_AUX_PUBLIC_KEY=ssh-ed25519 ${'A'.repeat(68)}\n`,
        stderr: '',
        code: 0
      };
    }
    if (script.includes('CASCADE_AUX_AUTH_PY')) {
      return { stdout: 'CASCADE_AUX_AGENT_SETUP=1\n', stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_AUX_ACCESS_OK=1')) {
      const isStandby = script.includes('@203.0.113.21');
      if (isStandby && !standbyPrepared) {
        return { stdout: 'CASCADE_AUX_ERROR=current AUX SNI not found\n', stderr: '', code: 1 };
      }
      const ip = isStandby ? '203.0.113.21' : '203.0.113.20';
      return {
        stdout: `CASCADE_AUX_SNI=www.microsoft.com\nCASCADE_AUX_EGRESS_IP=${ip}\nCASCADE_AUX_ACCESS_OK=1\n`,
        stderr: '',
        code: 0
      };
    }
    if (script.includes('SNI_PROBE_SUCCESS_COUNT=')) {
      return { stdout: SNI_SUCCESS_OUTPUT, stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_AUX_BACKUP_OK=1')) {
      return { stdout: 'CASCADE_AUX_BACKUP_OK=1\n', stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_XRAY_VERSION=')) {
      return { stdout: 'CASCADE_XRAY_VERSION=26.11.9\n', stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_AUX_CONFIG_APPLY_OK=1')) {
      standbyPrepared = true;
      return { stdout: 'CASCADE_AUX_CONFIG_APPLY_OK=1\n', stderr: '', code: 0 };
    }
    if (script.includes('systemctl enable cascade-cover-auto.service')) {
      installedMainScript = script;
      return { stdout: 'CASCADE_COVER_AUTO_INSTALLED=1\n', stderr: '', code: 0 };
    }
    if (script.includes('CASCADE_AGENT_STATE_BEGIN')) {
      return { stdout: coverAutoStatusOutput({}), stderr: '', code: 0 };
    }
    return { stdout: '', stderr: '', code: 0 };
  });
  harness.ssh.exec.mockImplementation(async (_serverId: string, command: string) => {
    if (command.includes('XRAY_VERSION=')) {
      return { stdout: 'XRAY_VERSION=26.11.9\nXRAY_SERVICE_USER=xray\n', stderr: '', code: 0 };
    }
    if (command.includes('AUX_FIREWALL_OK')) {
      return { stdout: 'AUX_FIREWALL_OK\n', stderr: '', code: 0 };
    }
    if (command.includes('reboot-required')) {
      return { stdout: 'REBOOT=no\n', stderr: '', code: 0 };
    }
    return { stdout: '', stderr: '', code: 0 };
  });
  return {
    prepareStandby: () => { standbyPrepared = true; }
  };
}

describe('server-side cover-auto failover configuration', () => {
  it('prepares a trusted standby AUX through Stage 1 and writes the failover config contract', async () => {
    const harness = makeHarness();
    const appSettings = harness.store.getSettings();
    appSettings.autoCoverTarget = true;
    appSettings.autoFailoverAux = true;
    appSettings.serverSideCoverAuto = false;
    const stub = stubCoverAutoAgentInstall(harness);
    let installedScript = '';
    const originalImplementation = harness.ssh.execScript.getMockImplementation();
    harness.ssh.execScript.mockImplementation(async (serverId: string, script: string, timeout?: number, options?: any) => {
      if (script.includes('systemctl enable cascade-cover-auto.service')) installedScript = script;
      return originalImplementation!(serverId, script, timeout, options);
    });

    await harness.deploy.installCoverAutoAgent(120);

    expect(stub).toBeTruthy();
    expect(harness.ssh.applyScriptAndVerify).toHaveBeenCalledWith(
      NEW_AUX_ID,
      expect.stringContaining('ufw allow from "203.0.113.10"'),
      900000
    );
    expect(harness.ssh.execScript).toHaveBeenCalledWith(
      NEW_AUX_ID,
      expect.stringContaining('CASCADE_AUX_CONFIG_APPLY_OK=1'),
      60000,
      { allowNonZeroExit: true }
    );
    const files = extractCoverAutoInstallFiles(installedScript);
    const config = JSON.parse(files['config.json']!) as Record<string, unknown>;
    expect(config).toMatchObject({
      autoFailoverAux: true,
      auxServerId: OLD_AUX_ID,
      auxHost: '203.0.113.20',
      auxUuid: harness.initialSnapshot.auxUuid,
      auxPublicKey: harness.initialSnapshot.auxPublicKey,
      auxShortId: harness.initialSnapshot.auxShortId,
      intervalSec: 120,
      standbys: [{ id: NEW_AUX_ID, host: '203.0.113.21', sshPort: 22, sshUser: 'root' }]
    });
    const state = JSON.parse(files['state.json']!) as Record<string, unknown>;
    expect(state).toMatchObject({
      auxServerId: OLD_AUX_ID,
      auxHost: '203.0.113.20',
      auxSshPort: 22,
      auxSshUser: 'root',
      currentAuxSni: 'www.microsoft.com',
      auxEgressIp: '203.0.113.20'
    });
    expect(files['e2e_aux.sh']).toContain('CASCADE_AUX_E2E_OK=1');
    expect(files['e2e_aux.sh']).toContain(harness.initialSnapshot.auxUuid);
    expect(files['aux_known_hosts']).toContain(`known-host-${OLD_AUX_ID}`);
    expect(files['aux_known_hosts']).toContain(`known-host-${NEW_AUX_ID}`);
    expect(appSettings).toMatchObject({
      autoFailoverAux: true,
      monitorIntervalSec: 120,
      autoCoverTarget: false,
      serverSideCoverAuto: true
    });
  });

  it('installs and works with a single AUX when no standby server exists', async () => {
    const harness = makeHarness();
    harness.servers.delete(NEW_AUX_ID);
    harness.store.getSettings().autoFailoverAux = true;
    stubCoverAutoAgentInstall(harness);
    let installedScript = '';
    const originalImplementation = harness.ssh.execScript.getMockImplementation();
    harness.ssh.execScript.mockImplementation(async (serverId: string, script: string, timeout?: number, options?: any) => {
      if (script.includes('systemctl enable cascade-cover-auto.service')) installedScript = script;
      return originalImplementation!(serverId, script, timeout, options);
    });

    const status = await harness.deploy.installCoverAutoAgent(60);

    expect(status.installed).toBe(true);
    expect(harness.ssh.preflight).not.toHaveBeenCalled();
    expect(harness.ssh.applyScriptAndVerify).not.toHaveBeenCalled();
    const files = extractCoverAutoInstallFiles(installedScript);
    const config = JSON.parse(files['config.json']!) as Record<string, unknown>;
    expect(config.standbys).toEqual([]);
    expect(config.autoFailoverAux).toBe(true);
    expect(files['aux_known_hosts']).toContain(`known-host-${OLD_AUX_ID}`);
    expect(files['aux_known_hosts']).not.toContain(NEW_AUX_ID);
  });

  it('skips Stage 1 for an already prepared standby when helper access is confirmed', async () => {
    const harness = makeHarness();
    harness.store.getSettings().autoFailoverAux = true;
    stubCoverAutoAgentInstall(harness, { standbyAlreadyPrepared: true });
    let installedScript = '';
    const originalImplementation = harness.ssh.execScript.getMockImplementation();
    harness.ssh.execScript.mockImplementation(async (serverId: string, script: string, timeout?: number, options?: any) => {
      if (script.includes('systemctl enable cascade-cover-auto.service')) installedScript = script;
      return originalImplementation!(serverId, script, timeout, options);
    });

    await harness.deploy.installCoverAutoAgent(60);

    expect(harness.ssh.preflight).not.toHaveBeenCalled();
    expect(harness.ssh.applyScriptAndVerify).not.toHaveBeenCalled();
    const files = extractCoverAutoInstallFiles(installedScript);
    expect(JSON.parse(files['config.json']!).standbys).toHaveLength(1);
  });

  it('syncs a server-side AUX failover from agent state into cascade, roles, snapshot and journal', async () => {
    const harness = makeHarness();
    harness.ssh.execScript.mockResolvedValue({
      stdout: coverAutoStatusOutput({
        originalTarget: settings.clientSni,
        currentTarget: settings.clientSni,
        originalAuxSni: settings.auxSni,
        currentAuxSni: 'fallback.example.com',
        auxServerId: NEW_AUX_ID,
        auxHost: '203.0.113.21',
        auxEgressIp: '203.0.113.21'
      }),
      stderr: '',
      code: 0
    });

    const status = await harness.deploy.getCoverAutoStatus();

    expect(status.currentAuxSni).toBe('fallback.example.com');
    expect(harness.cascade()).toMatchObject({
      mainServerId: MAIN_ID,
      auxServerId: NEW_AUX_ID,
      status: 'ready',
      settings: { auxSni: 'fallback.example.com' }
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'retired', status: 'retired' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(snapshot.auxServerId).toBe(NEW_AUX_ID);
    expect(snapshot.auxStage).toMatchObject({
      status: 'ready',
      host: '203.0.113.21',
      port: settings.auxPort,
      sni: 'fallback.example.com'
    });
    expect(snapshot.deployInfo?.auxHost).toBe('203.0.113.21');
    expect(snapshot.stage3?.auxHost).toBe('203.0.113.21');
    expect(harness.events.some((event) =>
      event.level === 'success' &&
      event.title === 'Авто-замена AUX' &&
      event.message.includes('203.0.113.21')
    )).toBe(true);
  });

  it('rescans and updates the SNI pool after a server-side failover is synchronized', async () => {
    const scanResults: SniScanResult[] = [{
      ip: '203.0.113.40', domain: 'agent-failover.example', tls: 'TLSv1.3', alpn: 'h2',
      curve: 'X25519', certDomain: 'agent-failover.example', issuer: 'Test CA', latencyMs: 12
    }];
    const scan = vi.fn(async (cidr: string, onProgress: (progress: any) => void) => {
      onProgress({ cidr, scanned: 256, total: 256, found: 1 });
      return scanResults;
    });
    const harness = makeHarness({ scanner: { scan, cancel: vi.fn() } as unknown as SniScannerService });
    const probeBatch = vi.spyOn(harness.deploy, 'probeSniBatch').mockImplementation(async (serverId, domains) =>
      domains.map((domain) => ({
        serverId,
        serverLabel: serverId,
        sni: domain,
        ok: true,
        dnsAddresses: [],
        tlsVersion: 'TLSv1.3',
        alpn: 'h2',
        certificateVerified: true,
        verification: 'ok',
        certificateSubject: domain,
        certificateIssuer: 'Test CA',
        certificateNotAfter: '',
        latencyMs: 11,
        latencySamplesMs: [11],
        successCount: 3,
        attemptCount: 3,
        diagnostics: null,
        message: 'ok',
        checkedAt: 1
      }))
    );
    harness.ssh.execScript.mockImplementation(async (_serverId: string, script: string) => {
      if (script.includes('CASCADE_AGENT_STATE_BEGIN')) {
        return {
          stdout: coverAutoStatusOutput({
            originalTarget: settings.clientSni,
            currentTarget: settings.clientSni,
            originalAuxSni: settings.auxSni,
            currentAuxSni: 'fallback.example.com',
            auxServerId: NEW_AUX_ID,
            auxHost: '203.0.113.21'
          }),
          stderr: '',
          code: 0
        };
      }
      if (script.includes('CASCADE_COVER_POOL_SAVED=1')) {
        return { stdout: 'CASCADE_COVER_POOL_SAVED=1\n', stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    });

    await harness.deploy.getCoverAutoStatus();

    expect(scan).toHaveBeenCalledWith('203.0.113.0/24', expect.any(Function));
    expect(probeBatch).toHaveBeenCalledWith(MAIN_ID, ['agent-failover.example']);
    expect(probeBatch).toHaveBeenCalledWith(NEW_AUX_ID, ['agent-failover.example']);
    expect(harness.cascade().settings.coverTargetCandidates).toEqual(['agent-failover.example']);
    expect(harness.events.some((event) =>
      event.level === 'success' && event.title === 'Скан SNI после смены AUX'
    )).toBe(true);
  });

  it('ignores a failover state pointing to an untrusted or mismatched standby', async () => {
    const harness = makeHarness();
    harness.servers.get(NEW_AUX_ID)!.hostKeyFingerprint = undefined;
    harness.ssh.execScript.mockResolvedValue({
      stdout: coverAutoStatusOutput({
        originalTarget: settings.clientSni,
        currentTarget: settings.clientSni,
        originalAuxSni: settings.auxSni,
        currentAuxSni: 'fallback.example.com',
        auxServerId: NEW_AUX_ID,
        auxHost: '203.0.113.21'
      }),
      stderr: '',
      code: 0
    });

    await harness.deploy.getCoverAutoStatus();

    expect(harness.cascade()).toMatchObject({
      auxServerId: OLD_AUX_ID,
      settings: { auxSni: settings.auxSni }
    });
    expect(harness.servers.get(OLD_AUX_ID)).toMatchObject({ role: 'aux', status: 'ready' });
    expect(harness.servers.get(NEW_AUX_ID)).toMatchObject({ role: 'aux-standby' });
    const snapshot = readSnapshot(harness.secretsMap, harness.secretRef);
    expect(snapshot.auxServerId).toBe(OLD_AUX_ID);
    expect(harness.events).toHaveLength(0);
  });

  it('cleans the helper on the active AUX and prepared standbys during uninstall', async () => {
    const harness = makeHarness();
    harness.store.getSettings().serverSideCoverAuto = true;
    const cleanupTargets: string[] = [];
    harness.ssh.execScript.mockImplementation(async (serverId: string, script: string) => {
      if (script.includes('CASCADE_COVER_AUTO_REMOVED')) {
        return { stdout: 'CASCADE_COVER_AUTO_REMOVED=1\n', stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AUX_AGENT_CLEANED')) {
        cleanupTargets.push(serverId);
        return { stdout: 'CASCADE_AUX_AGENT_CLEANED=1\n', stderr: '', code: 0 };
      }
      if (script.includes('CASCADE_AGENT_STATE_BEGIN')) {
        return { stdout: coverAutoStatusOutput({}, { installed: false, active: false }), stderr: '', code: 0 };
      }
      return { stdout: '', stderr: '', code: 0 };
    });

    await harness.deploy.uninstallCoverAutoAgent();

    expect(cleanupTargets).toEqual([OLD_AUX_ID, NEW_AUX_ID]);
    expect(harness.store.getSettings().serverSideCoverAuto).toBe(false);
  });
});
