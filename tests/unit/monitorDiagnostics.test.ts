import { describe, expect, it, vi } from 'vitest';
import type { CascadeRecord, ServerRecord, SshTestResult } from '@shared/types';
import { MonitorService } from '@main/services/monitor';
import type { SecretStore } from '@main/services/secretStore';
import type { SshService } from '@main/services/sshService';
import type { Store } from '@main/services/store';

const MAIN_HOST = '212.8.226.14';
const AUX_HOST = '186.246.110.32';
const CONNECTED_NO_HANDSHAKE =
  'TCP-порт SSH доступен, но SSH handshake не завершился: sshd не отвечает (завис или перегружен) либо трафик перехватывает прокси/фильтр. Проверьте сервер через консоль провайдера.';

const mainServer: ServerRecord = {
  id: 'main-1',
  label: 'SPB',
  role: 'main',
  host: MAIN_HOST,
  sshPort: 22,
  sshUser: 'root',
  status: 'degraded',
  createdAt: 1,
  hasPassword: true,
};

const auxServer: ServerRecord = {
  id: 'aux-1',
  label: 'NL',
  role: 'aux',
  host: AUX_HOST,
  sshPort: 22,
  sshUser: 'root',
  status: 'ready',
  createdAt: 2,
  hasPassword: true,
};

const cascade: CascadeRecord = {
  id: 'cascade-1',
  name: 'SG',
  mainServerId: mainServer.id,
  auxServerId: auxServer.id,
  status: 'ready',
  createdAt: 1,
  settings: {
    clientPort: 443,
    auxPort: 443,
    panelPort: 29043,
    clientSni: 'ai.getrent.pro',
    auxSni: 'ai.getrent.pro',
    blockBittorrent: true,
    useGeoTags: true,
    dnsRouting: false,
    forceDirectDomains: [],
    forceAuxDomains: [],
    fallbackToMain: false,
  },
};

interface FixtureOptions {
  mainSsh: SshTestResult;
  auxSsh: SshTestResult;
  mainProbeStdout?: string;
}

function makeFixture({ mainSsh, auxSsh, mainProbeStdout = 'TCP_OK\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n' }: FixtureOptions) {
  const events: Array<{ level: string; title: string; message: string }> = [];
  const savedPings: unknown[][] = [];
  const store = {
    getCascade: () => cascade,
    listServers: () => [mainServer, auxServer],
    savePing: (...args: unknown[]) => savedPings.push(args),
    addEvent: (level: string, title: string, message: string) => events.push({ level, title, message }),
  } as unknown as Store;

  const exec = vi.fn(async (id: string, command: string) => {
    if (id === mainServer.id) return { stdout: mainProbeStdout, stderr: '', code: 0 };
    if (command.startsWith('ping ')) return { stdout: '', stderr: '', code: 0 };
    return { stdout: '', stderr: '', code: 0 };
  });
  const execScript = vi.fn(async () => ({
    stdout: `CASCADE_E2E_OK=1\nCASCADE_E2E_CLIENT_IP=${AUX_HOST}\n`,
    stderr: '',
    code: 0,
  }));
  const testConnection = vi.fn(async (id: string) => (id === mainServer.id ? mainSsh : auxSsh));
  const ssh = { exec, execScript, testConnection } as unknown as SshService;

  const secrets = {
    get: vi.fn(async () =>
      JSON.stringify({
        clientUuid: '11111111-1111-4111-8111-111111111111',
        clientPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        clientShortId: '0123456789abcdef',
      }),
    ),
  } as unknown as SecretStore;

  const monitor = new MonitorService(store, ssh, secrets);
  vi.spyOn(monitor, 'ping').mockImplementation(async (host: string) => ({
    target: host,
    kind: 'icmp',
    ok: true,
    rttMs: 70,
    lossPct: 0,
    detail: 'ok',
  }));
  vi.spyOn(monitor, 'tcp').mockImplementation(async (host: string, port: number) => ({
    target: `${host}:${port}`,
    kind: 'tcp',
    ok: true,
    rttMs: 80,
    detail: 'TCP-подключение установлено',
  }));

  return { monitor, events, savedPings, exec, execScript, testConnection };
}

const okSsh: SshTestResult = { ok: true, message: 'SSH-подключение установлено', latencyMs: 900 };
const failedMainSsh: SshTestResult = { ok: false, message: CONNECTED_NO_HANDSHAKE };
const failedAuxSsh: SshTestResult = { ok: false, message: 'Истекло время ожидания SSH.' };

describe('MonitorService.pingNow diagnostics', () => {
  it('skips MAIN-side remote probes when MAIN SSH is unavailable instead of blaming MAIN → AUX', async () => {
    const { monitor, events, savedPings, exec, execScript } = makeFixture({
      mainSsh: failedMainSsh,
      auxSsh: okSsh,
    });

    const report = await monitor.pingNow(mainServer, auxServer);

    const skipped = report.results.filter((result) => result.skipped);
    expect(skipped.map((result) => result.kind).sort()).toEqual(['client-e2e', 'reality-handshake', 'tcp']);
    expect(skipped.every((result) => !result.ok && result.detail.includes('нет SSH-доступа к MAIN'))).toBe(true);

    const reverseIcmp = report.results.find(
      (result) => result.kind === 'icmp' && result.target === `${AUX_HOST} → ${MAIN_HOST}`,
    );
    expect(reverseIcmp?.ok).toBe(true);
    expect(reverseIcmp?.skipped).toBeUndefined();

    expect(exec).toHaveBeenCalledTimes(1);
    expect(exec).toHaveBeenCalledWith(auxServer.id, expect.stringContaining(`ping -c 2`), 5000);
    expect(execScript).not.toHaveBeenCalled();

    expect(report.verdict).toContain('SSH к MAIN');
    expect(report.verdict).toContain(CONNECTED_NO_HANDSHAKE);
    expect(report.verdict).toContain('не выполнялись');
    expect(report.verdict).not.toContain('Проблема на участке MAIN → AUX');
    expect(report.results).toHaveLength(9);
    expect(savedPings).toHaveLength(6);
    expect(events[0]).toMatchObject({ level: 'warning', title: 'Проверка связности' });
    expect(events[0]!.message).toBe(report.verdict);
  });

  it('skips all remote probes when both SSH checks fail and does not execute remote commands', async () => {
    const { monitor, events, savedPings, exec, execScript } = makeFixture({
      mainSsh: failedMainSsh,
      auxSsh: failedAuxSsh,
    });

    const report = await monitor.pingNow(mainServer, auxServer);

    const skipped = report.results.filter((result) => result.skipped);
    expect(skipped).toHaveLength(4);
    expect(skipped.map((result) => result.target)).toEqual(
      expect.arrayContaining([
        `${MAIN_HOST} → ${AUX_HOST}:443`,
        `${MAIN_HOST} → ${AUX_HOST}:443 · SNI ai.getrent.pro`,
        `${MAIN_HOST} · клиент → AUX (${AUX_HOST})`,
        `${AUX_HOST} → ${MAIN_HOST}`,
      ]),
    );
    expect(exec).not.toHaveBeenCalled();
    expect(execScript).not.toHaveBeenCalled();
    expect(savedPings).toHaveLength(5);
    expect(report.verdict).toContain('SSH к MAIN');
    expect(report.verdict).toContain('SSH к AUX');
    expect(report.verdict).not.toContain('Проблема на участке MAIN → AUX');
    expect(events[0]).toMatchObject({ level: 'warning', title: 'Проверка связности' });
  });

  it('keeps MAIN-side data-path checks when only AUX SSH is unavailable', async () => {
    const { monitor, events, savedPings, exec, execScript } = makeFixture({
      mainSsh: okSsh,
      auxSsh: failedAuxSsh,
    });

    const report = await monitor.pingNow(mainServer, auxServer);

    expect(report.results.filter((result) => result.skipped)).toHaveLength(1);
    const skipped = report.results.find((result) => result.skipped);
    expect(skipped).toMatchObject({
      target: `${AUX_HOST} → ${MAIN_HOST}`,
      kind: 'icmp',
      detail: expect.stringContaining('нет SSH-доступа к AUX'),
    });
    expect(exec).toHaveBeenCalledTimes(1);
    expect(exec).toHaveBeenCalledWith(mainServer.id, expect.stringContaining('bash -lc'), 10000);
    expect(execScript).toHaveBeenCalledTimes(1);
    expect(report.results.filter((result) => result.ok)).toHaveLength(7);
    expect(savedPings).toHaveLength(8);
    expect(report.verdict).toContain('SSH к AUX');
    expect(report.verdict).not.toContain('Проблема на участке MAIN → AUX');
    expect(events[0]).toMatchObject({ level: 'warning', title: 'Проверка связности' });
  });

  it('still reports a real MAIN → AUX TCP failure when SSH to MAIN works', async () => {
    const { monitor, events } = makeFixture({
      mainSsh: okSsh,
      auxSsh: okSsh,
      mainProbeStdout: 'TCP_FAIL\n',
    });

    const report = await monitor.pingNow(mainServer, auxServer);

    expect(report.results.some((result) => result.skipped)).toBe(false);
    expect(report.verdict).toContain('Проблема на участке MAIN → AUX');
    expect(events[0]).toMatchObject({ level: 'warning', title: 'Проверка связности' });
  });
});
