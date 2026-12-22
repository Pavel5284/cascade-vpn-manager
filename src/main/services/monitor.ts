import { spawn } from 'node:child_process';
import net from 'node:net';
import os from 'node:os';
import type {
  LinkCheck,
  LinkSpeedSample,
  LinkThroughputReport,
  ManagedClientSummary,
  PingResult,
  ServerHealthReport,
  ServerMetrics,
  ServerRecord,
} from '@shared/types';
import { Store, redact } from './store';
import { SecretStore } from './secretStore';
import { SshService } from './sshService';
import { DEPLOY_SECRET_PREFIX, parallelMainSecretRef, type DeploymentSecrets } from './deployService';
import { buildMainCascadeE2eScript } from '../builders/mainE2e';
import {
  buildInterfaceCountersScript,
  computeInterfaceSpeed,
  estimateLinkRates,
  parseInterfaceCounters,
} from '../builders/linkSpeed';
import {
  initialVpnAvailability,
  updateVpnAvailability,
  type VpnAvailabilityState,
} from '../builders/vpnAvailability';
import { explainDomain } from '../builders/mainRouting';

export class MonitorService {
  private readonly availabilityByProfile = new Map<string, VpnAvailabilityState>();

  constructor(
    private readonly store: Store,
    private readonly ssh: SshService,
    private readonly secrets: SecretStore,
    private readonly panelClients?: () => Promise<ManagedClientSummary[]>,
  ) {}

  async tcp(host: string, port: number, timeoutMs = 3000): Promise<PingResult> {
    const started = Date.now();
    return new Promise((resolve) => {
      const socket = net.createConnection({ host, port });
      let done = false;
      const finish = (ok: boolean, detail: string) => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve({ target: `${host}:${port}`, kind: 'tcp', ok, rttMs: Date.now() - started, detail });
      };
      socket.setTimeout(timeoutMs);
      socket.once('connect', () => finish(true, 'TCP-подключение установлено'));
      socket.once('timeout', () => finish(false, 'Истекло время ожидания TCP'));
      socket.once('error', (error) => {
        const socketError = error as NodeJS.ErrnoException;
        finish(false, socketError.code === 'ECONNREFUSED' ? 'Порт отклонил соединение' : socketError.message);
      });
    });
  }

  async ping(host: string, count = 4): Promise<PingResult> {
    const windows = os.platform() === 'win32';
    const args = windows ? ['-n', String(count), '-w', '900', host] : ['-c', String(count), '-W', '1', host];
    return new Promise((resolve) => {
      const child = spawn('ping', args, { shell: false, windowsHide: true });
      let output = '';
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          child.kill();
          resolve({ target: host, kind: 'icmp', ok: false, lossPct: 100, detail: 'Таймаут ICMP ping' });
        }
      }, 7000);
      child.stdout.on('data', (chunk: Buffer) => {
        output += chunk.toString();
      });
      child.stderr.on('data', (chunk: Buffer) => {
        output += chunk.toString();
      });
      child.on('error', (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({
          target: host,
          kind: 'icmp',
          ok: false,
          lossPct: 100,
          detail: `Не удалось запустить ping: ${error.message}`,
        });
      });
      child.on('close', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const times = [...output.matchAll(/(?:time|время)\s*[=<]?\s*([\d.]+)\s*(?:ms|мс)/gi)]
          .map((m) => Number(m[1]))
          .filter(Number.isFinite);
        const received = times.length;
        const lossPct = Math.round(((count - Math.min(count, received)) / count) * 100);
        const avg = received
          ? Math.round((times.reduce((sum, value) => sum + value, 0) / received) * 10) / 10
          : undefined;
        resolve({
          target: host,
          kind: 'icmp',
          ok: received > 0,
          rttMs: avg,
          lossPct,
          detail: received ? `${received}/${count} ответов, среднее ${avg} мс` : 'Нет ICMP-ответов',
        });
      });
    });
  }

  async serverMetrics(server: ServerRecord): Promise<ServerMetrics> {
    const checkedAt = Date.now();
    const base: ServerMetrics = {
      serverId: server.id,
      host: server.host,
      role: server.role,
      ok: false,
      checkedAt,
    };
    try {
      const { stdout } = await this.ssh.exec(
        server.id,
        `set -Eeuo pipefail
cores=$(nproc 2>/dev/null || echo 1)
load1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo 0)
cpu=$(awk -v l="$load1" -v c="$cores" 'BEGIN { if (c < 1) c = 1; printf "%.0f", (l / c) * 100 }')
mem_line=$(free -m 2>/dev/null | awk '/^Mem:/ {printf "%s %s", $3, $2}')
disk=$(df -P / 2>/dev/null | awk 'NR==2 {gsub(/%/, "", $5); print $5}')
disk_free=$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%.1f", $4/1024/1024}')
disk_total=$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%.1f", $2/1024/1024}')
host=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)
machine=$(cat /etc/machine-id 2>/dev/null | cut -c1-8)
up=$(awk '{printf "%.0f", $1 / 3600}' /proc/uptime 2>/dev/null || echo 0)
services=""
systemctl is-active --quiet x-ui 2>/dev/null && services="$services x-ui:active" || services="$services x-ui:inactive"
systemctl is-active --quiet xray 2>/dev/null && services="$services xray:active" || true
echo "CASCADE_CPU=$cpu"
echo "CASCADE_CORES=$cores"
echo "CASCADE_MEM=$mem_line"
echo "CASCADE_DISK=$disk"
echo "CASCADE_DISK_FREE=$disk_free"
echo "CASCADE_DISK_TOTAL=$disk_total"
echo "CASCADE_HOSTNAME=$host"
echo "CASCADE_MACHINE_ID=$machine"
echo "CASCADE_UPTIME=$up"
echo "CASCADE_LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{print $1, $2, $3}')"
echo "CASCADE_SERVICES=\${services# }"`,
        15000,
      );
      const values = parseKeyValues(stdout);
      const memParts = (values.CASCADE_MEM ?? '').split(/\s+/).map(Number);
      const memUsed = memParts[0] ?? 0;
      const memTotal = memParts[1] ?? 0;
      return {
        ...base,
        ok: true,
        cpuLoadPct: Number(values.CASCADE_CPU) || 0,
        cpuCores: Number(values.CASCADE_CORES) || undefined,
        memUsedPct: memTotal > 0 ? Math.round((memUsed / memTotal) * 100) : undefined,
        memTotalMb: memTotal > 0 ? memTotal : undefined,
        diskUsedPct: Number(values.CASCADE_DISK) || undefined,
        diskFreeGb: Number(values.CASCADE_DISK_FREE) || undefined,
        diskTotalGb: Number(values.CASCADE_DISK_TOTAL) || undefined,
        hostname: values.CASCADE_HOSTNAME || undefined,
        machineId: values.CASCADE_MACHINE_ID || undefined,
        uptimeHours: Number(values.CASCADE_UPTIME) || undefined,
        loadAverage: values.CASCADE_LOAD || undefined,
        services: values.CASCADE_SERVICES || undefined,
      };
    } catch (error) {
      return { ...base, error: error instanceof Error ? error.message : String(error) };
    }
  }

  /** Real data-plane check: temporary SOCKS on MAIN via its managed AUX outbound. */
  async dataFlow(main: ServerRecord, aux: ServerRecord): Promise<PingResult> {
    const auxPort = this.store.getCascade()?.settings.auxPort ?? 443;
    const target = `${main.host} → ${aux.host}:${auxPort}`;
    try {
      const script = `set -Eeuo pipefail
xray_bin=$(ls /usr/local/x-ui/bin/xray-linux-* 2>/dev/null | head -n 1)
[[ -n "$xray_bin" ]] || { echo 'Xray binary not found on MAIN' >&2; exit 1; }
outbound=$(python3 -c 'import json; d=json.load(open("/usr/local/x-ui/bin/config.json")); o=[x for x in d.get("outbounds",[]) if x.get("tag")=="aux"]; print(json.dumps(o[0]) if o else "")')
[[ -n "$outbound" ]] || { echo 'Managed aux outbound not found' >&2; exit 1; }
tmp=$(mktemp -d)
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
cat > "$tmp/config.json" <<EOF
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":10819,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[$outbound]}
EOF
"$xray_bin" run -test -config "$tmp/config.json" >/dev/null 2>&1
"$xray_bin" run -config "$tmp/config.json" >"$tmp/log" 2>&1 &
pid=$!
sleep 2
echo CASCADE_FLOW_IP=$(curl -fsS --max-time 15 --socks5-hostname 127.0.0.1:10819 https://api.ipify.org 2>/dev/null || true)`;
      const { stdout } = await this.ssh.execScript(main.id, script, 40000);
      const ip = (stdout.match(/CASCADE_FLOW_IP=(\S+)/)?.[1] ?? '').trim();
      const expected = aux.host.trim();
      const ok = !!ip && ip === expected;
      return {
        target,
        kind: 'reality-handshake',
        ok,
        detail: ok
          ? `Данные идут через AUX, внешний IP ${ip}`
          : ip
            ? `Внешний IP ${ip} не совпадает с AUX ${expected}`
            : 'Проба через AUX не вернула IP',
      };
    } catch (error) {
      return {
        target,
        kind: 'reality-handshake',
        ok: false,
        detail: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /** Read the managed client's live state from 3x-ui so the operator does not
   * have to dig through the panel's logs to find a disabled flow or client. */
  private async panelClientContext(expectedUuid: string): Promise<string> {
    if (!this.panelClients) return 'состояние клиента в 3x-ui недоступно';
    try {
      const clients = await this.panelClients();
      const match = clients.find((client) => client.uuid === expectedUuid);
      if (!match) return `клиент с UUID ${expectedUuid.slice(0, 8)}… в 3x-ui не найден`;
      return `клиент 3x-ui: flow=${match.flow || '(пусто)'}, enable=${match.enable}, online=${match.online}, inbound-ы=${match.inboundIds.join(',') || 'нет'}`;
    } catch (error) {
      return `состояние клиента в 3x-ui недоступно: ${redact(error instanceof Error ? error.message : String(error))}`;
    }
  }

  /** Best-effort context from MAIN when the full client chain fails: whether
   * MAIN itself has internet, whether the client port is listening, and the
   * relevant part of the panel log. Never returns raw credentials. */
  private async mainFailureContext(
    main: ServerRecord,
    clientPort: number,
    clientSni: string,
  ): Promise<string> {
    const port = Number.isInteger(clientPort) ? clientPort : 443;
    const sni = /^[a-zA-Z0-9.-]+$/.test(clientSni) ? clientSni : 'timeweb.com';
    const script = `set -u
direct=$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || echo FAIL)
echo CASCADE_DIRECT_IP=$direct
dest=$(timeout 8 openssl s_client -connect '${sni}':443 -servername '${sni}' -brief </dev/null 2>&1 | grep -Ei 'Protocol version|CONNECTION ESTABLISHED|Ciphersuite|verify|error|timeout' | head -n 3 | tr '\\n' ' ' || true)
echo CASCADE_DEST_TLS=\${dest:-FAIL}
dns=$(getent ahostsv4 '${sni}' 2>/dev/null | awk '{print $1}' | sort -u | head -n 3 | tr '\\n' ',' || true)
echo CASCADE_DEST_DNS=\${dns:-FAIL}
inbound=$(python3 -c 'import json; d=json.load(open("/usr/local/x-ui/bin/config.json")); out=[]; [out.append("port=%s target=%s names=%s sids=%s keyLen=%s"%(i.get("port"),(i.get("streamSettings") or {}).get("realitySettings",{}).get("target"),(i.get("streamSettings") or {}).get("realitySettings",{}).get("serverNames"),len(str((i.get("streamSettings") or {}).get("realitySettings",{}).get("shortIds",[]))),len(str((i.get("streamSettings") or {}).get("realitySettings",{}).get("privateKey",""))))) for i in d.get("inbounds",[]) if (i.get("streamSettings") or {}).get("realitySettings",{}).get("privateKey")]; print("; ".join(out[:3]))' 2>/dev/null || echo 'нет данных')
echo CASCADE_INBOUND=$inbound
printf 'CASCADE_XUI_STATUS='; systemctl is-active x-ui 2>/dev/null || echo inactive
echo CASCADE_XUI_LOG_BEGIN
journalctl -u x-ui --since '5 min ago' --no-pager -n 100 2>/dev/null | grep -Ei 'invalid|reality|vision|flow|error|fail|handshake|timeout|user' | tail -n 12 || true
for f in /var/log/x-ui/error.log /var/log/x-ui/access.log /var/log/xray/error.log; do
  [[ -f "$f" ]] && tail -n 40 "$f" | grep -Ei 'invalid|reality|vision|flow|error|fail|handshake|timeout|user' | tail -n 10 || true
done
echo CASCADE_XUI_LOG_END
printf 'CASCADE_LISTEN='; ss -H -ltn "sport = :${port}" 2>/dev/null | head -n 3 || true`;
    try {
      const { stdout } = await this.ssh.execScript(main.id, script, 20000, { allowNonZeroExit: true });
      const direct = stdout.match(/^CASCADE_DIRECT_IP=(\S+)$/m)?.[1] ?? 'нет данных';
      const status = stdout.match(/^CASCADE_XUI_STATUS=(\S+)$/m)?.[1] ?? 'нет данных';
      const log = (stdout.match(/CASCADE_XUI_LOG_BEGIN\n([\s\S]*?)CASCADE_XUI_LOG_END/)?.[1] ?? '').trim();
      const listen = (stdout.match(/^CASCADE_LISTEN=(.*)$/m)?.[1] ?? '').trim();
      const dest = (stdout.match(/^CASCADE_DEST_TLS=(.*)$/m)?.[1] ?? '').trim();
      const dns = (stdout.match(/^CASCADE_DEST_DNS=(.*)$/m)?.[1] ?? '').trim();
      const inbound = (stdout.match(/^CASCADE_INBOUND=(.*)$/m)?.[1] ?? '').trim();
      return [
        `MAIN напрямую: ${direct}`,
        `Reality target ${sni}: ${dest || 'нет данных'}`,
        `DNS ${sni}: ${dns || 'нет данных'}`,
        inbound ? `inbound MAIN: ${redact(inbound)}` : 'inbound MAIN: нет данных',
        `x-ui: ${status}`,
        `порт ${port}: ${listen ? redact(listen) : 'нет слушателя'}`,
        log ? `журнал MAIN: ${redact(log.slice(-400))}` : 'журнал MAIN: значимых строк не найдено',
      ].join('; ');
    } catch (error) {
      return `доп. диагностика MAIN недоступна: ${redact(error instanceof Error ? error.message : String(error))}`;
    }
  }

  /**
   * Real client-path check. A temporary Xray client on MAIN authenticates to
   * MAIN's own client inbound over VLESS/REALITY using the stored client keys
   * and SNI, then fetches the egress IP through the managed AUX outbound.
   * Unlike the TLS cover probe and the plain AUX-outbound check, this exercises
   * the same credentials the end user's client has to present.
   */
  async clientChainFlow(main: ServerRecord, aux: ServerRecord): Promise<PingResult> {
    const target = `${main.host} · клиент → AUX (${aux.host})`;
    const started = Date.now();
    const fail = (detail: string): PingResult => ({
      target,
      kind: 'client-e2e',
      ok: false,
      rttMs: Date.now() - started,
      detail,
    });
    try {
      const cascade = this.store.getCascade();
      const settings = cascade?.settings;
      const secretRef = cascade
        ? (main.id === cascade.mainServerId
            ? `${DEPLOY_SECRET_PREFIX}${cascade.id}`
            : parallelMainSecretRef(cascade.id, main.id))
        : undefined;
      const raw = secretRef ? await this.secrets.get(secretRef) : undefined;
      const snapshot: DeploymentSecrets | undefined = raw
        ? (JSON.parse(raw) as DeploymentSecrets)
        : undefined;
      const missing: string[] = [];
      if (!settings) missing.push('настроек каскада');
      if (!snapshot?.clientUuid) missing.push('UUID клиента');
      if (!snapshot?.clientPublicKey) missing.push('публичного Reality-ключа клиента');
      if (!snapshot?.clientShortId) missing.push('shortId клиента');
      if (missing.length)
        return fail(
          `Клиентская E2E-проверка невозможна: нет ${missing.join(', ')}. Завершите активацию каскада заново.`,
        );

      const input = {
        clientPort: settings!.clientPort,
        clientUuid: snapshot!.clientUuid,
        clientPublicKey: snapshot!.clientPublicKey,
        clientShortId: snapshot!.clientShortId,
        clientSni: settings!.clientSni,
      };
      const run = async (flow: 'xtls-rprx-vision' | '') => {
        const script = buildMainCascadeE2eScript({ ...input, flow });
        const result = await this.ssh.execScript(main.id, script, 60000, { allowNonZeroExit: true });
        const ip = (result.stdout.match(/^CASCADE_E2E_CLIENT_IP=(\S+)$/m)?.[1] ?? '').trim();
        const exit = result.stderr.match(/CASCADE_E2E_EXIT=(\d+)/)?.[1];
        return {
          ok: result.code === 0 && result.stdout.includes('CASCADE_E2E_OK=1') && ip === aux.host.trim(),
          ip,
          exit,
          output: result.stderr || result.stdout || '',
        };
      };
      const primary = await run('xtls-rprx-vision');
      if (primary.ok)
        return {
          target,
          kind: 'client-e2e',
          ok: true,
          rttMs: Date.now() - started,
          detail: `Клиентский Reality-handshake прошёл, данные идут через AUX, внешний IP ${primary.ip}`,
        };
      const routing = explainDomain('api.ipify.org', settings!);
      const exitHint = primary.exit
        ? `curl exit ${primary.exit}${primary.exit === '28' ? ' — таймаут' : ''}`
        : 'код выхода неизвестен';
      if (primary.ip)
        return fail(
          `Клиент через MAIN получил внешний IP ${primary.ip}, а не AUX ${aux.host}. Роутинг api.ipify.org: ${routing.route}. Проверьте routing/fail-closed на MAIN.`,
        );
      const fallback = await run('');
      const panel = await this.panelClientContext(snapshot!.clientUuid);
      const flowVerdict = fallback.ok
        ? 'повтор без flow прошёл — сбой именно в Vision-пути: проверьте flow=xtls-rprx-vision у клиента в 3x-ui и в ссылке, а также версию Xray'
        : 'повтор без flow тоже не прошёл — причина не в flow, проверьте ключи/SNI и журнал MAIN';
      const context = await this.mainFailureContext(main, settings!.clientPort, settings!.clientSni);
      const reason = redact(primary.output.trim().slice(-240));
      return fail(
        `Клиентский Reality-handshake через MAIN не прошёл: ${exitHint}; ${panel}; роутинг api.ipify.org: ${routing.route}; ${flowVerdict}; ${context}. Журнал тестового клиента: ${reason}`,
      );
    } catch (error) {
      return fail(
        `Клиентская E2E-проверка завершилась ошибкой: ${redact(error instanceof Error ? error.message : String(error))}`,
      );
    }
  }

  /** Лёгкий опрос ресурсов: только CPU/RAM/диск/аптайм по SSH, без E2E-проб. */
  async serverMetricsBatch(): Promise<ServerMetrics[]> {
    const servers = this.store
      .listServers()
      .filter((server) =>
        server.role === 'main' ||
        (server.role === 'main-parallel' && server.status !== 'retired') ||
        server.role === 'aux'
      );
    return Promise.all(servers.map((server) => this.serverMetrics(server)));
  }

  /** Read one server's interface counters and turn them into bytes per second. */
  private async interfaceSpeed(server: ServerRecord): Promise<LinkSpeedSample> {
    const checkedAt = Date.now();
    const base: LinkSpeedSample = {
      serverId: server.id,
      host: server.host,
      role: server.role,
      ok: false,
      rxBps: 0,
      txBps: 0,
      checkedAt,
    };
    try {
      const { stdout } = await this.ssh.exec(server.id, buildInterfaceCountersScript(), 15000);
      const parsed = parseInterfaceCounters(stdout);
      if (!parsed)
        throw new Error('сервер не вернул счётчики интерфейса (нет default route или /proc/net/dev)');
      const speed = computeInterfaceSpeed(parsed.samples);
      if (!speed) throw new Error('не удалось вычислить скорость по счётчикам');
      return { ...base, ok: true, iface: speed.iface, rxBps: speed.rxBps, txBps: speed.txBps };
    } catch (error) {
      return { ...base, error: error instanceof Error ? error.message : String(error) };
    }
  }

  /**
   * Passive throughput estimate for the MAIN ↔ AUX link. It only reads
   * interface counters over SSH, so it generates no traffic and does not
   * compete with clients for bandwidth.
   */
  /** Write an event only when the VPN's up/down state actually changes. */
  private recordAvailability(report: ServerHealthReport): void {
    const profileId = this.store.getActiveProfile()?.id ?? 'default';
    const previous = this.availabilityByProfile.get(profileId) ?? initialVpnAvailability(report.checkedAt);
    // With parallel MAINs the VPN remains available while at least one MAIN
    // has healthy metrics and both data-path checks through the shared AUX.
    const vpnHealthy = report.mains && report.mains.length > 1
      ? report.mains.some((row) =>
          (!row.flow || row.flow.ok) &&
          (!row.clientFlow || row.clientFlow.ok) &&
          report.servers.find((server) => server.serverId === row.serverId)?.ok !== false
        )
      : report.ok;
    const transition = updateVpnAvailability(previous, { ...report, ok: vpnHealthy }, report.checkedAt);
    this.availabilityByProfile.set(profileId, transition.state);
    if (transition.event && transition.message) {
      this.store.addVpnAvailabilityEvent(transition.event, transition.message);
    }
  }

  async linkThroughput(): Promise<LinkThroughputReport> {
    const checkedAt = Date.now();
    const servers = this.store
      .listServers()
      .filter((server) => server.role === 'main' || server.role === 'aux');
    const main = servers.find((server) => server.role === 'main');
    const aux = servers.find((server) => server.role === 'aux');
    if (!main || !aux) {
      return {
        ok: false,
        mainToAuxBps: 0,
        auxToMainBps: 0,
        error: 'В профиле нет пары серверов MAIN и AUX.',
        checkedAt,
      };
    }
    const [mainSample, auxSample] = await Promise.all([this.interfaceSpeed(main), this.interfaceSpeed(aux)]);
    const ok = mainSample.ok && auxSample.ok;
    if (!ok) {
      const error = [mainSample, auxSample]
        .filter((sample) => !sample.ok)
        .map((sample) => `${sample.role} ${sample.host}: ${sample.error ?? 'нет данных'}`)
        .join('; ');
      return { ok, mainToAuxBps: 0, auxToMainBps: 0, main: mainSample, aux: auxSample, error, checkedAt };
    }
    return { ok, ...estimateLinkRates(mainSample, auxSample), main: mainSample, aux: auxSample, checkedAt };
  }

  async serverHealth(): Promise<ServerHealthReport> {
    const allServers = this.store.listServers();
    const primary = allServers.find((server) => server.role === 'main');
    const aux = allServers.find((server) => server.role === 'aux');
    const parallels = allServers
      .filter((server) => server.role === 'main-parallel' && server.status !== 'retired' && server.status !== 'new')
      .sort((a, b) => a.createdAt - b.createdAt);
    const activeMains = primary
      ? [primary, ...parallels.filter((server) => server.id !== primary.id)]
      : parallels;
    const metrics = await this.serverMetricsBatch();
    const mains = await Promise.all(activeMains.map(async (main) => ({
      serverId: main.id,
      host: main.host,
      primary: main.id === primary?.id,
      flow: aux ? await this.dataFlow(main, aux) : undefined,
      clientFlow: aux ? await this.clientChainFlow(main, aux) : undefined,
    })));
    const primaryRow = mains.find((row) => row.primary) ?? mains[0];
    const failed = metrics.filter((item) => !item.ok);
    const pathFailures = mains.flatMap((row) =>
      [row.flow, row.clientFlow].filter((item): item is PingResult => !!item && !item.ok)
    );
    const brokenMains = mains.filter((row) =>
      (row.flow && !row.flow.ok) || (row.clientFlow && !row.clientFlow.ok)
    );
    const healthyMains = mains.filter((row) =>
      (!row.flow || row.flow.ok) && (!row.clientFlow || row.clientFlow.ok)
    );
    const describeMain = (row: (typeof mains)[number]) =>
      row.primary ? `основной MAIN ${row.host}` : `параллельный MAIN ${row.host}`;
    const failureDetail = (row: (typeof mains)[number]) =>
      row.clientFlow && !row.clientFlow.ok ? row.clientFlow.detail : row.flow?.detail;
    let verdict: string;
    if (failed.length) {
      verdict = `${failed.length} сервер(ов) недоступны по SSH: ${failed.map((item) => item.host).join(', ')}.`;
      if (brokenMains.length && healthyMains.length) {
        verdict += ` Трафик продолжает идти через ${healthyMains.map(describeMain).join(', ')}.`;
      } else if (brokenMains.length) {
        verdict += ` Сквозной канал не подтверждён: ${brokenMains.map((row) => `${describeMain(row)}: ${failureDetail(row)}`).join('; ')}`;
      }
    } else if (pathFailures.length) {
      const details = brokenMains.map((row) => `${describeMain(row)}: ${failureDetail(row)}`).join('; ');
      verdict = healthyMains.length
        ? `Серверы доступны, но часть MAIN не прошла проверку: ${details}. Трафик продолжает идти через ${healthyMains.map(describeMain).join(', ')}.`
        : `Серверы доступны, но сквозной канал не подтверждён: ${details}`;
    } else {
      verdict = activeMains.length > 1
        ? 'Серверы доступны, данные идут через AUX через основной и параллельные MAIN, включая клиентский Reality-handshake.'
        : 'Серверы доступны, данные идут через AUX, включая клиентский Reality-handshake.';
    }
    const ok = failed.length === 0 && pathFailures.length === 0;
    const report: ServerHealthReport = {
      servers: metrics,
      flow: primaryRow?.flow,
      clientFlow: primaryRow?.clientFlow,
      mains,
      ok,
      verdict,
      checkedAt: Date.now(),
    };
    this.store.addEvent(ok ? 'success' : 'warning', 'Состояние серверов', verdict);
    this.recordAvailability(report);
    return report;
  }

  async pingNow(main?: ServerRecord, aux?: ServerRecord, additionalMains: ServerRecord[] = []): Promise<LinkCheck> {
    const results: PingResult[] = [];
    const cascadeSettings = this.store.getCascade()?.settings;
    const extraMains = additionalMains.filter((server) => server.id !== main?.id && server.role === 'main-parallel' && server.status !== 'retired');
    const extraSshOk = new Map<string, boolean | undefined>();
    let mainSshOk: boolean | undefined;
    let auxSshOk: boolean | undefined;
    let auxSshDetail = '';
    if (main) {
      const clientPort = cascadeSettings?.clientPort ?? 443;
      const [icmp, tcp] = await Promise.all([this.ping(main.host), this.tcp(main.host, clientPort)]);
      results.push(icmp, { ...tcp, target: `${main.host}:${clientPort}` });
      const publicHost = main.publicHost?.trim();
      if (publicHost && publicHost !== main.host) {
        const publicTcp = await this.tcp(publicHost, clientPort);
        results.push({ ...publicTcp, target: `${publicHost}:${clientPort} · публичный домен` });
      }
      // SSH is deliberately checked only on an explicit user action, never in background polling.
      const ssh = await this.ssh.testConnection(main.id);
      mainSshOk = ssh.ok;
      results.push({
        target: `${main.host}:${main.sshPort}`,
        kind: 'ssh',
        ok: ssh.ok,
        rttMs: ssh.latencyMs,
        detail: ssh.message,
      });
    }
    for (const extra of extraMains) {
      const clientPort = cascadeSettings?.clientPort ?? 443;
      const [icmp, tcp] = await Promise.all([this.ping(extra.host), this.tcp(extra.host, clientPort)]);
      results.push(icmp, { ...tcp, target: `${extra.host}:${clientPort}` });
      const publicHost = extra.publicHost?.trim();
      if (publicHost && publicHost !== extra.host) {
        const publicTcp = await this.tcp(publicHost, clientPort);
        results.push({ ...publicTcp, target: `${publicHost}:${clientPort} · публичный домен` });
      }
      const ssh = await this.ssh.testConnection(extra.id);
      extraSshOk.set(extra.id, ssh.ok);
      results.push({
        target: `${extra.host}:${extra.sshPort}`,
        kind: 'ssh',
        ok: ssh.ok,
        rttMs: ssh.latencyMs,
        detail: ssh.message,
      });
    }
    if (aux) {
      const icmp = await this.ping(aux.host);
      results.push(icmp);
      const ssh = await this.ssh.testConnection(aux.id);
      auxSshOk = ssh.ok;
      auxSshDetail = ssh.message;
      results.push({
        target: `${aux.host}:${aux.sshPort}`,
        kind: 'ssh',
        ok: ssh.ok,
        rttMs: ssh.latencyMs,
        detail: ssh.message,
      });
    }
    if (main && aux) {
      const auxPort = cascadeSettings?.auxPort ?? 443;
      const auxSni = cascadeSettings?.auxSni ?? 'www.microsoft.com';
      const remoteAux = safeHost(aux.host);
      const remoteSni = safeHost(auxSni);
      const remoteMain = safeHost(main.host);
      const mainAuxTarget = `${main.host} → ${aux.host}:${auxPort}`;
      const mainAuxSniTarget = `${mainAuxTarget} · SNI ${auxSni}`;
      const clientE2eTarget = `${main.host} · клиент → AUX (${aux.host})`;
      const skipped = (target: string, kind: PingResult['kind'], reason: string): PingResult => ({
        target,
        kind,
        ok: false,
        skipped: true,
        detail: `Не выполнялось: ${reason}`,
      });
      if (mainSshOk === false) {
        // Every MAIN-side remote probe runs over SSH. Without it they are inconclusive,
        // not failed: do not blame the MAIN → AUX link for an SSH outage.
        const reason = 'нет SSH-доступа к MAIN, команды на MAIN не запускались.';
        results.push(
          skipped(mainAuxTarget, 'tcp', reason),
          skipped(mainAuxSniTarget, 'reality-handshake', reason),
          skipped(clientE2eTarget, 'client-e2e', reason),
        );
      } else if (remoteAux && remoteSni) {
        const endpoint = `${remoteAux.includes(':') ? `[${remoteAux}]` : remoteAux}:${auxPort}`;
        const probe = `timeout 3 bash -c '</dev/tcp/${remoteAux}/${auxPort}' && echo TCP_OK || echo TCP_FAIL; timeout 5 openssl s_client -connect '${endpoint}' -servername '${remoteSni}' -brief </dev/null 2>&1 | head -n 8`;
        const viaMain = await this.ssh
          .exec(main.id, `bash -lc ${shellQuote(probe)}`, 10000)
          .catch((e) => ({ stdout: '', stderr: (e as Error).message, code: 1 }));
        const tcpOk = viaMain.stdout.includes('TCP_OK');
        const tlsOk = /Protocol version:|CONNECTION ESTABLISHED|Ciphersuite:/i.test(viaMain.stdout);
        results.push({
          target: mainAuxTarget,
          kind: 'tcp',
          ok: tcpOk,
          detail: tcpOk
            ? 'MAIN достигает AUX по TCP'
            : 'MAIN не может открыть TCP до AUX: ' +
              (viaMain.stderr || viaMain.stdout || 'нет ответа').slice(0, 160),
        });
        results.push({
          target: mainAuxSniTarget,
          kind: 'reality-handshake',
          ok: tcpOk && tlsOk,
          detail: !tcpOk
            ? 'TLS-проба невозможна: TCP-порт недоступен'
            : tlsOk
              ? 'TLS-проба на порту и SNI получила ответ; это не подтверждает REALITY-аутентификацию или E2E-маршрутизацию'
              : 'TCP работает, но TLS-проба не получила ожидаемый ответ; проверьте Xray и SNI',
        });
        // TLS/SNI above only proves a cover handshake; this one authenticates with the real client keys.
        results.push(await this.clientChainFlow(main, aux));
      } else {
        const reason =
          'Удалённая shell-проба MAIN → AUX поддерживает IPv4 или DNS-имя; для IPv6 остаются локальные ICMP/TCP/SSH-проверки.';
        results.push(
          { target: mainAuxTarget, kind: 'tcp', ok: false, detail: reason },
          { target: mainAuxSniTarget, kind: 'reality-handshake', ok: false, detail: reason },
        );
        results.push(await this.clientChainFlow(main, aux));
      }
      if (remoteMain) {
        if (auxSshOk === false) {
          results.push(
            skipped(`${aux.host} → ${main.host}`, 'icmp', 'нет SSH-доступа к AUX, обратный ICMP не проверялся.'),
          );
        } else {
          const reverse = await this.ssh
            .exec(aux.id, `ping -c 2 -W 1 '${remoteMain}'`, 5000)
            .then((r) => r.code === 0)
            .catch(() => false);
          results.push({
            target: `${aux.host} → ${main.host}`,
            kind: 'icmp',
            ok: reverse,
            detail: reverse ? 'AUX достигает MAIN по ICMP' : 'Обратный ICMP не проходит; возможна фильтрация',
          });
        }
      } else {
        results.push({
          target: `${aux.host} → ${main.host}`,
          kind: 'icmp',
          ok: false,
          detail:
            'Удалённая ICMP-проба из AUX пока поддерживает IPv4 или DNS-имя; IPv6 можно проверить локально.',
        });
      }
      for (const extra of extraMains) {
        const extraAuxTarget = `${extra.host} → ${aux.host}:${auxPort}`;
        const extraAuxSniTarget = `${extraAuxTarget} · SNI ${auxSni}`;
        const extraClientE2eTarget = `${extra.host} · клиент → AUX (${aux.host})`;
        if (extraSshOk.get(extra.id) === false) {
          const reason = 'нет SSH-доступа к параллельному MAIN, команды на нём не запускались.';
          results.push(
            skipped(extraAuxTarget, 'tcp', reason),
            skipped(extraAuxSniTarget, 'reality-handshake', reason),
            skipped(extraClientE2eTarget, 'client-e2e', reason),
          );
        } else if (remoteAux && remoteSni) {
          const endpoint = `${remoteAux.includes(':') ? `[${remoteAux}]` : remoteAux}:${auxPort}`;
          const probe = `timeout 3 bash -c '</dev/tcp/${remoteAux}/${auxPort}' && echo TCP_OK || echo TCP_FAIL; timeout 5 openssl s_client -connect '${endpoint}' -servername '${remoteSni}' -brief </dev/null 2>&1 | head -n 8`;
          const viaExtra = await this.ssh
            .exec(extra.id, `bash -lc ${shellQuote(probe)}`, 10000)
            .catch((e) => ({ stdout: '', stderr: (e as Error).message, code: 1 }));
          const tcpOk = viaExtra.stdout.includes('TCP_OK');
          const tlsOk = /Protocol version:|CONNECTION ESTABLISHED|Ciphersuite:/i.test(viaExtra.stdout);
          results.push({
            target: extraAuxTarget,
            kind: 'tcp',
            ok: tcpOk,
            detail: tcpOk
              ? 'Параллельный MAIN достигает AUX по TCP'
              : 'Параллельный MAIN не может открыть TCP до AUX: ' +
                (viaExtra.stderr || viaExtra.stdout || 'нет ответа').slice(0, 160),
          });
          results.push({
            target: extraAuxSniTarget,
            kind: 'reality-handshake',
            ok: tcpOk && tlsOk,
            detail: !tcpOk
              ? 'TLS-проба невозможна: TCP-порт недоступен'
              : tlsOk
                ? 'TLS-проба на порту и SNI получила ответ; это не подтверждает REALITY-аутентификацию или E2E-маршрутизацию'
                : 'TCP работает, но TLS-проба не получила ожидаемый ответ; проверьте Xray и SNI',
          });
          results.push(await this.clientChainFlow(extra, aux));
        } else {
          const reason =
            'Удалённая shell-проба MAIN → AUX поддерживает IPv4 или DNS-имя; для IPv6 остаются локальные ICMP/TCP/SSH-проверки.';
          results.push(
            { target: extraAuxTarget, kind: 'tcp', ok: false, detail: reason },
            { target: extraAuxSniTarget, kind: 'reality-handshake', ok: false, detail: reason },
          );
          results.push(await this.clientChainFlow(extra, aux));
        }
        const extraRemote = safeHost(extra.host);
        if (extraRemote) {
          if (auxSshOk === false) {
            results.push(
              skipped(`${aux.host} → ${extra.host}`, 'icmp', 'нет SSH-доступа к AUX, обратный ICMP не проверялся.'),
            );
          } else {
            const reverse = await this.ssh
              .exec(aux.id, `ping -c 2 -W 1 '${extraRemote}'`, 5000)
              .then((r) => r.code === 0)
              .catch(() => false);
            results.push({
              target: `${aux.host} → ${extra.host}`,
              kind: 'icmp',
              ok: reverse,
              detail: reverse ? 'AUX достигает параллельный MAIN по ICMP' : 'Обратный ICMP до параллельного MAIN не проходит; возможна фильтрация',
            });
          }
        } else {
          results.push({
            target: `${aux.host} → ${extra.host}`,
            kind: 'icmp',
            ok: false,
            detail:
              'Удалённая ICMP-проба из AUX пока поддерживает IPv4 или DNS-имя; IPv6 можно проверить локально.',
          });
        }
      }
    }
    const failed = results.filter((result) => !result.ok && !result.skipped);
    const skippedResults = results.filter((result) => result.skipped);
    let verdict = 'Связность в проверенных направлениях в норме.';
    const localMain = results.filter(
      (r) => !r.skipped && r.kind !== 'client-e2e' && r.target.startsWith(main?.host ?? '___'),
    );
    const mainAux = results.find((r) => r.kind === 'tcp' && r.target.includes(' → ') && !r.skipped);
    const mainAuxReality = results.find((r) => r.kind === 'reality-handshake' && !r.skipped);
    const clientE2e = results.find((r) => r.kind === 'client-e2e' && !r.skipped);
    const mainIcmp = main ? results.find((r) => r.kind === 'icmp' && r.target === main.host) : undefined;
    const mainTcp = main
      ? results.find(
          (r) => r.kind === 'tcp' && r.target === `${main.host}:${cascadeSettings?.clientPort ?? 443}`,
        )
      : undefined;
    const mainSsh = main
      ? results.find((r) => r.kind === 'ssh' && r.target.startsWith(`${main.host}:`))
      : undefined;
    const mainSshFailed = mainSshOk === false;
    const auxSshFailed = auxSshOk === false;
    // AUX's own SSH failure has a dedicated verdict below unless another check also failed.
    const dataFailures = failed.filter(
      (result) =>
        !(aux && auxSshFailed && result.kind === 'ssh' && result.target.startsWith(`${aux.host}:`)),
    );
    if (main && mainIcmp?.ok && mainTcp && !mainTcp.ok) {
      verdict =
        'MAIN отвечает по сети, но клиентский порт недоступен. Проверьте Xray/3x-ui, firewall и порт inbound.';
    } else if (main && mainIcmp && !mainIcmp.ok && mainSsh && !mainSsh.ok) {
      verdict = 'MAIN не отвечает по ICMP и SSH. Проверьте IP и состояние VPS в панели провайдера.';
    } else if (main && mainSshFailed) {
      const auxNote = aux && auxSshFailed
        ? ` SSH к AUX (${aux.host}) тоже недоступен: ${auxSshDetail}.`
        : aux
          ? ' SSH к AUX доступен.'
          : '';
      const localNote =
        mainIcmp?.ok || mainTcp?.ok
          ? ' Локально MAIN отвечает по ICMP/TCP, но это не подтверждает работу VPN и sshd.'
          : '';
      verdict =
        `SSH к MAIN (${main.host}) недоступен: ${mainSsh?.detail ?? 'нет данных'}.${auxNote}${localNote} ` +
        'Удалённые проверки MAIN → AUX, TLS/SNI и клиентский E2E не выполнялись; это не доказывает сбой канала MAIN → AUX.';
    } else if (dataFailures.length) {
      if (main && aux && mainAux && !mainAux.ok && !mainAux.detail.includes('IPv6'))
        verdict =
          'Проблема на участке MAIN → AUX: TCP-порт недоступен. Проверьте Xray и firewall на AUX или замените AUX.';
      else if (main && aux && mainAuxReality && !mainAuxReality.ok && !mainAuxReality.detail.includes('IPv6'))
        verdict =
          'MAIN достигает AUX по TCP, но TLS/REALITY-проба не прошла. Проверьте SNI, ключи и конфигурацию Xray на AUX.';
      else if (clientE2e && !clientE2e.ok)
        verdict = `Клиентский Reality-handshake через MAIN не прошёл: ${clientE2e.detail}`;
      else if (main && localMain.length && localMain.every((r) => !r.ok))
        verdict = 'MAIN недоступен с этого компьютера. Проверьте сервер в панели провайдера.';
      else verdict = `${dataFailures.length} проверок завершились ошибкой. Подробности приведены в таблице.`;
    } else if (aux && auxSshFailed) {
      verdict = `Остальные проверки прошли, но SSH к AUX (${aux.host}) недоступен: ${auxSshDetail}. Обратный ICMP не проверялся.`;
    } else if (skippedResults.length) {
      verdict = `${skippedResults.length} удалённых проверок не выполнялись из-за недоступности SSH. Подробности приведены в таблице.`;
    }
    if (extraMains.length) {
      const belongsToExtra = (target: string) =>
        extraMains.some(
          (extra) =>
            target.startsWith(extra.host) ||
            target.includes(`→ ${extra.host}`) ||
            Boolean(extra.publicHost && target.startsWith(extra.publicHost)),
        );
      const extraFailed = failed.filter((result) => belongsToExtra(result.target));
      const extraSkipped = skippedResults.filter((result) => belongsToExtra(result.target));
      const primaryProblem =
        failed.some((result) => !belongsToExtra(result.target)) ||
        skippedResults.some((result) => !belongsToExtra(result.target));
      const names = extraMains.map((extra) => `${extra.label} (${extra.host})`).join(', ');
      if (!extraFailed.length && !extraSkipped.length) {
        if (primaryProblem) verdict += ` Параллельный MAIN (${names}) прошёл проверки.`;
      } else {
        const details = [...extraFailed, ...extraSkipped]
          .slice(0, 3)
          .map((result) => `${result.target}: ${result.detail}`)
          .join('; ');
        verdict += ` Параллельный MAIN (${names}): ${extraSkipped.length && !extraFailed.length ? 'часть удалённых проверок не выполнялась' : 'есть ошибки'} — ${details}.`;
      }
    }
    for (const result of results)
      if (!result.skipped)
        this.store.savePing('manual', result.kind, result.ok, result.rttMs, result.lossPct, result.detail);
    const report: LinkCheck = {
      id: cryptoRandomId(),
      label: 'Ручная проверка связности',
      results,
      verdict,
      checkedAt: Date.now(),
    };
    this.store.addEvent(failed.length || skippedResults.length ? 'warning' : 'success', 'Проверка связности', verdict);
    return report;
  }
}

function parseKeyValues(output: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of output.split(/\r?\n/)) {
    const index = line.indexOf('=');
    if (index > 0) result[line.slice(0, index).trim()] = line.slice(index + 1).trim();
  }
  return result;
}
function safeHost(host: string): string {
  return /^[a-zA-Z0-9.-]+$/.test(host) ? host : '';
}
function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}
function cryptoRandomId(): string {
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}
