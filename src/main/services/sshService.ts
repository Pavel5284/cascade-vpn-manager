import { Client, type ClientChannel, type ConnectConfig } from 'ssh2';
import { createHash } from 'node:crypto';
import net from 'node:net';
import type { ServerRecord, SshTestResult, HostKeyInspection, PreflightReport } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { buildEnsureSwapScript } from '../builders/swap';
import { assessVpsResources } from '../builders/resourceAssessment';

export class SshService {
  private failures = new Map<string, number>();
  private active = new Map<string, number>();

  constructor(private readonly store: Store, private readonly secrets: SecretStore) {}

  async inspectHostKey(id: string): Promise<HostKeyInspection> {
    const server = this.requireServer(id);
    const client = new Client();
    return new Promise((resolve, reject) => {
      let captured = '';
      let settled = false;
      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        client.end();
        if (captured) {
          resolve({ fingerprint: captured, note: 'Отпечаток получен до SSH-аутентификации. Сверьте его с консолью провайдера, затем подтвердите доверие.' });
        } else {
          reject(new Error(err ? friendlySshError(err) : 'Не удалось получить host key сервера'));
        }
      };
      const timer = setTimeout(() => finish(new Error('Таймаут SSH handshake')), 12000);
      const options: ConnectConfig = {
        host: server.host, port: server.sshPort, username: server.sshUser,
        readyTimeout: 10000, hostHash: 'sha256',
        // Deliberately reject the host key at handshake: no password is sent to an untrusted host.
        hostVerifier: (hash: string) => { captured = hash; clearTimeout(timer); queueMicrotask(() => finish()); return false; }
      };
      client.on('error', (error) => { clearTimeout(timer); finish(error); });
      client.on('close', () => { clearTimeout(timer); if (!settled) finish(); });
      try { client.connect(options); } catch (error) { clearTimeout(timer); finish(error as Error); }
    });
  }

  /**
   * Return an OpenSSH known_hosts line for the confirmed server host key.
   * The raw key is captured before authentication and must hash to the
   * operator-confirmed fingerprint stored for this server.
   */
  async hostKnownHostsLine(id: string): Promise<string> {
    const server = this.requireServer(id);
    const expectedFingerprint = this.store.getHostFingerprint(id);
    if (!expectedFingerprint) throw new Error('Host key не подтверждён.');
    const client = new Client();
    return new Promise((resolve, reject) => {
      let captured: Buffer | undefined;
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const finish = (error?: Error) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        client.end();
        if (!captured) {
          reject(error ?? new Error('Host key не получен.'));
          return;
        }
        let knownHostLine: string;
        try {
          // ssh2 emits "Host denied (verification failed)" after hostVerifier
          // returns false; by then the raw key is already captured.
          const digest = createHash('sha256').update(captured).digest('hex');
          if (digest !== expectedFingerprint) {
            reject(new Error('Отпечаток SSH host key не совпадает с сохранённым.'));
            return;
          }
          knownHostLine = formatKnownHostsLine(server.host, server.sshPort, captured);
        } catch (parseError) {
          reject(parseError as Error);
          return;
        }
        resolve(knownHostLine);
      };
      timer = setTimeout(() => finish(new Error('Таймаут SSH handshake')), 12000);
      const options: ConnectConfig = {
        host: server.host, port: server.sshPort, username: server.sshUser,
        readyTimeout: 10000,
        hostVerifier: (key: Buffer) => {
          captured = Buffer.from(key);
          queueMicrotask(() => finish());
          return false;
        }
      };
      client.on('error', (error) => finish(error));
      client.on('close', () => { if (!settled) finish(new Error('SSH-соединение закрыто до получения host key.')); });
      try { client.connect(options); } catch (error) { finish(error as Error); }
    });
  }

  async testConnection(id: string): Promise<SshTestResult> {
    const server = this.requireServer(id);
    const fingerprint = this.store.getHostFingerprint(id);
    if (!fingerprint) return { ok: false, message: 'Сначала получите и подтвердите host key сервера.' };
    const count = this.failures.get(id) ?? 0;
    if (count >= 2) return { ok: false, message: 'Сработал circuit breaker: после двух ошибок входа новые попытки остановлены. Проверьте пароль и нажмите «Сбросить блокировку» в карточке сервера.' };
    const started = Date.now();
    try {
      const password = await this.passwordFor(id);
      const client = await this.connect(server, password, fingerprint, true);
      let output: { stdout: string; stderr: string; code: number | null };
      try { output = await this.execOn(client, 'printf "CASCADE_SSH_OK\\n"; id -u; uname -srm', 8000); }
      finally { client.end(); }
      this.failures.set(id, 0);
      this.store.updateServerStatus(id, 'ready');
      return { ok: true, message: 'SSH-подключение установлено', latencyMs: Date.now() - started, remote: output.stdout.trim().replace(/\n/g, ' · ') };
    } catch (error) {
      const message = friendlySshError(error as Error);
      if (isAuthFailure(error as Error)) this.failures.set(id, count + 1);
      this.store.updateServerStatus(id, 'degraded', message);
      return { ok: false, message };
    }
  }

  /** Clears both auth failures and any stale in-flight connection counter. */
  resetCircuitBreaker(id: string): void {
    this.failures.delete(id);
    this.active.delete(id);
  }

  /** Keep the first SSH session alive while checking a genuinely new session.
   * If the new login fails, restore the previous SSH drop-in over the original session. */
  async applyScriptAndVerify(id: string, script: string, timeoutMs = 600000): Promise<string> {
    const server = this.requireServer(id);
    const fingerprint = this.store.getHostFingerprint(id);
    if (!fingerprint) throw new Error('Host key не подтверждён.');
    const password = await this.passwordFor(id);
    const original = await this.connect(server, password, fingerprint, true);
    try {
      const result = await this.execOn(original, 'bash -s', timeoutMs, script);
      if (result.code !== 0) throw new Error(result.stderr.trim() || `Скрипт завершился с кодом ${result.code}`);
      try {
        const verification = await this.connect(server, password, fingerprint, true);
        verification.end();
      } catch (verifyError) {
        const rollback = `if [ -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup ]; then cp -a /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup /etc/ssh/sshd_config.d/00-cascade-hardening.conf; else rm -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf; fi; sshd -t && systemctl reload ssh`;
        const rollbackResult = await this.execOn(original, rollback, 20000).catch(() => null);
        const rollbackText = rollbackResult?.code === 0 ? 'Предыдущая SSH-конфигурация восстановлена.' : 'Автоматический откат не подтверждён: используйте консоль/rescue провайдера.';
        throw new Error(`Новое SSH-подключение не прошло проверку. ${rollbackText} Причина: ${friendlySshError(verifyError as Error)}`);
      }
      this.failures.set(id, 0);
      this.store.updateServerStatus(id, 'ready');
      return result.stdout.trim();
    } finally { original.end(); }
  }

  async exec(id: string, command: string, timeoutMs = 30000): Promise<{ stdout: string; stderr: string; code: number | null }> {
    return this.execCommand(id, command, timeoutMs);
  }

  /** Send a script over the authenticated SSH channel's stdin, never in argv/process listings. */
  async execScript(
    id: string,
    script: string,
    timeoutMs = 30000,
    options: { allowNonZeroExit?: boolean } = {}
  ): Promise<{ stdout: string; stderr: string; code: number | null }> {
    if (script.length > 2_000_000) throw new Error('Удалённый скрипт превышает допустимый размер 2 МБ.');
    return this.execCommand(id, 'bash -s', timeoutMs, script, options.allowNonZeroExit ?? false);
  }

  private async execCommand(
    id: string,
    command: string,
    timeoutMs: number,
    input?: string,
    allowNonZeroExit = false
  ): Promise<{ stdout: string; stderr: string; code: number | null }> {
    const server = this.requireServer(id);
    const fingerprint = this.store.getHostFingerprint(id);
    if (!fingerprint) throw new Error('Host key не подтверждён. Сначала подтвердите отпечаток сервера.');
    const active = this.active.get(id) ?? 0;
    if (active >= 3) throw new Error('Достигнут лимит: не более трёх параллельных SSH-соединений на сервер. Нажмите «Сбросить circuit breaker» в карточке сервера и повторите.');
    this.active.set(id, active + 1);
    const count = this.failures.get(id) ?? 0;
    if (count >= 2) { this.active.set(id, active); throw new Error('Circuit breaker остановил SSH-попытки после двух ошибок аутентификации.'); }
    let client: Client | undefined;
    let result: { stdout: string; stderr: string; code: number | null };
    try {
      client = await this.connect(server, await this.passwordFor(id), fingerprint, true);
      result = await this.execOn(client, command, timeoutMs, input);
      this.failures.set(id, 0);
    } catch (error) {
      if (isAuthFailure(error as Error)) this.failures.set(id, count + 1);
      throw new Error(friendlySshError(error as Error));
    } finally {
      client?.end();
      this.active.set(id, Math.max(0, (this.active.get(id) ?? 1) - 1));
    }
    if (!allowNonZeroExit && result.code !== 0) {
      const failure = new Error(result.stderr.trim() || `Удалённая команда завершилась с кодом ${result.code}`);
      throw new Error(friendlySshError(failure));
    }
    return result;
  }

  private forwardOrigin(server: net.Server): string {
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Не удалось открыть локальный порт SSH-туннеля.');
    return `http://127.0.0.1:${address.port}`;
  }

  /** Creates a loopback-only local TCP forward to a service listening on the remote server's loopback. */
  async withLocalForward<T>(id: string, remotePort: number, callback: (localOrigin: string) => Promise<T>): Promise<T> {
    if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) throw new Error('Некорректный удалённый порт SSH-туннеля.');
    const server = this.requireServer(id);
    const fingerprint = this.store.getHostFingerprint(id);
    if (!fingerprint) throw new Error('Host key не подтверждён.');
    const active = this.active.get(id) ?? 0;
    if (active >= 3) throw new Error('Достигнут лимит: не более трёх параллельных SSH-соединений на сервер. Нажмите «Сбросить circuit breaker» в карточке сервера и повторите.');
    const failures = this.failures.get(id) ?? 0;
    if (failures >= 2) throw new Error('Circuit breaker остановил SSH-попытки после двух ошибок аутентификации.');
    this.active.set(id, active + 1);
    let client: Client | undefined;
    const localSockets = new Set<net.Socket>();
    const forwardServer = net.createServer((localSocket) => {
      localSockets.add(localSocket);
      localSocket.once('close', () => localSockets.delete(localSocket));
      let remoteStream: ClientChannel | undefined;
      const closeBoth = () => {
        localSocket.destroy();
        if (remoteStream && !remoteStream.destroyed) remoteStream.destroy();
      };
      // HTTP clients (undici/fetch) may abort a request or close a keep-alive
      // socket while ssh2 is still delivering data. Without an 'error' listener
      // Node promotes write-after-FIN/ECONNRESET to an uncaughtException and
      // Electron shows the "JavaScript error in the main process" dialog.
      localSocket.on('error', closeBoth);
      if (!client) { localSocket.destroy(); return; }
      client.forwardOut(localSocket.remoteAddress ?? '127.0.0.1', localSocket.remotePort ?? 0, '127.0.0.1', remotePort, (error, stream) => {
        if (error || !stream) { localSocket.destroy(); return; }
        remoteStream = stream;
        stream.once('error', closeBoth);
        stream.once('close', () => localSocket.destroy());
        localSocket.once('close', () => { if (!stream.destroyed) stream.destroy(); });
        localSocket.pipe(stream);
        stream.pipe(localSocket);
      });
    });
    forwardServer.on('error', (error) => {
      console.error('Ошибка локального SSH-туннеля:', error.message);
    });
    try {
      client = await this.connect(server, await this.passwordFor(id), fingerprint, true);
      await new Promise<void>((resolve, reject) => {
        forwardServer.once('error', reject);
        forwardServer.listen(0, '127.0.0.1', () => { forwardServer.removeListener('error', reject); resolve(); });
      });
      const origin = this.forwardOrigin(forwardServer);
      this.failures.set(id, 0);
      return await callback(origin);
    } catch (error) {
      if (isAuthFailure(error as Error)) this.failures.set(id, failures + 1);
      throw new Error(friendlySshError(error as Error));
    } finally {
      for (const socket of localSockets) socket.destroy();
      await new Promise<void>((resolve) => {
        if (!forwardServer.listening) { resolve(); return; }
        forwardServer.close(() => resolve());
      });
      client?.end();
      this.active.set(id, Math.max(0, (this.active.get(id) ?? 1) - 1));
    }
  }

  async ensureSwap(id: string): Promise<{ ok: boolean; swapMb: number; message: string }> {
    const { stdout } = await this.execScript(id, buildEnsureSwapScript(), 90000);
    const values = parseKeyValues(stdout);
    const action = values.SWAP_ACTION ?? 'unknown';
    const swapMb = Number(values.SWAP_TOTAL_MB ?? 0);
    const messages: Record<string, string> = {
      created: 'Создан и включён SWAP 1 GiB. Автоматическое подключение после перезагрузки настроено.',
      activated_existing: 'Ранее созданный файл SWAP активирован. Автоматическое подключение уже настроено.',
      already_present: `SWAP уже настроен (${swapMb} MiB). Существующие настройки не менялись.`,
      skipped_insufficient_disk: 'Недостаточно свободного места для безопасного создания SWAP 1 GiB. Нужно не менее 1.2 GiB свободного места.',
      skipped_path_exists: 'Файл /swapfile-cascade уже существует, но не зарегистрирован как SWAP. Приложение не перезаписывало его.',
      failed_to_activate_existing: 'Не удалось активировать существующий файл /swapfile-cascade.',
      failed_to_activate: 'Файл SWAP не удалось активировать. Созданный приложением файл удалён.',
      failed_to_allocate: 'Не удалось выделить 1 GiB под файл SWAP.'
    };
    const message = messages[action] ?? `Неизвестный результат настройки SWAP: ${action}`;
    const ok = ['created', 'activated_existing', 'already_present'].includes(action) && swapMb >= 512;
    this.store.addEvent(ok ? 'success' : 'warning', 'Настройка SWAP', message);
    return { ok, swapMb, message };
  }

  async preflight(id: string): Promise<PreflightReport> {
    const server = this.requireServer(id);
    const script = [
      'set +e',
      'printf "UID=%s\\n" "$(id -u)"',
      '. /etc/os-release 2>/dev/null; printf "OS_ID=%s\\nOS_VERSION=%s\\nOS_NAME=%s\\n" "${ID:-unknown}" "${VERSION_ID:-unknown}" "${PRETTY_NAME:-unknown}"',
      'printf "ARCH=%s\\n" "$(dpkg --print-architecture 2>/dev/null || uname -m)"',
      'printf "VIRT=%s\\n" "$(systemd-detect-virt 2>/dev/null || echo unknown)"',
      'printf "CPU=%s\\n" "$(nproc 2>/dev/null || echo 0)"',
      `printf "MEM_MB=%s\\n" "$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)"`,
      `printf "SWAP_TOTAL_MB=%s\\n" "$(awk '/SwapTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)"`,
      `printf "DISK_DEVICE_GB=%s\\n" "$(lsblk -b -ndo SIZE,TYPE 2>/dev/null | awk '$2=="disk" {sum += $1} END {if (sum > 0) printf "%.1f", sum/1000000000}')"`,
      `printf "DISK_FS_TOTAL_GIB=%s\\n" "$(df -Pk / | awk 'NR==2 {printf "%.1f", $2/1024/1024}')"`,
      `printf "DISK_FREE_GIB=%s\\n" "$(df -Pk / | awk 'NR==2 {printf "%.1f", $4/1024/1024}')"`,
      'printf "SSH_PORTS=%s\\n" "$(ss -ltnH 2>/dev/null | awk \'{print $4}\' | sed -E \'s/.*:([0-9]+)$/\\1/\' | sort -nu | paste -sd, -)"',
      'printf "SYSTEMD=%s\\n" "$(command -v systemctl >/dev/null && echo yes || echo no)"',
      'xray_source=none; if command -v xray >/dev/null 2>&1 || test -x /usr/local/bin/xray; then xray_source=system; fi; if compgen -G "/usr/local/x-ui/bin/xray-linux-*" >/dev/null 2>&1; then if [ "$xray_source" = none ]; then xray_source=3x-ui; else xray_source=system+3x-ui; fi; fi; if [ "$xray_source" = none ]; then echo XRAY=no; else echo XRAY=yes; fi; echo XRAY_SOURCE=$xray_source',
      'if command -v x-ui >/dev/null 2>&1 || test -x /usr/local/x-ui/x-ui; then echo XUI=yes; else echo XUI=no; fi',
      'printf "REBOOT=%s\\n" "$(test -f /var/run/reboot-required && echo yes || echo no)"',
      'printf "APT_LOCK=%s\\n" "$(fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 && echo busy || echo free)"'
    ].join('\n');
    const { stdout } = await this.exec(id, `bash -lc ${shellQuote(script)}`, 20000);
    const values = parseKeyValues(stdout);
    const osId = values.OS_ID ?? 'unknown';
    const osVersion = values.OS_VERSION ?? 'unknown';
    const arch = values.ARCH ?? 'unknown';
    const virtualization = values.VIRT ?? 'unknown';
    const uidOk = values.UID === '0';
    const ubuntuOk = osId === 'ubuntu' && osVersion === '24.04';
    const architectureOk = ['amd64', 'arm64', 'x86_64', 'aarch64'].includes(arch);
    const cpuCount = Number(values.CPU ?? 0);
    const memoryMb = Number(values.MEM_MB ?? 0);
    const swapMb = Number(values.SWAP_TOTAL_MB ?? 0);
    const diskDeviceGb = Number(values.DISK_DEVICE_GB ?? 0);
    const diskFsTotalGib = Number(values.DISK_FS_TOTAL_GIB ?? 0);
    const diskFreeGb = Number(values.DISK_FREE_GIB ?? 0);
    const diskTotalGb = diskDeviceGb || diskFsTotalGib;
    // MemTotal excludes memory reserved by the kernel. A nominal 1-GiB VPS
    // commonly reports about 960 MiB, so do not reject it at 1024 MiB.
    // Some hypervisors hide the parent block device. In that case accept an
    // 8-GiB+ root filesystem as a warning-level proxy for a nominal 10-GB disk.
    const resourceAssessment = assessVpsResources({
      cpuCount,
      memoryMiB: memoryMb,
      diskDeviceGb,
      rootFilesystemGiB: diskFsTotalGib,
      role: server.role,
      swapMiB: swapMb
    });
    const diskFallbackLargeEnough = diskDeviceGb <= 0 && diskFsTotalGib >= 8;
    const resourceWarning = diskFallbackLargeEnough || resourceAssessment.lowMemoryAuxAccepted;
    const resourceDetail = resourceAssessment.lowMemoryAuxAccepted
      ? 'Экспериментальный Low-Memory AUX: допускается от 512 MiB физической RAM только при активном SWAP не менее 512 MiB. SWAP не считается физической RAM; производительность под нагрузкой не гарантируется.'
      : server.role === 'aux' && memoryMb < 900
        ? 'Для Low-Memory AUX требуется минимум 512 MiB физической RAM и минимум 512 MiB активного SWAP. MAIN и резервные узлы по этому исключению не допускаются.'
        : 'Стандартный профиль требует от 900 MiB физической RAM. Размер диска проверяется по блочному устройству; при скрытом устройстве root FS используется как оценка.';
    this.store.updateServerFacts(id, { osName: values.OS_NAME, osVersion, arch });
    const checks: PreflightReport['checks'] = [
      { key: 'root', label: 'Root-доступ', ok: uidOk, value: `uid=${values.UID ?? 'неизвестно'}` },
      { key: 'os', label: 'Операционная система', ok: ubuntuOk ? true : 'warning', value: `${values.OS_NAME ?? osId} (${osVersion})`, detail: 'Целевая ОС — Ubuntu Server 24.04 LTS.' },
      { key: 'arch', label: 'Архитектура', ok: architectureOk, value: arch },
      { key: 'virt', label: 'Виртуализация', ok: ['lxc', 'openvz'].includes(virtualization) ? 'warning' : true, value: virtualization, detail: 'Для LXC/OpenVZ возможны ограничения ufw, sysctl и BBR.' },
      { key: 'systemd', label: 'systemd', ok: values.SYSTEMD === 'yes', value: values.SYSTEMD ?? 'неизвестно' },
      { key: 'resources', label: 'Ресурсы', ok: resourceAssessment.ok ? (resourceWarning ? 'warning' : true) : false, value: `${cpuCount} vCPU · ${memoryMb} MiB RAM · ${diskDeviceGb > 0 ? `${diskDeviceGb} GB диск · root ${diskFsTotalGib} GiB` : `${diskFsTotalGib} GiB root FS`} · свободно ${diskFreeGb} GiB`, detail: resourceDetail },
      { key: 'swap', label: 'SWAP', ok: swapMb >= 512 ? true : 'warning', value: `${swapMb} MiB`, detail: swapMb >= 512 ? 'SWAP уже настроен; он не засчитывается как физическая RAM.' : 'Для VPS с 1 GiB RAM рекомендуется 1 GiB SWAP. Его можно создать прямо из приложения или автоматически при харденинге.' },
      { key: 'apt', label: 'Менеджер пакетов', ok: values.APT_LOCK === 'free' ? true : 'warning', value: values.APT_LOCK ?? 'неизвестно' },
      {
        key: 'existing',
        label: 'Установленные компоненты',
        ok: 'warning',
        value: `Xray: ${
          values.XRAY === 'yes'
            ? values.XRAY_SOURCE === '3x-ui'
              ? 'найден (в составе 3x-ui)'
              : values.XRAY_SOURCE === 'system+3x-ui'
                ? 'найден (системный и в составе 3x-ui)'
                : 'найден'
            : 'нет'
        } · 3x-ui: ${values.XUI === 'yes' ? 'найдена' : 'нет'}`,
        detail: server.role === 'aux'
          ? 'Stage 1 AUX сохраняет резервную копию текущего Xray-конфига, устанавливает закреплённую версию и не выполняет автоматическое понижение более новой версии.'
          : server.role === 'main-parallel'
            ? values.XUI === 'yes'
              ? 'Параллельный MAIN уже содержит 3x-ui и Xray из её состава. Повторное подключение не понижает версию и переиспользует данные панели из защищённого снапшота.'
              : '3x-ui на параллельном MAIN ещё не установлена — её установит Stage 2 вместе с Xray из состава 3x-ui.'
            : values.XUI === 'yes'
              ? '3x-ui уже установлена. Stage 2 проверит совместимость версии и обновит конфигурацию только после подтверждения.'
              : '3x-ui не установлена — Stage 2 установит панель и Xray из её состава.'
      },
      { key: 'reboot', label: 'Перезагрузка', ok: values.REBOOT === 'yes' ? 'warning' : true, value: values.REBOOT === 'yes' ? 'требуется' : 'не требуется' }
    ];
    const blocking = checks.some((check) => check.ok === false);
    return {
      serverId: server.id, ok: !blocking && ubuntuOk && architectureOk && resourceAssessment.ok,
      checks, osId, osName: values.OS_NAME ?? osId, osVersion, arch, virtualization, sshPort: server.sshPort,
      cpuCount, memoryMb, swapMb, diskFreeGb, diskTotalGb, diskDeviceGb, diskFsTotalGib,
      listeningPorts: (values.SSH_PORTS ?? '').split(',').filter(Boolean),
      xrayInstalled: values.XRAY === 'yes',
      xuiInstalled: values.XUI === 'yes'
    };
  }

  private requireServer(id: string): ServerRecord {
    const server = this.store.getServer(id);
    if (!server) throw new Error('Сервер не найден.');
    return server;
  }
  private async passwordFor(id: string): Promise<string> {
    const authRef = this.store.getAuthRef(id);
    const password = authRef ? await this.secrets.get(authRef) : undefined;
    if (!password) throw new Error('Пароль не найден в защищённом хранилище. Повторно сохраните данные сервера.');
    return password;
  }

  private connect(server: ServerRecord, password: string, expectedFingerprint: string, _newConnection: boolean): Promise<Client> {
    return new Promise((resolve, reject) => {
      const client = new Client();
      let finished = false;
      let tcpConnected = false;
      const timer = setTimeout(() => {
        if (!finished) {
          finished = true;
          client.end();
          reject(new Error(tcpConnected ? CONNECTED_NO_HANDSHAKE : 'Таймаут SSH-подключения. Проверьте адрес, порт и доступность сервера.'));
        }
      }, 15000);
      const finishError = (error: Error) => {
        if (finished) return;
        finished = true; clearTimeout(timer); client.end();
        reject(tcpConnected && /timed out while waiting for handshake/i.test(error.message) ? new Error(CONNECTED_NO_HANDSHAKE) : error);
      };
      const options: ConnectConfig = {
        host: server.host, port: server.sshPort, username: server.sshUser, password,
        readyTimeout: 12000, hostHash: 'sha256',
        keepaliveInterval: 15000, keepaliveCountMax: 2,
        hostVerifier: (hash: string) => hash === expectedFingerprint
      };
      // ssh2 emits 'connect' as soon as the TCP handshake succeeds, before SSH KEX.
      // This distinguishes a filtered port from a reachable port whose sshd is hung.
      client.on('connect', () => { tcpConnected = true; });
      client.on('ready', () => {
        if (finished) return;
        finished = true; clearTimeout(timer); resolve(client);
      });
      client.on('error', finishError);
      client.on('close', () => { if (!finished) finishError(new Error('SSH-соединение закрыто до завершения аутентификации.')); });
      try { client.connect(options); } catch (error) { finishError(error as Error); }
    });
  }

  private execOn(client: Client, command: string, timeoutMs: number, input?: string): Promise<{ stdout: string; stderr: string; code: number | null }> {
    return new Promise((resolve, reject) => {
      let stdout = ''; let stderr = ''; let settled = false;
      let channel: ClientChannel | undefined;
      const timer = setTimeout(() => {
        if (settled) return; settled = true; channel?.close(); reject(new Error(`Таймаут удалённой команды (${Math.round(timeoutMs / 1000)} с).`));
      }, timeoutMs);
      client.exec(command, (error, stream) => {
        if (error) { clearTimeout(timer); settled = true; reject(error); return; }
        channel = stream;
        stream.on('error', (streamError: Error) => {
          if (settled) return; settled = true; clearTimeout(timer); reject(streamError);
        });
        stream.on('data', (data: Buffer) => { stdout += data.toString('utf8'); });
        stream.stderr.on('data', (data: Buffer) => { stderr += data.toString('utf8'); });
        stream.on('close', (code: number | null) => {
          if (settled) return; settled = true; clearTimeout(timer);
          resolve({ stdout, stderr, code });
        });
        if (input !== undefined) stream.end(input);
      });
    });
  }
}

const CONNECTED_NO_HANDSHAKE =
  'TCP-порт SSH доступен, но SSH handshake не завершился: sshd не отвечает (завис или перегружен) либо трафик перехватывает прокси/фильтр. Проверьте сервер через консоль провайдера.';

function formatKnownHostsLine(host: string, port: number, key: Buffer): string {
  if (key.length < 4) throw new Error('Некорректный SSH host key.');
  const typeLength = key.readUInt32BE(0);
  if (typeLength < 1 || typeLength > 128 || key.length < 4 + typeLength) throw new Error('Некорректный формат SSH host key.');
  const keyType = key.subarray(4, 4 + typeLength).toString('ascii');
  if (!/^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/.test(keyType)) {
    throw new Error('Неподдерживаемый тип SSH host key.');
  }
  const hostField = port === 22 ? host : `[${host}]:${port}`;
  return `${hostField} ${keyType} ${key.toString('base64')}\n`;
}

function parseKeyValues(output: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (match) values[match[1]!] = match[2]!.trim();
  }
  return values;
}

function shellQuote(value: string): string { return `'${value.replace(/'/g, `'\\''`)}'`; }
function isAuthFailure(error: Error): boolean { return /authentication|auth fail|all configured authentication methods failed|permission denied/i.test(error.message); }
function friendlySshError(error: Error): string {
  const raw = error.message || 'Неизвестная ошибка';
  // A panel/API failure already carries a specific diagnostic; do not rewrite it
  // as an SSH-authentication or SSH-port error.
  if (/3x-ui через SSH-туннель/i.test(raw)) return raw;
  if (/^TCP-порт SSH доступен, но SSH handshake не завершился/i.test(raw)) return raw;
  if (/host denied|host key|fingerprint/i.test(raw)) return 'Отпечаток SSH host key не совпадает с сохранённым. Подключение заблокировано: проверьте изменение ключа у провайдера.';
  if (isAuthFailure(error)) return 'Не удалось войти по SSH: неверный пароль, вход root по паролю отключён провайдером или IP временно заблокирован fail2ban.';
  if (/timed? ?out|timeout/i.test(raw)) return 'Истекло время ожидания SSH. Проверьте IP, SSH-порт, firewall провайдера и доступность сервера.';
  if (/ECONNREFUSED/i.test(raw)) return 'SSH-порт отклонил соединение. Проверьте SSH-службу и порт.';
  if (/ENOTFOUND|EAI_AGAIN/i.test(raw)) return 'Не удалось разрешить имя хоста. Проверьте IP или доменное имя.';
  return raw.replace(/\s+/g, ' ').slice(0, 260);
}
