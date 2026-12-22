import type {
  AppSettings,
  AuxDeployState,
  CascadeRecord,
  ServerHealthReport,
  SniProbeResult,
  Stage3DeployState,
} from '@shared/types';
import { resolveCoverTargetCandidates } from '@shared/types';
import { Store } from './store';

interface AutoRecoveryDeps {
  probe: (serverId: string, sni: string) => Promise<SniProbeResult>;
  applyCoverTarget: (target: string) => Promise<{ previousTarget: string; target: string; sni: string }>;
  applyAuxSni: (sni: string) => Promise<CascadeRecord>;
  replaceAux: (standbyId: string) => Promise<{ aux: AuxDeployState; stage3: Stage3DeployState }>;
}

const RETRY_COOLDOWN_MS = 10 * 60_000;

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * When the full client chain fails, check whether the Reality cover target on
 * MAIN or the SNI of the MAIN → AUX leg has become unreachable and switch it
 * to a working candidate. If AUX SNI recovery fails and automatic failover is
 * enabled, replace the active AUX with a confirmed standby server. Client SNI,
 * keys and VLESS links are kept.
 */
export class AutoRecoveryService {
  private readonly lastAttempt = new Map<string, number>();
  private readonly inFlight = new Set<string>();

  constructor(private readonly store: Store, private readonly deps: AutoRecoveryDeps) {}

  async recover(health: ServerHealthReport): Promise<string | undefined> {
    const settings = this.store.getSettings();
    if (settings.serverSideCoverAuto || !settings.autoCoverTarget) return undefined;
    const cascade = this.store.getCascade();
    if (!cascade) return undefined;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || main.role !== 'main' || !main.hostKeyFingerprint) return undefined;
    const mains = health.mains?.length
      ? health.mains.map((row) => ({
          serverId: row.serverId,
          host: row.host,
          primary: row.primary,
          flow: row.flow,
          clientFlow: row.clientFlow,
        }))
      : [{
          serverId: main.id,
          host: main.host,
          primary: true,
          flow: health.flow,
          clientFlow: health.clientFlow,
        }];
    if (!mains.some((row) => (row.clientFlow && !row.clientFlow.ok) || (row.flow && !row.flow.ok))) {
      return undefined;
    }

    if (this.inFlight.has(cascade.id)) return undefined;
    const now = Date.now();
    const previous = this.lastAttempt.get(cascade.id) ?? 0;
    if (now - previous < RETRY_COOLDOWN_MS) return undefined;
    this.inFlight.add(cascade.id);
    this.lastAttempt.set(cascade.id, now);
    try {
      return await this.recoverUnlocked(health, cascade, settings, mains);
    } finally {
      this.inFlight.delete(cascade.id);
    }
  }

  private async recoverUnlocked(
    health: ServerHealthReport,
    cascade: CascadeRecord,
    settings: AppSettings,
    mains: Array<{
      serverId: string;
      host: string;
      primary: boolean;
      flow?: ServerHealthReport['flow'];
      clientFlow?: ServerHealthReport['clientFlow'];
    }>,
  ): Promise<string | undefined> {
    const current = (cascade.settings.clientCoverTarget ?? cascade.settings.clientSni).trim().toLowerCase();
    const targetFailures: Array<{ host: string; detail: string }> = [];
    for (const row of mains) {
      try {
        const probe = await this.deps.probe(row.serverId, current);
        if (!probe.ok) targetFailures.push({ host: row.host, detail: probe.message });
      } catch (error) {
        // A failed probe of the current target is exactly the case we want to recover.
        targetFailures.push({ host: row.host, detail: errorText(error) });
      }
    }

    if (targetFailures.length) {
      const candidates = resolveCoverTargetCandidates(cascade.settings).filter((item) => item !== current);
      for (const candidate of candidates) {
        let allOk = true;
        let failedHost = '';
        for (const row of mains) {
          try {
            const probe = await this.deps.probe(row.serverId, candidate);
            if (!probe.ok) {
              allOk = false;
              failedHost = `${row.host}: ${probe.message}`;
              break;
            }
          } catch (error) {
            allOk = false;
            failedHost = `${row.host}: ${errorText(error)}`;
            break;
          }
        }
        if (!allOk) continue;
        try {
          const result = await this.deps.applyCoverTarget(candidate);
          const hosts = mains.map((row) => row.host).join(', ');
          this.store.addEvent('success', 'Авто-восстановление каскада',
            `Reality target ${current} недоступен (${targetFailures.map((item) => item.host).join(', ')}); автоматически выбран ${result.target} и применён на всех MAIN (${hosts}). SNI клиента ${result.sni}, ключи и ссылка не изменены.`);
          return `Cover target автоматически заменён на всех MAIN: ${current} → ${result.target}. Клиентам обновлять конфиг не нужно.`;
        } catch {
          // Candidate could not be applied; try the next one.
        }
      }
      const failedHosts = targetFailures.map((item) => item.host).join(', ');
      this.store.addEvent('warning', 'Авто-восстановление каскада',
        `E2E не прошёл, target ${current} недоступен (${failedHosts}), ни один общий кандидат не подошёл для всех MAIN. Cover target оставлен без изменений.`);
      return `Авто-подбор cover target: ${current} недоступен на ${failedHosts}, общий рабочий кандидат не найден.`;
    }

    // Every MAIN can reach the cover target, so the failing leg may be MAIN → AUX.
    const aux = this.store.getServer(cascade.auxServerId);
    if (!aux || aux.role !== 'aux' || !aux.hostKeyFingerprint) return undefined;
    const currentAux = (cascade.settings.auxSni || '').trim().toLowerCase();
    if (!currentAux) return undefined;
    const auxMetrics = health.servers.find((item) => item.serverId === aux.id);
    const auxDown = auxMetrics?.ok === false;
    let auxSniOk = false;
    if (!auxDown) {
      try {
        auxSniOk = (await this.deps.probe(aux.id, currentAux)).ok;
      } catch {
        // Treat a failed AUX probe as the recoverable case below.
      }
    }
    if (auxSniOk) return undefined;

    if (!auxDown) {
      const auxCandidates = resolveCoverTargetCandidates(cascade.settings).filter((item) => item !== currentAux);
      for (const candidate of auxCandidates) {
        try {
          const probe = await this.deps.probe(aux.id, candidate);
          if (!probe.ok) continue;
          await this.deps.applyAuxSni(candidate);
          this.store.addEvent('success', 'Авто-восстановление каскада',
            `SNI связки MAIN → AUX недоступен с AUX (${currentAux}); автоматически выбран ${candidate}. AUX inbound и outbound всех MAIN обновлены, SNI клиента не изменён.`);
          return `SNI AUX автоматически заменён на AUX и всех MAIN: ${currentAux} → ${candidate}. Клиентам обновлять конфиг не нужно.`;
        } catch {
          // Candidate could not be applied; try the next one.
        }
      }
    }

    const reason = auxDown
      ? `активный AUX ${aux.host} недоступен по SSH`
      : `SNI AUX ${currentAux} недоступен с AUX`;

    if (!settings.autoFailoverAux) {
      this.store.addEvent('warning', 'Авто-восстановление каскада',
        `E2E не прошёл, ${reason}, ни один кандидат не подошёл. Настройки оставлены без изменений.`);
      return auxDown
        ? `Активный AUX ${aux.host} недоступен, автоматическое переключение на резервный AUX отключено.`
        : `Авто-подбор SNI AUX: ${currentAux} недоступен, подходящий кандидат не найден.`;
    }

    if (mains.length > 1) {
      const message = `E2E не прошёл, ${reason}. Автоматическая замена AUX в режиме нескольких MAIN не поддерживается: сначала отключите параллельные MAIN.`;
      this.store.addEvent('warning', 'Авто-восстановление каскада', message);
      return `${message} Настройки оставлены без изменений.`;
    }

    if (cascade.status !== 'ready') {
      const message = `E2E не прошёл, ${reason}. Автоматическое переключение на резервный AUX отложено: каскад не в состоянии «готов» (${cascade.status}).`;
      this.store.addEvent('warning', 'Авто-восстановление каскада', message);
      return `${message} Настройки оставлены без изменений.`;
    }

    const standbyServers = this.store
      .listServers()
      .filter((server) => server.id !== aux.id && server.role === 'aux-standby' && Boolean(server.hostKeyFingerprint))
      .sort((a, b) => Number(b.status === 'ready') - Number(a.status === 'ready'));
    if (!standbyServers.length) {
      const message = `E2E не прошёл, ${reason}. Автоматическое переключение невозможно: нет сервера с ролью «Резервный AUX» и подтверждённым SSH host key.`;
      this.store.addEvent('warning', 'Авто-восстановление каскада', message);
      return `${message} Настройки оставлены без изменений.`;
    }

    const failures: string[] = [];
    for (const standby of standbyServers) {
      try {
        await this.deps.replaceAux(standby.id);
        this.store.addEvent('success', 'Авто-восстановление каскада',
          `Активный AUX ${aux.host} не восстановлен (${reason}); автоматически выбран резервный AUX ${standby.host}. Клиентские ключи, UUID, shortId и ссылки не изменены.`);
        return `Активный AUX ${aux.host} автоматически заменён на резервный AUX ${standby.host}. Клиентские ключи и ссылки не изменены.`;
      } catch (error) {
        failures.push(`${standby.host}: ${errorText(error)}`);
      }
    }

    const message = `E2E не прошёл, ${reason}. Не удалось переключиться на резервный AUX: ${failures.join('; ')}`;
    this.store.addEvent('error', 'Авто-восстановление каскада', message);
    return `${message}. Каскад оставлен на прежнем AUX.`;
  }
}
