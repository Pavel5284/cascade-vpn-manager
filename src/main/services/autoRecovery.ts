import type {
  AppSettings,
  AuxDeployState,
  CascadeRecord,
  ServerHealthReport,
  ServerRecord,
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
    if (!health.clientFlow || health.clientFlow.ok) return undefined;
    const cascade = this.store.getCascade();
    if (!cascade) return undefined;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || main.role !== 'main' || !main.hostKeyFingerprint) return undefined;

    if (this.inFlight.has(cascade.id)) return undefined;
    const now = Date.now();
    const previous = this.lastAttempt.get(cascade.id) ?? 0;
    if (now - previous < RETRY_COOLDOWN_MS) return undefined;
    this.inFlight.add(cascade.id);
    this.lastAttempt.set(cascade.id, now);
    try {
      return await this.recoverUnlocked(health, cascade, main, settings);
    } finally {
      this.inFlight.delete(cascade.id);
    }
  }

  private async recoverUnlocked(
    health: ServerHealthReport,
    cascade: CascadeRecord,
    main: ServerRecord,
    settings: AppSettings,
  ): Promise<string | undefined> {
    const current = (cascade.settings.clientCoverTarget ?? cascade.settings.clientSni).trim().toLowerCase();
    let mainTargetOk = false;
    try {
      mainTargetOk = (await this.deps.probe(main.id, current)).ok;
    } catch {
      // A failed probe of the current target is exactly the case we want to recover.
    }

    if (!mainTargetOk) {
      const candidates = resolveCoverTargetCandidates(cascade.settings).filter((item) => item !== current);
      for (const candidate of candidates) {
        try {
          const probe = await this.deps.probe(main.id, candidate);
          if (!probe.ok) continue;
          const result = await this.deps.applyCoverTarget(candidate);
          this.store.addEvent('success', 'Авто-восстановление каскада',
            `Reality target на MAIN недоступен (${current}); автоматически выбран ${result.target}. SNI клиента ${result.sni}, ключи и ссылка не изменены.`);
          return `Cover target автоматически заменён: ${current} → ${result.target}. Клиентам обновлять конфиг не нужно.`;
        } catch {
          // Candidate could not be applied; try the next one.
        }
      }
      this.store.addEvent('warning', 'Авто-восстановление каскада',
        `E2E не прошёл, target ${current} недоступен с MAIN, ни один кандидат не подошёл. Cover target оставлен без изменений.`);
      return `Авто-подбор cover target: ${current} недоступен, подходящий кандидат не найден.`;
    }

    // The MAIN cover target is reachable, so the failing leg may be MAIN → AUX.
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
            `SNI связки MAIN → AUX недоступен с AUX (${currentAux}); автоматически выбран ${candidate}. AUX inbound и outbound MAIN обновлены, SNI клиента не изменён.`);
          return `SNI AUX автоматически заменён: ${currentAux} → ${candidate}. Клиентам обновлять конфиг не нужно.`;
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
