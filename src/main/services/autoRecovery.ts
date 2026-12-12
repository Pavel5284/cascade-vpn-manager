import type { ServerHealthReport, SniProbeResult } from '@shared/types';
import { resolveCoverTargetCandidates } from '@shared/types';
import { Store } from './store';

interface AutoRecoveryDeps {
  probe: (serverId: string, sni: string) => Promise<SniProbeResult>;
  applyCoverTarget: (target: string) => Promise<{ previousTarget: string; target: string; sni: string }>;
}

const RETRY_COOLDOWN_MS = 10 * 60_000;

/**
 * When the full client chain fails, check whether the Reality cover target on
 * MAIN has become unreachable and switch it to a working candidate. Only the
 * server-side cover target changes: client SNI, keys and VLESS links are kept.
 */
export class AutoRecoveryService {
  private readonly lastAttempt = new Map<string, number>();

  constructor(private readonly store: Store, private readonly deps: AutoRecoveryDeps) {}

  async recover(health: ServerHealthReport): Promise<string | undefined> {
    const settings = this.store.getSettings();
    if (settings.serverSideCoverAuto || !settings.autoCoverTarget) return undefined;
    if (!health.clientFlow || health.clientFlow.ok) return undefined;
    const cascade = this.store.getCascade();
    if (!cascade) return undefined;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || main.role !== 'main' || !main.hostKeyFingerprint) return undefined;

    const now = Date.now();
    const previous = this.lastAttempt.get(cascade.id) ?? 0;
    if (now - previous < RETRY_COOLDOWN_MS) return undefined;
    this.lastAttempt.set(cascade.id, now);

    const current = (cascade.settings.clientCoverTarget ?? cascade.settings.clientSni).trim().toLowerCase();
    try {
      const currentProbe = await this.deps.probe(main.id, current);
      if (currentProbe.ok) return undefined;
    } catch {
      // A failed probe of the current target is exactly the case we want to recover.
    }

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
}
