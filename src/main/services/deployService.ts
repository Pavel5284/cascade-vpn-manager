import crypto, { randomBytes, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';
import QRCode from 'qrcode';
import type { AuxDeployState, AuxPrecheckReport, MainDeployState, CascadeRecord, CoverAutoEvent, CoverAutoStatus, DeployInfo, DeployInspection, DeployProgress, DeployResult, ClientUsageEvent, ManagedClientDetails, ManagedClientPatch, ManagedClientStats, ManagedClientSummary, PanelAccess, ParallelMainDeployResult, Stage3DeployState, ServerRecord, SniProbeResult, SniTarget } from '@shared/types';
import { resolveCoverTargetCandidates } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { SshService } from './sshService';
import { SniScannerService } from './sniScanner';
import { PanelApiClient, type PanelClientIpInfo, type PanelClientListRow, type PanelClientTraffic, type PanelInbound } from './panelApiClient';
import { normalizeClientIp} from '../builders/clientIpLog';
import { buildHardeningScript } from '../builders/hardening';
import { buildAuxAllowNewMainScript, buildAuxFirewallSyncScript, buildAuxFirewallVerificationScript, buildAuxRemoveStaleMainScript, buildMainClientFirewallApplyScript, buildMainClientFirewallRollbackScript, buildMainClientFirewallVerificationScript } from '../builders/ufw';
import { buildAuxXrayConfig, buildAuxConfigApplyScript, replaceAuxInboundSni, serializeXrayConfig } from '../builders/xrayAux';
import { assertMainTemplateReady, assertManagedInboundCompatible, assertManagedInboundIdentityCompatible, buildAuxOutbound, buildClientInbound, buildVisionCompatibleClientInboundUpdate, mergeMainAuxOutbound, mergeMainTemplate, replaceAuxOutboundSni, replaceManagedClientInboundSni, replaceManagedClientInboundTarget, resolveManagedClientBaselineFlow, restoreStage3DnsBaseline, verifyAssembledMainConfig, verifyManagedClientRuntimeFlow, verifyMainAuxOutbound } from '../builders/mainCascade';
import { buildVlessShareLink } from '../builders/shareLink';
import { buildSniProbeScript, parseSniProbeOutput } from '../builders/sniProbe';
import { buildAuxDirectE2eScript, buildMainCascadeE2eScript, isIpv4Address } from '../builders/mainE2e';
import { assessVpsResources } from '../builders/resourceAssessment';
import { COVER_AUTO_AGENT_VERSION, buildCoverAutoAgentScript, buildCoverAutoAuxAccessProbeScript, buildCoverAutoAuxCleanupScript, buildCoverAutoAuxE2eScript, buildCoverAutoAuxHelperScript, buildCoverAutoAuxKeyScript, buildCoverAutoAuxSetupScript, buildCoverAutoConfig, buildCoverAutoE2eScript, buildCoverAutoEventScript, buildCoverAutoGenericProbeScript, buildCoverAutoInstallScript, buildCoverAutoStatusScript, buildCoverAutoUninstallScript, buildCoverPoolBody, buildCoverPoolSyncScript, inferCoverAutoEventScope, type CoverAutoConfigInput, type CoverAutoStandby } from '../builders/coverAuto';
import { sniHostnameSchema } from '@shared/schemas';

const XRAY_VERSION = 'v26.11.9';
const XUI_VERSION = 'v3.12.0';
const XUI_INSTALL_URL = 'https://raw.githubusercontent.com/MHSanaei/3x-ui/v3.12.0/install.sh';
const XRAY_INSTALL_URL = 'https://github.com/XTLS/Xray-install/raw/main/install-release.sh';
export const DEPLOY_SECRET_PREFIX = 'cascade-deploy-';

/** Per-server snapshot ref for a parallel MAIN that shares the cascade's client/AUX keys. */
export function parallelMainSecretRef(cascadeId: string, serverId: string): string {
  return `${DEPLOY_SECRET_PREFIX}${cascadeId}-main-${serverId}`;
}

interface MainDeployContext {
  cascade: CascadeRecord;
  main: ServerRecord;
  aux: ServerRecord;
  ref: string;
  snapshot: DeploymentSecrets;
  primary: boolean;
}

export interface DeploymentSecrets {
  schema: 1;
  cascadeId: string;
  mainServerId: string;
  auxServerId: string;
  clientUuid: string;
  clientPrivateKey: string;
  clientPublicKey: string;
  clientShortId: string;
  auxUuid: string;
  auxPrivateKey: string;
  auxPublicKey: string;
  auxShortId: string;
  panelUsername: string;
  panelPassword: string;
  panelWebBasePath: string;
  createdAt: number;
  mainXrayTemplateBackup?: Record<string, unknown>;
  mainXrayTemplateBackupAt?: number;
  auxStage?: AuxDeployState;
  mainStage?: MainDeployState;
  deployInfo?: DeployInfo;
  stage3?: Stage3DeployState;
  stage3Backup?: Stage3Backup;
  stage3BaseDnsCaptured?: boolean;
  stage3BaseDnsPresent?: boolean;
  stage3BaseDns?: unknown;
  panelPublic?: { port: number; exposedAt: number };
}

interface Stage3Backup {
  template: Record<string, unknown>;
  outboundTestUrl: string;
  inbound: Record<string, unknown>;
  inboundId: number;
  clientEmail: string;
  clientUuid: string;
  previousClientFlow: string;
  firewallWasOpen: boolean;
  settings: CascadeRecord['settings'];
  createdAt: number;
}

/** A replacement AUX may be a standby server or a previously retired server returned to AUX. */
function canBeAuxReplacement(role: ServerRecord['role']): boolean {
  return role === 'aux' || role === 'aux-standby' || role === 'retired';
}

export class MainOutboundSwitchError extends Error {
  constructor(
    message: string,
    readonly rollbackConfirmed: boolean
  ) {
    super(message);
    this.name = 'MainOutboundSwitchError';
  }
}

export class DeployService {
  private readonly agentUpdating = new Set<string>();
  private readonly agentUpdateAttempt = new Map<string, number>();
  private readonly coverAutoPause = new Map<string, { depth: number; servicePresent: boolean }>();
  private readonly auxReplaceInFlight = new Set<string>();
  private readonly coverPoolRescanInFlight = new Set<string>();
  private ipLogSyncInFlight = false;

  constructor(
    private readonly store: Store,
    private readonly ssh: SshService,
    private readonly secrets: SecretStore,
    private readonly onProgress: (progress: DeployProgress) => void = () => undefined,
    private readonly sniScanner?: SniScannerService
  ) {}

  async harden(serverIds: string[], allowMainVpnPort = false): Promise<{ ok: boolean; results: Array<{ serverId: string; ok: boolean; message: string }> }> {
    if (!serverIds.length || serverIds.length > 2) throw new Error('Выберите один или два сервера.');
    const selectedServers = serverIds.map((id) => this.requireServer(id));
    // Narrow the role union for the hardening builder. Standby and retired
    // servers are intentionally rejected here rather than being treated as AUX/MAIN.
    const servers = selectedServers.filter(
      (server): server is ServerRecord & { role: 'main' | 'aux' } => server.role === 'main' || server.role === 'aux'
    );
    if (servers.length !== selectedServers.length) {
      throw new Error('Харденинг поддерживает только активные роли MAIN и AUX. Запасной и выведенный серверы нужно выбрать отдельно после назначения активной роли.');
    }
    if (servers.length === 2 && new Set(servers.map((server) => server.role)).size !== 2) throw new Error('Для двух серверов выберите ровно один MAIN и один AUX.');
    servers.sort((a, b) => (a.role === 'aux' ? 0 : 1) - (b.role === 'aux' ? 0 : 1));
    const mainServer = servers.find((server) => server.role === 'main');
    const auxServer = servers.find((server) => server.role === 'aux');
    // Each host needs the peer's resolved public IP in its fail2ban ignore list.
    // Resolve each hostname from the opposite VPS so DNS/NAT view matches the peer.
    const [mainPeerIp, auxPeerIp] = mainServer && auxServer
      ? await Promise.all([this.resolvePeerIp(mainServer, auxServer), this.resolvePeerIp(auxServer, mainServer)])
      : ['', ''];
    const preflights = await Promise.all(servers.map(async (server) => ({ server, report: await this.ssh.preflight(server.id) })));
    const failed = preflights.find(({ report }) => !report.ok);
    if (failed) throw new Error(`Харденинг остановлен до изменений: Preflight ${failed.server.label} не пройден. ${failed.report.checks.filter((c) => c.ok === false).map((c) => `${c.label}: ${c.value}`).join('; ')}`);
    const results: Array<{ serverId: string; ok: boolean; message: string }> = [];
    for (const server of servers) {
      const peer = servers.find((item) => item.id !== server.id);
      try {
        this.store.updateServerStatus(server.id, 'provisioning');
        const cascade = this.store.getCascade();
        const port = server.role === 'aux' ? (cascade?.settings.auxPort ?? 443) : (cascade?.settings.clientPort ?? 443);
        const peerIp = server.role === 'aux' ? mainPeerIp : auxPeerIp;
        const output = await this.ssh.applyScriptAndVerify(server.id, buildHardeningScript(peerIp || peer?.host || '', server.role, port, server.role !== 'main' || allowMainVpnPort), 900000);
        const swapAction = output.match(/^SWAP_ACTION=([^\r\n]+)/m)?.[1] ?? 'unknown';
        const swapMb = Number(output.match(/^SWAP_TOTAL_MB=(\d+)/m)?.[1] ?? 0);
        const reboot = /REBOOT_REQUIRED=yes/.test(output);
        const message = `Харденинг применён; парольный SSH проверен. SWAP: ${swapMb} MiB (${swapAction}).${reboot ? ' Требуется перезагрузка.' : ''}`;
        this.store.updateServerStatus(server.id, 'ready');
        this.store.addEvent(reboot ? 'warning' : 'success', `Харденинг: ${server.label}`, message);
        results.push({ serverId: server.id, ok: true, message });
      } catch (error) {
        const message = safeError(error);
        this.store.updateServerStatus(server.id, 'degraded', message);
        this.store.addEvent('error', `Ошибка харденинга: ${server.label}`, message);
        results.push({ serverId: server.id, ok: false, message });
        break;
      }
    }
    return { ok: results.length === serverIds.length && results.every((r) => r.ok), results };
  }

  /** Read-only TLS/SNI probe executed from the selected trusted VPS. */
  async probeSni(serverId: string, rawSni: string): Promise<SniProbeResult> {
    const sni = sniHostnameSchema.parse(rawSni).toLowerCase();
    const server = this.requireServer(serverId);
    if (server.role !== 'main' && server.role !== 'main-parallel' && server.role !== 'aux' && server.role !== 'aux-standby') {
      throw new Error('SNI можно проверять только с сервера MAIN, AUX или резервного AUX.');
    }
    if (!server.hostKeyFingerprint) throw new Error(`Сначала подтвердите SSH host key сервера ${server.label}.`);
    const { stdout, stderr } = await this.ssh.execScript(server.id, buildSniProbeScript(sni), 45000);
    return parseSniProbeOutput({
      serverId: server.id,
      serverLabel: `${server.role.toUpperCase()} · ${server.label}`,
      sni,
      output: `${stdout}\n${stderr}`
    });
  }

  /** Validate a list of SNI candidates from one server; used by the setup wizard. */
  async probeSniBatch(serverId: string, domains: string[], onProgress?: (done: number, total: number, domain: string, ok: boolean) => void): Promise<SniProbeResult[]> {
    const server = this.requireServer(serverId);
    if (server.role !== 'main' && server.role !== 'main-parallel' && server.role !== 'aux' && server.role !== 'aux-standby') throw new Error('Проверка SNI доступна только для MAIN, AUX или резервного AUX.');
    const total = domains.length;
    const results: SniProbeResult[] = [];
    for (let index = 0; index < domains.length; index += 1) {
      const domain = domains[index]!;
      try {
        const result = await this.probeSni(serverId, domain);
        results.push(result);
        onProgress?.(index + 1, total, domain, result.ok);
      } catch {
        onProgress?.(index + 1, total, domain, false);
      }
    }
    return results;
  }

  /** Phase 1: prepare and deploy AUX only. MAIN is used solely as the trusted firewall peer. */
  async deployAuxOnly(): Promise<AuxDeployState> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    if (!aux.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key сервера AUX.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище ОС недоступно. Ключи Reality нельзя безопасно сохранить.');

    const snapshot = await this.getOrCreateSnapshot(cascade, main, aux);
    // A listener-check failure happens only after the app has validated and
    // atomically activated the expected Reality config. On a retry, reconcile
    // that existing installation read-only instead of repeating apt upgrades,
    // hardening, reboot checks and config writes.
    const previousAuxStage = snapshot.auxStage;
    const canResumeAppliedAux = previousAuxStage?.status === 'incomplete' &&
      previousAuxStage.host === aux.host &&
      previousAuxStage.port === cascade.settings.auxPort &&
      previousAuxStage.sni === cascade.settings.auxSni &&
      /Этап:\s*verify-xray-listener\b|режиме проверки без изменений сервера/.test(previousAuxStage.message);
    const startedAt = Date.now();
    const state: AuxDeployState = {
      status: 'running', version: XRAY_VERSION, host: aux.host, port: cascade.settings.auxPort,
      sni: cascade.settings.auxSni, startedAt, message: 'Этап AUX выполняется.'
    };
    snapshot.auxStage = state;
    await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    this.store.updateServerStatus(aux.id, 'provisioning');
    this.emit('aux-preflight', 'running', 'Проверяю ресурсы, Ubuntu 24.04, архитектуру и доступность AUX.');

    try {
      if (canResumeAppliedAux) {
        this.emit('aux-verify', 'running', 'Проверяю уже применённую Reality-конфигурацию AUX без повторного харденинга, обновления пакетов и перезаписи конфига.');
        try {
          const report = await this.ssh.preflight(aux.id);
          this.assertPreflight(aux, report);
          const mainPeerIp = await this.resolvePeerIp(main, aux);
          if (!isIP(mainPeerIp)) throwError('Не удалось подтвердить публичный IP MAIN для проверки firewall AUX.');
          await this.verifyAux(aux, cascade.settings.auxPort);
          await this.verifyAuxFirewall(aux, mainPeerIp, cascade.settings.auxPort);
          const ready: AuxDeployState = {
            ...state,
            status: 'ready',
            finishedAt: Date.now(),
            message: `Ранее применённая конфигурация AUX подтверждена: Xray ${XRAY_VERSION}, порт ${cascade.settings.auxPort}/tcp слушается, firewall ограничен IP MAIN (${mainPeerIp}). Повторная установка и харденинг не выполнялись.`
          };
          snapshot.auxStage = ready;
          await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
          this.store.updateServerStatus(aux.id, 'ready');
          this.store.addEvent('success', 'Этап 1 завершён: AUX', ready.message);
          this.emit('aux-complete', 'success', ready.message);
          return ready;
        } catch (resumeError) {
          throwError(`Не удалось подтвердить уже применённую конфигурацию AUX в режиме проверки без изменений сервера. Полный Stage 1 автоматически не запускался. Причина: ${safeError(resumeError)}`);
        }
      }

      const report = await this.ssh.preflight(aux.id);
      this.assertPreflight(aux, report);
      const lowMemoryAux = (report.memoryMb ?? 0) < 900;
      if (lowMemoryAux && (report.swapMb ?? 0) < 512) {
        throwError('Low-Memory AUX требует минимум 512 MiB активного SWAP. Hardening и установка остановлены до изменений.');
      }
      await this.assertPortAvailable(aux.id, report, cascade.settings.auxPort, 'порт Xray AUX', ['xray']);

      // Resolve MAIN from AUX's point of view so UFW allows the actual source address.
      const mainPeerIp = await this.resolvePeerIp(main, aux);
      if (!isIP(mainPeerIp)) throwError('Не удалось получить достоверный IP MAIN. Порт AUX останется закрытым.');

      this.emit('aux-sni', 'running', `Проверяю SNI ${cascade.settings.auxSni} с AUX: DNS, TLS 1.3, h2 и сертификат. Сервер пока не изменяется.`);
      const sniProbe = await this.probeSni(aux.id, cascade.settings.auxSni);
      if (!sniProbe.ok) throwError(sniProbe.message);
      this.emit('aux-sni', 'success', sniProbe.message);

      this.emit('aux-hardening', 'running', 'Применяю харденинг только на AUX: парольный SSH сохраняется, VPN-порт разрешается только с IP MAIN.');
      const hardeningOutput = await this.ssh.applyScriptAndVerify(
        aux.id,
        buildHardeningScript(mainPeerIp, 'aux', cascade.settings.auxPort, true, lowMemoryAux),
        900000
      );
      if (!hardeningOutput.includes('CASCADE_HARDENING_OK')) throwError('Скрипт харденинга AUX не подтвердил завершение.');
      await this.rebootIfRequired(aux);

      this.emit('aux-install', 'running', `Устанавливаю официальный Xray ${XRAY_VERSION} на AUX.`);
      await this.installAux(aux, cascade.settings.auxPort, cascade.settings.auxSni, snapshot);

      this.emit('aux-verify', 'running', 'Проверяю версию Xray, конфигурацию, systemd, порт и firewall AUX.');
      await this.verifyAux(aux, cascade.settings.auxPort);
      await this.verifyAuxFirewall(aux, mainPeerIp, cascade.settings.auxPort);

      const ready: AuxDeployState = {
        ...state, status: 'ready', finishedAt: Date.now(),
        message: `AUX подготовлен: Xray ${XRAY_VERSION}, порт ${cascade.settings.auxPort}/tcp разрешён только с MAIN (${mainPeerIp}).`
      };
      snapshot.auxStage = ready;
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
      this.store.updateServerStatus(aux.id, 'ready');
      this.store.addEvent('success', 'Этап 1 завершён: AUX', ready.message);
      this.emit('aux-complete', 'success', ready.message);
      return ready;
    } catch (error) {
      const message = safeError(error);
      snapshot.auxStage = { ...state, status: 'incomplete', finishedAt: Date.now(), message };
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
      this.store.updateServerStatus(aux.id, 'degraded', message);
      this.store.addEvent('error', 'Этап AUX не завершён', message);
      this.emit('aux-failed', 'error', message);
      throw new Error(`Этап AUX не завершён. Повторный запуск использует сохранённые ключи. Причина: ${message}`);
    }
  }

  /**
   * Persist a tested SNI before deployment, or apply it transactionally to an
   * already deployed managed endpoint. Client SNI affects only MAIN inbound;
   * AUX SNI updates AUX inbound and, when MAIN exists, its AUX outbound.
   */
  async applySni(target: SniTarget, rawSni: string): Promise<CascadeRecord> {
    const sni = sniHostnameSchema.parse(rawSni).toLowerCase();
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере.');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');

    const contexts = await this.activeMainContexts(cascade);
    const primaryContext = contexts.find((ctx) => ctx.primary);
    const snapshot = primaryContext?.snapshot;
    const parallelMains = contexts.filter((ctx) => !ctx.primary).map((ctx) => ctx.main);
    if (target === 'client') {
      for (const server of [main, ...parallelMains]) {
        const probe = await this.probeSni(server.id, sni);
        if (!probe.ok) {
          throw new Error(`SNI не применён${server.id !== main.id ? ` (${server.label})` : ''}. ${probe.message}`);
        }
      }
    } else {
      const probe = await this.probeSni(aux.id, sni);
      if (!probe.ok) throw new Error(`SNI не применён. ${probe.message}`);
    }

    const mainReady = primaryContext
      ? (primaryContext.snapshot.mainStage?.status === 'ready' || primaryContext.snapshot.deployInfo?.status === 'ready')
      : false;
    const auxReady = primaryContext
      ? (primaryContext.snapshot.auxStage?.status === 'ready' || primaryContext.snapshot.deployInfo?.status === 'ready')
      : false;
    if (target === 'aux' && mainReady && !auxReady) {
      throw new Error('MAIN отмечен готовым, но AUX не подтверждён как готовый. SNI не изменён; сначала проверьте Stage 1 AUX.');
    }
    const readyContexts = contexts.filter((ctx) =>
      ctx.snapshot.mainStage?.status === 'ready' || ctx.snapshot.deployInfo?.status === 'ready'
    );
    if (target === 'client' && readyContexts.length) {
      if (!contexts.length) throw new Error('Отсутствуют защищённые ключи приложения для обновления inbound MAIN.');
      const applied: typeof readyContexts = [];
      try {
        for (const ctx of readyContexts) {
          const panelPort = ctx.snapshot.mainStage?.panelPort ?? ctx.snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
          await this.applyClientInboundSni(ctx.main, panelPort, ctx.snapshot, cascade.settings.clientSni, sni, cascade.settings.clientCoverTarget);
          applied.push(ctx);
        }
      } catch (error) {
        const rollbackErrors: string[] = [];
        for (const ctx of applied.reverse()) {
          const panelPort = ctx.snapshot.mainStage?.panelPort ?? ctx.snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
          try {
            await this.applyClientInboundSni(ctx.main, panelPort, ctx.snapshot, sni, cascade.settings.clientSni, cascade.settings.clientCoverTarget);
          } catch (rollbackError) {
            rollbackErrors.push(`${ctx.main.label}: ${safeError(rollbackError)}`);
          }
        }
        if (rollbackErrors.length) {
          throw new Error(`SNI клиента не применён на всех MAIN (${safeError(error)}); откат не подтверждён: ${rollbackErrors.join('; ')}.`);
        }
        throw error;
      }
    }

    if (target === 'aux' && auxReady) {
      if (!snapshot) throw new Error('Отсутствуют защищённые ключи приложения для обновления AUX.');
      if (mainReady && !snapshot.mainStage && !snapshot.deployInfo) {
        throw new Error('MAIN отмечен готовым, но сведения панели 3x-ui отсутствуют. SNI AUX не изменён.');
      }
      const previousSni = cascade.settings.auxSni;
      const originalAuxConfig = await this.applyAuxInboundSni(aux, cascade.settings.auxPort, previousSni, sni);
      const applied: typeof readyContexts = [];
      try {
        for (const ctx of readyContexts) {
          const panelPort = ctx.snapshot.mainStage?.panelPort ?? ctx.snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
          await this.applyMainAuxOutboundSni(ctx.main, aux, panelPort, ctx.snapshot, previousSni, sni);
          applied.push(ctx);
        }
      } catch (mainError) {
        // Treat AUX and every MAIN outbound as one change. First restore AUX
        // to the previous SNI, then roll back OUTBOUNDs already switched.
        const rollbackErrors: string[] = [];
        let auxRestored = true;
        const originalAuxSni = readAuxInboundSni(originalAuxConfig);
        if (originalAuxSni !== previousSni) {
          try {
            const rollbackConfig = originalAuxSni === sni
              ? replaceAuxInboundSni(originalAuxConfig, previousSni)
              : originalAuxConfig;
            await this.restoreAuxInboundConfig(aux, cascade.settings.auxPort, rollbackConfig, previousSni);
          } catch (rollbackError) {
            auxRestored = false;
            rollbackErrors.push(`AUX: ${safeError(rollbackError)}`);
          }
        }
        if (auxRestored) {
          for (const ctx of applied.reverse()) {
            const panelPort = ctx.snapshot.mainStage?.panelPort ?? ctx.snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
            try {
              await this.applyMainAuxOutboundSni(ctx.main, aux, panelPort, ctx.snapshot, sni, previousSni);
            } catch (rollbackError) {
              rollbackErrors.push(`${ctx.main.label}: ${safeError(rollbackError)}`);
            }
          }
        } else {
          rollbackErrors.push('outbound MAIN не откатывались, пока AUX не восстановлен');
        }
        if (rollbackErrors.length) {
          throw new Error(`SNI AUX не применён на всех MAIN (${safeError(mainError)}); откат не подтверждён: ${rollbackErrors.join('; ')}. Проверьте серверы, прежде чем повторять изменение.`);
        }
        throw mainError;
      }
      for (const ctx of contexts) {
        if (ctx.snapshot.auxStage?.status === 'ready') {
          ctx.snapshot.auxStage = { ...ctx.snapshot.auxStage, sni, message: `AUX готов; SNI изменён на ${sni} и проверен.` };
        }
      }
    }

    const nextSettings = { ...cascade.settings, [target === 'client' ? 'clientSni' : 'auxSni']: sni };
    for (const ctx of contexts) {
      if (target === 'client' && ctx.snapshot.deployInfo) {
        ctx.snapshot.deployInfo = {
          ...ctx.snapshot.deployInfo,
          clientLink: buildVlessShareLink({
            uuid: ctx.snapshot.clientUuid, host: clientHost(ctx.main), port: cascade.settings.clientPort,
            publicKey: ctx.snapshot.clientPublicKey, shortId: ctx.snapshot.clientShortId,
            sni, remark: 'first'
          }),
          note: `${ctx.snapshot.deployInfo.note} SNI клиентского inbound MAIN: ${sni}.`
        };
        ctx.snapshot.deployInfo.clientQr = await QRCode.toDataURL(ctx.snapshot.deployInfo.clientLink, {
          errorCorrectionLevel: 'M', margin: 1, width: 360
        });
      }
      await this.secrets.put(JSON.stringify(ctx.snapshot), ctx.ref);
    }

    const saved = this.store.saveCascade(cascade.mainServerId, aux.id, nextSettings);
    this.store.updateCascadeStatus(saved.id, cascade.status);
    const updated = this.store.getCascade();
    if (!updated) throw new Error('SNI применён, но не удалось перечитать сохранённые настройки каскада.');
    const side = target === 'client' ? 'клиентского inbound MAIN' : 'связки MAIN → AUX';
    const remoteApplied = target === 'client' ? readyContexts.length > 0 : auxReady;
    const appliedHosts = readyContexts.length > 1 ? ` (MAIN: ${readyContexts.map((ctx) => ctx.main.host).join(', ')})` : '';
    const message = remoteApplied
      ? `SNI ${side} изменён на ${sni}${appliedHosts}; резервные копии конфигураций сохранены.`
      : `SNI ${side} сохранён: ${sni}. Серверная конфигурация будет создана с этим значением при деплое.`;
    this.store.addEvent('success', 'Изменение SNI', message);
    this.emit('sni-updated', 'success', message);
    if (target === 'client') {
      await this.appendCoverAutoEvent({
        ts: Date.now(), action: 'switch',
        from: cascade.settings.clientSni, to: sni, ok: null,
        reason: 'ручное изменение SNI клиента из мастера',
        scope: 'main'
      });
    }
    if (target === 'aux') {
      await this.appendCoverAutoEvent({
        ts: Date.now(), action: 'switch',
        from: cascade.settings.auxSni, to: sni, ok: null,
        reason: 'ручное изменение SNI AUX из мастера',
        scope: 'aux'
      });
    }
    await this.saveCoverPoolOnMain();
    return updated;
  }

  async getAuxDeployState(): Promise<AuxDeployState | null> {
    const cascade = this.store.getCascade();
    if (!cascade) return null;
    const raw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as DeploymentSecrets;
      return parsed.auxStage ?? null;
    } catch { return null; }
  }

  async getMainDeployState(): Promise<MainDeployState | null> {
    const cascade = this.store.getCascade();
    if (!cascade) return null;
    const raw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as DeploymentSecrets;
      return parsed.mainStage ?? null;
    } catch {
      return null;
    }
  }

  async getStage3DeployState(): Promise<Stage3DeployState | null> {
    const cascade = this.store.getCascade();
    if (!cascade) return null;
    const raw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as DeploymentSecrets;
      return parsed.stage3 ?? null;
    } catch {
      return null;
    }
  }

  /**
   * Stage 3 is the only phase that activates the public client listener.
   * It applies the saved route/DNS template through 3x-ui, enables the
   * app-managed inbound, verifies an actual client-to-MAIN-to-AUX Reality
   * connection, and opens only the configured MAIN TCP client port.
   */
  async deployStage3(): Promise<Stage3DeployState> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    if (!main.hostKeyFingerprint || !aux.hostKeyFingerprint) throw new Error('Для Stage 3 нужно подтвердить SSH host key обоих серверов.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище недоступно. Stage 3 остановлен до изменений.');
    if (cascade.settings.fallbackToMain) throw new Error('Stage 3 требует fail-closed: fallback на MAIN должен оставаться выключенным.');

    const snapshot = await this.getOrCreateSnapshot(cascade, main, aux);
    return this.deployStage3WithContext({
      cascade,
      main,
      aux,
      ref: `${DEPLOY_SECRET_PREFIX}${cascade.id}`,
      snapshot,
      primary: true,
    });
  }

  private async deployStage3WithContext(ctx: MainDeployContext): Promise<Stage3DeployState> {
    const { cascade, main, aux, ref, snapshot, primary } = ctx;
    if ((main.role !== 'main' && main.role !== 'main-parallel') || aux.role !== 'aux') {
      throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    }
    if (!main.hostKeyFingerprint || !aux.hostKeyFingerprint) throw new Error('Для Stage 3 нужно подтвердить SSH host key обоих серверов.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище недоступно. Stage 3 остановлен до изменений.');
    if (cascade.settings.fallbackToMain) throw new Error('Stage 3 требует fail-closed: fallback на MAIN должен оставаться выключенным.');

    const auxStage = snapshot.auxStage;
    const mainStage = snapshot.mainStage;
    if (!auxStage || auxStage.status !== 'ready' || auxStage.host !== aux.host || auxStage.port !== cascade.settings.auxPort || auxStage.sni !== cascade.settings.auxSni) {
      throw new Error('Stage 1 AUX не подтверждён для текущих параметров. Сначала проверьте AUX.');
    }
    if (!mainStage || mainStage.status !== 'ready' || mainStage.host !== main.host || mainStage.clientPort !== cascade.settings.clientPort) {
      throw new Error('Stage 2 MAIN не подтверждён для текущего сервера и клиентского порта. Сначала завершите Stage 2.');
    }
    if (!Number.isInteger(mainStage.panelPort) || mainStage.panelPort < 1 || !snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) {
      throw new Error('В защищённом снапшоте отсутствуют параметры loopback-панели MAIN. Stage 3 остановлен.');
    }

    const settingsHash = crypto.createHash('sha256').update(JSON.stringify(cascade.settings)).digest('hex');
    const previousStage = snapshot.stage3;
    if (previousStage?.status === 'running') {
      throw new Error('Предыдущий запуск Stage 3 был прерван во время выполнения. Автоматически продолжать его небезопасно. Сначала проверьте MAIN и журнал событий.');
    }
    const expectedAux = {
      host: aux.host, port: cascade.settings.auxPort, uuid: snapshot.auxUuid,
      publicKey: snapshot.auxPublicKey, shortId: snapshot.auxShortId, sni: cascade.settings.auxSni
    };

    if (previousStage?.status === 'incomplete' && previousStage.rollbackConfirmed === false) {
      // Older builds could report an unconfirmed rollback when trying to
      // restore a flow that a RAW inbound cannot hold, or when the server-side
      // cover-target agent changed the actual Reality target during Stage 3.
      // Re-check the real baseline read-only: a previously ready cascade must
      // show its active client listener/listener state, while a never-ready
      // cascade must still match the isolated Stage 2 baseline.
      const wasReadyBeforeFailure = snapshot.deployInfo?.status === 'ready';
      const baselineLabel = wasReadyBeforeFailure ? 'рабочее состояние ранее готового каскада' : 'базовое состояние Stage 2';
      try {
        if (wasReadyBeforeFailure) {
          await this.verifyReadyBaseline(main, cascade.settings.clientPort, cascade.settings.clientSni, mainStage.panelPort, expectedAux, snapshot);
        } else {
          await this.verifyStage2Baseline(main, cascade.settings.clientPort, cascade.settings.clientSni, mainStage.panelPort, expectedAux, snapshot);
        }
      } catch (error) {
        throw new Error(`Предыдущий Stage 3 завершился без подтверждённого отката, и повторная read-only проверка не подтвердила ${baselineLabel}. MAIN не изменялся. Причина: ${safeError(error)}`);
      }
      const recovered: Stage3DeployState = {
        ...previousStage, rollbackConfirmed: true,
        message: `${previousStage.message} Повторная read-only проверка подтвердила ${baselineLabel}; повторный запуск Stage 3 разрешён.`
      };
      snapshot.stage3 = recovered;
      await this.secrets.put(JSON.stringify(snapshot), ref).catch(() => undefined);
      this.store.addEvent('warning', 'Stage 3: состояние MAIN проверено', recovered.message);
      this.emit('stage3-preflight', 'running', 'Подтверждено исходное состояние MAIN. Повторно выполняю Stage 3 без переустановки этапов 1 и 2.');
    }

    if (previousStage?.status === 'ready' && previousStage.settingsHash === settingsHash) {
      this.emit('stage3-verify', 'running', 'Stage 3 уже применён. Выполняю read-only проверку маршрутизации, firewall и реального Reality-подключения через AUX.');
      try {
        const mainIp = await this.resolvePeerIp(main, aux);
        const allowedMainIps = await this.resolveAuxAllowedMainIps(aux, mainIp, main);
        await this.verifyStage3Current(main, aux, cascade.settings, snapshot, mainIp, allowedMainIps);
        const verifiedStage = previousStage.auxHost === aux.host ? previousStage : { ...previousStage, auxHost: aux.host };
        if (verifiedStage !== previousStage) {
          snapshot.stage3 = verifiedStage;
          await this.secrets.put(JSON.stringify(snapshot), ref);
        }
        this.emit('stage3-complete', 'success', verifiedStage.message);
        return verifiedStage;
      } catch (error) {
        const failed: Stage3DeployState = {
          ...previousStage, status: 'incomplete', finishedAt: Date.now(), rollbackConfirmed: true,
          message: `Проверка ранее применённого Stage 3 не пройдена; серверы не изменялись. Причина: ${safeError(error)}`
        };
        snapshot.stage3 = failed;
        await this.secrets.put(JSON.stringify(snapshot), ref);
        if (primary) this.store.updateCascadeStatus(cascade.id, 'incomplete');
        this.store.addEvent('warning', 'Проверка Stage 3 не пройдена', failed.message);
        this.emit('stage3-failed', 'warning', failed.message);
        throw new Error(failed.message);
      }
    }

    const startedAt = Date.now();
    const state: Stage3DeployState = {
      status: 'running', host: main.host, auxHost: aux.host, clientPort: cascade.settings.clientPort,
      settingsHash, startedAt, message: 'Применяю финальную конфигурацию каскада.'
    };
    const previousDeployInfo = snapshot.deployInfo;
    try {
      await this.acquireCoverAutoPause(main.id);
    } catch (error) {
      throw new Error(`Stage 3 остановлен до изменений: ${safeError(error)}`);
    }
    try {
      snapshot.stage3 = state;
      await this.secrets.put(JSON.stringify(snapshot), ref);
      if (primary) this.store.updateCascadeStatus(cascade.id, 'deploying');
    } catch (error) {
      await this.releaseCoverAutoPause(main.id);
      throw error;
    }

    let stage3Backup: Stage3Backup | undefined;
    let templateApplyAttempted = false;
    let inboundUpdateAttempted = false;
    let inboundProfileUpdateAttempted = false;
    let clientFlowUpdateAttempted = false;
    const firewallState = { attempted: false };
    const wasPreviouslyReady = previousStage?.status === 'ready' ||
      (previousStage?.status === 'incomplete' && snapshot.deployInfo?.status === 'ready');
    let mainIpAsSeenByAux = '';
    let allowedMainIps: string[] = [];
    let actualClientTargetHost = '';

    try {
      this.emit('stage3-preflight', 'running', 'Проверяю оба VPS, готовность Xray/AUX, loopback-панель MAIN и исходные ограничения Stage 2.');
      const [mainReport, auxReport] = await Promise.all([this.ssh.preflight(main.id), this.ssh.preflight(aux.id)]);
      this.assertPreflight(main, mainReport);
      this.assertPreflight(aux, auxReport);
      mainIpAsSeenByAux = await this.resolvePeerIp(main, aux);
      if (!isIP(mainIpAsSeenByAux)) throwError('Не удалось достоверно определить публичный IP MAIN для проверки AUX firewall.');
      allowedMainIps = await this.resolveAuxAllowedMainIps(aux, mainIpAsSeenByAux, main);
      await this.verifyAux(aux, cascade.settings.auxPort);
      await this.verifyAuxFirewall(aux, allowedMainIps, cascade.settings.auxPort);
      await this.verifyMainToAux(main, aux, cascade.settings.auxPort, cascade.settings.auxSni);
      await this.verifyMainPanelPrivate(main, mainStage.panelPort, 0, snapshot.panelPublic !== undefined);
      this.emit('stage3-geodata', 'running', 'Проверяю геоданные Xray MAIN (нужна категория geosite:located-in-ru).');
      await this.ensureMainGeodata(main);

      if (wasPreviouslyReady) {
        await this.ssh.exec(main.id, buildMainClientFirewallVerificationScript(cascade.settings.clientPort), 15000);
        await this.verifyMainClientListener(main, cascade.settings.clientPort);
      } else {
        await this.assertMainStagePortsClosed(main, cascade.settings.clientPort, mainStage.panelPort, snapshot.panelPublic !== undefined);
        await this.verifyMainStageIsolation(main, cascade.settings.clientPort, mainStage.panelPort, snapshot.panelPublic !== undefined);
      }

      this.emit('stage3-template', 'running', 'Создаю резервную копию Stage 2 и применяю outbound AUX, routing и DNS через API 3x-ui.');
      await this.ssh.withLocalForward(main.id, mainStage.panelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();
        const panelSettings = await api.getPanelSettings();
        if (panelSettings.subEnable !== false) throw new Error('Сервер подписок 3x-ui должен быть выключен до Stage 3.');

        const inbounds = await api.listInbounds();
        const inbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        if (!inbound || !Number.isInteger(Number(inbound.id)) || Number(inbound.id) < 1) {
          throw new Error('Не найден управляемый клиентский inbound MAIN с корректным ID.');
        }
        if (typeof inbound.enable !== 'boolean') throw new Error('3x-ui не вернула состояние enable клиентского inbound MAIN.');
        if (!wasPreviouslyReady && inbound.enable) {
          throw new Error('Клиентский inbound MAIN неожиданно включён до Stage 3. Автоматическое изменение остановлено.');
        }
        if (wasPreviouslyReady && !inbound.enable) {
          throw new Error('Stage 3 ранее был готов, но управляемый inbound неожиданно выключен. Проверьте MAIN вручную.');
        }
        const managedInbound = inbound as Record<string, unknown>;
        const managedInboundId = Number(inbound.id);
        // The cover target may legitimately differ from the client SNI and
        // may have been changed by the server-side agent. Validate and use the
        // target actually stored in the managed inbound instead of a possibly
        // stale cascade.settings.clientCoverTarget value.
        const managedTargetHost = readValidatedManagedInboundTarget(inbound);
        actualClientTargetHost = managedTargetHost;
        // Stage 2 builds new inbounds as TCP, but 0.1.23/0.1.24 created RAW.
        // Allow only this known legacy transport here; Stage 3 upgrades it below.
        assertManagedInboundIdentityCompatible(managedInbound, {
          port: cascade.settings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId, sni: cascade.settings.clientSni,
          targetHost: managedTargetHost, enabled: inbound.enable
        });

        const managedClientEmail = 'cascade-first';
        const clientDetails = await api.getClientByEmail(managedClientEmail);
        if (String(clientDetails.client.uuid ?? '') !== snapshot.clientUuid) {
          throw new Error('UUID в записи клиента 3x-ui (поле uuid) не совпадает с защищённым UUID Cascade. Поле id является числовым ID записи и не используется для сравнения. Изменение flow остановлено.');
        }
        // Keep the managed first client isolated: Stage 3 only proceeds when
        // it is attached to exactly this one inbound. Also scope the API update
        // with inboundIds as defense in depth.
        if (clientDetails.inboundIds.length !== 1 || clientDetails.inboundIds[0] !== managedInboundId) {
          throw new Error(`Клиент Cascade должен быть привязан только к управляемому inbound MAIN (ID ${managedInboundId}); 3x-ui вернула inboundIds: ${clientDetails.inboundIds.join(', ') || 'нет'}. Изменение flow остановлено, чтобы не затронуть другие подключения.`);
        }
        const reportedClientFlow = typeof clientDetails.client.flow === 'string' ? clientDetails.client.flow : '';
        if (reportedClientFlow && reportedClientFlow !== 'xtls-rprx-vision') {
          throw new Error(`У клиента Cascade уже задан несовместимый flow (${reportedClientFlow}). Автоматическая миграция остановлена.`);
        }
        // 3x-ui strips VLESS flow from non-TCP inbounds. Restore only the flow
        // that the backed-up inbound can actually hold, otherwise the rollback
        // verification can never match the backup.
        const previousClientFlow = resolveManagedClientBaselineFlow(managedInbound, reportedClientFlow);

        const currentAssembled = await api.getAssembledConfig();
        verifyMainAuxOutbound(currentAssembled, expectedAux);
        const currentTemplate = await api.getXrayTemplate();
        stage3Backup = {
          template: structuredClone(currentTemplate.template), outboundTestUrl: currentTemplate.outboundTestUrl,
          inbound: structuredClone(managedInbound), inboundId: managedInboundId,
          clientEmail: managedClientEmail, clientUuid: snapshot.clientUuid, previousClientFlow,
          firewallWasOpen: wasPreviouslyReady, settings: structuredClone(cascade.settings), createdAt: Date.now()
        };
        snapshot.stage3Backup = stage3Backup;
        await this.secrets.put(JSON.stringify(snapshot), ref);

        // 3x-ui v3.12.0 only considers VLESS Vision eligible on TCP+TLS/Reality.
        // Our previous builder used RAW, so the panel silently omitted the flow.
        const legacyStream = recordValue(managedInbound.streamSettings);
        if (legacyStream.network !== 'tcp') {
          inboundProfileUpdateAttempted = true;
          const tcpInbound = buildVisionCompatibleClientInboundUpdate(managedInbound);
          await api.updateInbound(managedInboundId, tcpInbound);
        }
        // Apply the Vision flow only to this inbound using 3x-ui's inboundIds filter.
        clientFlowUpdateAttempted = true;
        await api.updateClientFlow(managedClientEmail, managedInboundId, 'xtls-rprx-vision');
        if (inboundProfileUpdateAttempted || clientFlowUpdateAttempted) await api.restartXray();

        const migratedInbounds = await api.listInbounds();
        const migratedInbound = migratedInbounds.find((item) => Number(item.id) === managedInboundId);
        if (!migratedInbound) throw new Error('Управляемый inbound не найден после миграции VLESS Vision.');
        assertManagedInboundCompatible(migratedInbound as Record<string, unknown>, {
          port: cascade.settings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId, sni: cascade.settings.clientSni,
          targetHost: managedTargetHost, enabled: migratedInbound.enable,
          network: 'tcp'
        });
        const migratedClient = await api.getClientByEmail(managedClientEmail);
        if (String(migratedClient.client.uuid ?? '') !== snapshot.clientUuid || !migratedClient.inboundIds.includes(managedInboundId) || migratedClient.client.flow !== 'xtls-rprx-vision') {
          throw new Error('3x-ui не подтвердила сохранение xtls-rprx-vision на управляемом inbound MAIN.');
        }
        // 3x-ui omits disabled inbounds from the assembled config, so the
        // runtime Vision check has to wait until Stage 3 enables the inbound.

        if (!snapshot.stage3BaseDnsCaptured) {
          snapshot.stage3BaseDnsCaptured = true;
          snapshot.stage3BaseDnsPresent = Object.prototype.hasOwnProperty.call(currentTemplate.template, 'dns');
          if (snapshot.stage3BaseDnsPresent) snapshot.stage3BaseDns = structuredClone(currentTemplate.template.dns);
          await this.secrets.put(JSON.stringify(snapshot), ref);
        }
        const templateBase = !cascade.settings.dnsRouting
          ? restoreStage3DnsBaseline(currentTemplate.template, snapshot.stage3BaseDnsPresent === true, snapshot.stage3BaseDns)
          : currentTemplate.template;
        const merged = mergeMainTemplate(
          templateBase,
          buildAuxOutbound(expectedAux),
          cascade.settings
        );
        assertMainTemplateReady(merged, cascade.settings.clientPort);
        templateApplyAttempted = true;
        await api.updateXrayTemplate(merged, currentTemplate.outboundTestUrl);
        await api.restartXray();
        const routedTemplate = await api.getAssembledConfig();
        assertMainTemplateReady(routedTemplate, cascade.settings.clientPort);
        verifyMainAuxOutbound(routedTemplate, expectedAux);
        await this.assertMainXrayConfigValid(main);

        if (!inbound.enable) {
          inboundUpdateAttempted = true;
          await api.setInboundEnabled(Number(inbound.id), true);
          await api.restartXray();
        }
        // The inbound is enabled now, so it is present in the assembled Xray
        // config and the Vision flow can be verified against the real runtime.
        verifyManagedClientRuntimeFlow(await api.getAssembledConfig(), cascade.settings.clientPort, snapshot.clientUuid);
      });

      this.emit('stage3-inbound', 'running', 'Включаю управляемый клиентский VLESS + Reality inbound только после применения и проверки routing.');
      await this.ensureMainClientListener(main, cascade.settings.clientPort, mainStage.panelPort, snapshot);

      if (!wasPreviouslyReady) {
        this.emit('stage3-firewall', 'running', `Открываю только TCP ${cascade.settings.clientPort} на MAIN. Порт панели остаётся loopback-only.`);
        firewallState.attempted = true;
        const firewallResult = await this.ssh.execScript(main.id, buildMainClientFirewallApplyScript(cascade.settings.clientPort), 20000, { allowNonZeroExit: true });
        if (firewallResult.code !== 0 || !firewallResult.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_OK=1')) {
          throwError(formatAuxScriptFailure('Не удалось безопасно открыть клиентский TCP-порт MAIN.', firewallResult));
        }
      }

      this.emit('stage3-e2e', 'running', 'Проверяю реальное подключение: временный Xray-клиент на MAIN подключается к loopback inbound MAIN по Reality, а запрос проходит через outbound AUX.');
      const runtime = await this.verifyStage3Current(main, aux, cascade.settings, snapshot, mainIpAsSeenByAux, allowedMainIps);
      const clientLink = buildVlessShareLink({
        uuid: snapshot.clientUuid, host: clientHost(main), port: cascade.settings.clientPort,
        publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
        sni: cascade.settings.clientSni, remark: 'first'
      });
      const clientQr = await QRCode.toDataURL(clientLink, { errorCorrectionLevel: 'M', margin: 1, width: 360 });
      const info: DeployInfo = {
        status: 'ready', clientLink, clientQr, clientUuid: snapshot.clientUuid,
        mainHost: clientHost(main), clientPort: cascade.settings.clientPort,
        auxHost: aux.host, auxPort: cascade.settings.auxPort,
        panelPort: mainStage.panelPort, panelBasePath: snapshot.panelWebBasePath,
        panelUsername: snapshot.panelUsername, panelPassword: snapshot.panelPassword,
        deployedAt: Date.now(),
        note: `Stage 3 подтверждён: клиентский Reality inbound MAIN включён; TCP ${cascade.settings.clientPort} открыт; routing и DNS сохранены через 3x-ui; тестовый клиент прошёл MAIN → AUX, внешний IPv4 совпал с AUX (${runtime.auxEgressIp}). Российские правила проверены по активному Xray-конфигу; отдельный тест выхода на российском IP-endpoint не выполнялся.`
      };
      let readySettingsHash = settingsHash;
      const currentCoverTarget = (cascade.settings.clientCoverTarget ?? cascade.settings.clientSni).trim().toLowerCase();
      const syncedTarget = actualClientTargetHost.trim().toLowerCase();
      if (syncedTarget && syncedTarget !== currentCoverTarget) {
        const syncedSettings = { ...cascade.settings, clientCoverTarget: syncedTarget };
        this.store.saveCascade(cascade.mainServerId, aux.id, syncedSettings);
        readySettingsHash = crypto.createHash('sha256').update(JSON.stringify(syncedSettings)).digest('hex');
        this.store.addEvent('info', 'Cover target MAIN синхронизирован', `Фактический Reality target inbound MAIN (${syncedTarget}) синхронизирован с настройками каскада; клиентские ключи, UUID, shortId и SNI не изменены.`);
      }
      const ready: Stage3DeployState = {
        ...state, status: 'ready', finishedAt: Date.now(), rollbackConfirmed: true, settingsHash: readySettingsHash,
        message: `Stage 3 завершён. Клиентский порт ${cascade.settings.clientPort}/tcp открыт; клиентский Reality inbound включён; MAIN → AUX E2E пройден (внешний IP ${runtime.clientChainIp}).`
      };
      snapshot.stage3 = ready;
      snapshot.stage3Backup = stage3Backup;
      snapshot.deployInfo = info;
      await this.secrets.put(JSON.stringify(snapshot), ref);
      if (primary) this.store.updateCascadeStatus(cascade.id, 'ready');
      this.store.updateServerStatus(main.id, 'ready');
      this.store.updateServerStatus(aux.id, 'ready');
      this.store.addEvent('success', primary ? 'Этап 3 завершён: каскад активирован' : `Параллельный MAIN активирован: ${main.label}`, ready.message);
      this.emit('stage3-complete', 'success', ready.message);
      if (primary) await this.syncClientShareAddress();
      else await this.syncClientShareAddress(undefined, main.id);
      return ready;
    } catch (error) {
      const originalMessage = safeError(error);
      const rollbackErrors: string[] = [];

      if (firewallState.attempted && !wasPreviouslyReady) {
        try {
          const result = await this.ssh.execScript(main.id, buildMainClientFirewallRollbackScript(cascade.settings.clientPort), 20000, { allowNonZeroExit: true });
          if (result.code !== 0 || !result.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_ROLLED_BACK=1')) {
            throwError(formatAuxScriptFailure('Откат клиентского firewall MAIN не подтверждён.', result));
          }
        } catch (rollbackError) { rollbackErrors.push(`firewall: ${safeError(rollbackError)}`); }
      }

      if (stage3Backup && (templateApplyAttempted || inboundUpdateAttempted || inboundProfileUpdateAttempted || clientFlowUpdateAttempted)) {
        try {
          await this.ssh.withLocalForward(main.id, mainStage.panelPort, async (origin) => {
            const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
            await api.login();
            if (inboundProfileUpdateAttempted) {
              await api.updateInbound(stage3Backup!.inboundId, stage3Backup!.inbound);
            }
            if (clientFlowUpdateAttempted) {
              await api.updateClientFlow(
                stage3Backup!.clientEmail,
                stage3Backup!.inboundId,
                stage3Backup!.previousClientFlow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : ''
              );
            }
            if (inboundUpdateAttempted) {
              await api.setInboundEnabled(stage3Backup!.inboundId, stage3Backup!.inbound.enable === true);
            }
            if (templateApplyAttempted) {
              await api.updateXrayTemplate(stage3Backup!.template, stage3Backup!.outboundTestUrl);
            }
            if (inboundUpdateAttempted || inboundProfileUpdateAttempted || clientFlowUpdateAttempted || templateApplyAttempted) await api.restartXray();
            const currentInbounds = await api.listInbounds();
            const restoredInbound = currentInbounds.find((item) => Number(item.id) === stage3Backup!.inboundId);
            if (!restoredInbound) throw new Error('Управляемый inbound пропал после отката.');
            if (restoredInbound.enable !== stage3Backup!.inbound.enable) throw new Error('Состояние enable inbound не совпало с резервной копией.');
            const backupNetwork = recordValue(stage3Backup!.inbound.streamSettings).network;
            if (backupNetwork !== 'tcp' && backupNetwork !== 'raw') throw new Error('В резервной копии не удалось определить исходный transport inbound.');
            const backupTargetHost = readValidatedManagedInboundTarget(stage3Backup!.inbound);
            assertManagedInboundIdentityCompatible(restoredInbound as Record<string, unknown>, {
              port: stage3Backup!.settings.clientPort, uuid: snapshot.clientUuid,
              privateKey: snapshot.clientPrivateKey, shortId: snapshot.clientShortId,
              sni: stage3Backup!.settings.clientSni,
              targetHost: backupTargetHost,
              enabled: stage3Backup!.inbound.enable === true,
              network: backupNetwork
            });
            if (clientFlowUpdateAttempted) {
              const restoredClient = await api.getClientByEmail(stage3Backup!.clientEmail);
              const restoredFlow = typeof restoredClient.client.flow === 'string' ? restoredClient.client.flow : '';
              const uuidMatches = restoredClient.client.uuid === stage3Backup!.clientUuid;
              const inboundMatches = restoredClient.inboundIds.includes(stage3Backup!.inboundId);
              if (!uuidMatches || !inboundMatches || restoredFlow !== stage3Backup!.previousClientFlow) {
                throw new Error(`Данные клиента 3x-ui не совпали с резервной копией после отката: UUID ${uuidMatches ? 'совпал' : 'НЕ совпал'}, inbound ${inboundMatches ? 'совпал' : 'НЕ совпал'}, flow "${restoredFlow}" (ожидалось "${stage3Backup!.previousClientFlow}").`);
              }
            }
            const restoredConfig = await api.getAssembledConfig();
            verifyMainAuxOutbound(restoredConfig, expectedAux);
          });
        } catch (rollbackError) { rollbackErrors.push(`3x-ui/Xray: ${safeError(rollbackError)}`); }
      }

      if (rollbackErrors.length === 0 && stage3Backup) {
        try {
          const restoredAux = {
            host: aux.host, port: stage3Backup.settings.auxPort, uuid: snapshot.auxUuid,
            publicKey: snapshot.auxPublicKey, shortId: snapshot.auxShortId, sni: stage3Backup.settings.auxSni
          };
          const backupNetwork = recordValue(stage3Backup.inbound.streamSettings).network;
          if (wasPreviouslyReady && backupNetwork === 'tcp' && stage3Backup.previousClientFlow === 'xtls-rprx-vision') {
            const rollbackMainIp = await this.resolvePeerIp(main, aux);
            const rollbackAllowedIps = await this.resolveAuxAllowedMainIps(aux, rollbackMainIp, main);
            await this.verifyStage3Current(main, aux, stage3Backup.settings, snapshot, rollbackMainIp, rollbackAllowedIps);
          } else if (wasPreviouslyReady) {
            // Legacy ready cascades could keep a RAW/no-flow inbound. Restoring
            // their backup is valid, but verifyStage3Current requires TCP+Vision;
            // confirm the restored working baseline read-only instead.
            await this.verifyReadyBaseline(
              main, stage3Backup.settings.clientPort, stage3Backup.settings.clientSni,
              mainStage.panelPort, restoredAux, snapshot
            );
          } else {
            await this.verifyMainStageIsolation(main, cascade.settings.clientPort, mainStage.panelPort, snapshot.panelPublic !== undefined);
            await this.verifyMainPanelPrivate(main, mainStage.panelPort, 0, snapshot.panelPublic !== undefined);
            await this.ssh.withLocalForward(main.id, mainStage.panelPort, async (origin) => {
              const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
              await api.login();
              const restoredInboundList = await api.listInbounds();
              const restoredInbound = restoredInboundList.find((item) => Number(item.id) === stage3Backup!.inboundId);
              if (!restoredInbound || restoredInbound.enable !== false) throw new Error('Клиентский inbound MAIN после отката не остался выключенным.');
              verifyMainAuxOutbound(await api.getAssembledConfig(), expectedAux);
            });
          }
        } catch (rollbackError) { rollbackErrors.push(`read-only verification: ${safeError(rollbackError)}`); }
      }

      const rollbackConfirmed = rollbackErrors.length === 0;
      const failureMessage = rollbackConfirmed
        ? (stage3Backup
          ? `Stage 3 не завершён. Предыдущая конфигурация восстановлена; клиентский порт не оставлен открытым. Причина: ${originalMessage}`
          : `Stage 3 остановлен до изменения серверов: резервная копия и удалённые изменения не выполнялись. Причина: ${originalMessage}`)
        : `Stage 3 не завершён. Автоматический откат НЕ подтверждён: ${rollbackErrors.join('; ')}. Исходная причина: ${originalMessage}. Не повторяйте Stage 3 до ручной проверки MAIN.`;
      const failed: Stage3DeployState = {
        ...state, status: 'incomplete', finishedAt: Date.now(), rollbackConfirmed,
        message: failureMessage
      };
      snapshot.stage3 = failed;
      if (wasPreviouslyReady && rollbackConfirmed && previousStage) snapshot.stage3 = {
        ...failed, message: `Новые настройки Stage 3 не применились; предыдущая рабочая конфигурация восстановлена. Текущие настройки каскада требуют повторного применения. Причина: ${originalMessage}`
      };
      if (wasPreviouslyReady && rollbackConfirmed) snapshot.deployInfo = previousDeployInfo;
      await this.secrets.put(JSON.stringify(snapshot), ref).catch(() => undefined);
      if (primary) {
        this.store.updateCascadeStatus(cascade.id, wasPreviouslyReady && rollbackConfirmed ? 'ready' : 'incomplete');
      }
      if (!rollbackConfirmed || !primary) this.store.updateServerStatus(main.id, 'degraded', failureMessage);
      this.store.addEvent(rollbackConfirmed ? 'warning' : 'error', 'Этап 3 не завершён', failureMessage);
      this.emit('stage3-failed', rollbackConfirmed ? 'warning' : 'error', failureMessage);
      throw new Error(failureMessage);
    } finally {
      await this.releaseCoverAutoPause(main.id);
    }
  }

  /**
   * Attach a second active MAIN to the same AUX. The new server receives its
   * own 3x-ui credentials and snapshot, while client Reality/UUID/shortId and
   * AUX keys are copied from the primary snapshot. AUX firewall keeps both MAIN
   * IPs allowed; failures roll the firewall back to the previously active set.
   */
  async deployParallelMain(serverId: string, _runHardening = true): Promise<ParallelMainDeployResult> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const primary = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    const target = this.requireServer(serverId);
    if (primary.role !== 'main' || aux.role !== 'aux') throw new Error('Роли основного каскада не соответствуют MAIN/AUX.');
    if (target.role !== 'main-parallel') throw new Error('Выбранный сервер должен иметь роль «MAIN · Параллельный (общий AUX)».');
    if (target.id === primary.id) throw new Error('Сервер уже является основным MAIN.');
    if (!target.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key параллельного MAIN.');
    if (!aux.hostKeyFingerprint) throw new Error('SSH host key AUX не подтверждён.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище недоступно; ключи нельзя безопасно перенести.');
    if (this.store.getSettings().serverSideCoverAuto) {
      throw new Error('Серверный агент cover target уже установлен. Удалите его в настройках, подключите параллельный MAIN и установите агент заново — обновлённый агент управляет cover target и SNI AUX на всех MAIN.');
    }

    const baseRef = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const rawBase = await this.secrets.get(baseRef);
    if (!rawBase) throw new Error('Защищённый снапшот каскада не найден. Сначала завершите основной каскад.');
    let baseSnapshot: DeploymentSecrets;
    try { baseSnapshot = JSON.parse(rawBase) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (baseSnapshot.schema !== 1 || baseSnapshot.cascadeId !== cascade.id || baseSnapshot.mainServerId !== primary.id || baseSnapshot.auxServerId !== aux.id) {
      throw new Error('Снапшот не соответствует текущему составу каскада. Подключение параллельного MAIN остановлено.');
    }
    const baseReady = baseSnapshot.stage3?.status === 'ready' || baseSnapshot.deployInfo?.status === 'ready';
    if (!baseReady) throw new Error('Основной MAIN ещё не активирован (Stage 3 не завершён). Сначала завершите основной каскад.');
    const auxStage = baseSnapshot.auxStage;
    if (!auxStage || auxStage.status !== 'ready' || auxStage.host !== aux.host || auxStage.port !== cascade.settings.auxPort || auxStage.sni !== cascade.settings.auxSni) {
      throw new Error('Stage 1 AUX не подтверждён для текущих параметров. Параллельный MAIN не подключён.');
    }
    if (!baseSnapshot.clientUuid || !baseSnapshot.clientPrivateKey || !baseSnapshot.clientPublicKey || !baseSnapshot.clientShortId ||
        !baseSnapshot.auxUuid || !baseSnapshot.auxPrivateKey || !baseSnapshot.auxPublicKey || !baseSnapshot.auxShortId) {
      throw new Error('В защищённом снапшоте отсутствуют ключи клиента или AUX. Параллельный MAIN не подключён.');
    }

    const parallelRef = parallelMainSecretRef(cascade.id, target.id);
    let parallelSnapshot: DeploymentSecrets | undefined;
    const rawParallel = await this.secrets.get(parallelRef).catch(() => undefined);
    if (rawParallel) {
      try {
        const parsed = JSON.parse(rawParallel) as DeploymentSecrets;
        if (parsed.schema !== 1 || parsed.cascadeId !== cascade.id || parsed.mainServerId !== target.id || parsed.auxServerId !== aux.id) {
          throw new Error('Сохранённый снапшот параллельного MAIN не соответствует серверу.');
        }
        if (parsed.stage3?.status === 'ready' || parsed.deployInfo?.status === 'ready') {
          throw new Error('Параллельный MAIN уже подключён к этому AUX. Для повторного подключения сначала удалите его запись.');
        }
        parallelSnapshot = parsed;
      } catch (error) {
        if (error instanceof Error && error.message.includes('уже подключён')) throw error;
        throw new Error(`Не удалось безопасно прочитать снапшот параллельного MAIN: ${safeError(error)}`);
      }
    }
    if (!parallelSnapshot) {
      parallelSnapshot = {
        schema: 1,
        cascadeId: cascade.id,
        mainServerId: target.id,
        auxServerId: aux.id,
        clientUuid: baseSnapshot.clientUuid,
        clientPrivateKey: baseSnapshot.clientPrivateKey,
        clientPublicKey: baseSnapshot.clientPublicKey,
        clientShortId: baseSnapshot.clientShortId,
        auxUuid: baseSnapshot.auxUuid,
        auxPrivateKey: baseSnapshot.auxPrivateKey,
        auxPublicKey: baseSnapshot.auxPublicKey,
        auxShortId: baseSnapshot.auxShortId,
        panelUsername: `cv_${randomBytes(6).toString('hex')}`,
        panelPassword: randomBytes(24).toString('base64url'),
        panelWebBasePath: randomBytes(20).toString('hex'),
        createdAt: Date.now(),
        auxStage: structuredClone(auxStage),
      };
    }

    const existingServers: ServerRecord[] = [primary];
    for (const parallel of await this.activeParallelMains(cascade)) {
      if (parallel.id !== target.id && !existingServers.some((item) => item.id === parallel.id)) existingServers.push(parallel);
    }
    const existingIps: string[] = [];
    for (const server of existingServers) {
      const ip = await this.resolvePeerIp(server, aux);
      if (!isIP(ip)) throw new Error(`Не удалось определить IP активного MAIN (${server.host}) с AUX.`);
      if (!existingIps.includes(ip)) existingIps.push(ip);
    }
    const targetIp = await this.resolvePeerIp(target, aux);
    if (!isIP(targetIp)) throw new Error('Не удалось определить публичный IP параллельного MAIN с AUX.');
    if (existingIps.includes(targetIp)) throw new Error('Параллельный MAIN имеет тот же публичный IP, что и уже активный MAIN.');
    const nextIps = [...existingIps, targetIp];

    this.store.addEvent('warning', 'Подключение параллельного MAIN', `Подключаю ${target.label} (${target.host}) к общему AUX ${aux.host}. Клиентские ключи и AUX сохраняются.`);
    let firewallChanged = false;
    let clientSyncWarning = '';
    try {
      // Persist before touching AUX so even an interrupted run can be safely
      // retried or detached (the snapshot is the local record of this MAIN).
      await this.secrets.put(JSON.stringify(parallelSnapshot), parallelRef);
      await this.syncAuxFirewallForMains(aux, nextIps, cascade.settings.auxPort);
      firewallChanged = true;

      const main = await this.deployMainOnlyWithContext({
        cascade, main: target, aux, ref: parallelRef, snapshot: parallelSnapshot, primary: false,
      });
      const stage3 = await this.deployStage3WithContext({
        cascade, main: target, aux, ref: parallelRef, snapshot: parallelSnapshot, primary: false,
      });

      try {
        await this.replicateClientsToParallelMain(primary, target);
      } catch (error) {
        clientSyncWarning = safeError(error);
        this.store.addEvent('error', 'Синхронизация клиентов параллельного MAIN', `Параллельный MAIN подключён, но список клиентов 3x-ui не синхронизирован: ${clientSyncWarning}. Повторите операцию после проверки панели.`);
      }

      const info = parallelSnapshot.deployInfo;
      if (!info) throw new Error('Stage 3 не сохранил данные подключения параллельного MAIN.');
      this.store.updateServerStatus(target.id, 'ready');
      this.store.addEvent('success', 'Параллельный MAIN подключён', `Каскад теперь обслуживают основной MAIN ${primary.host} и параллельный MAIN ${target.host}; оба используют один AUX ${aux.host}. Клиентские ключи, UUID, shortId и AUX не изменены.`);
      return {
        serverId: target.id,
        host: target.host,
        publicHost: target.publicHost,
        main,
        stage3,
        info,
        ...(clientSyncWarning ? { warning: `Список клиентов не синхронизирован: ${clientSyncWarning}` } : {}),
      };
    } catch (error) {
      let rollbackNote = '';
      if (firewallChanged) {
        try {
          await this.syncAuxFirewallForMains(aux, existingIps, cascade.settings.auxPort);
          rollbackNote = ' Доступ нового MAIN к AUX отозван.';
        } catch (rollbackError) {
          rollbackNote = ` Автоматический отзыв доступа нового MAIN к AUX не подтверждён: ${safeError(rollbackError)}. Проверьте firewall AUX вручную.`;
        }
      }
      const message = safeError(error);
      this.store.updateServerStatus(target.id, 'degraded', message);
      this.store.addEvent('error', 'Параллельный MAIN не подключён', `${message}.${rollbackNote}`);
      throw new Error(`Параллельный MAIN не подключён.${rollbackNote} Причина: ${message}`);
    }
  }

  /** Remove a parallel MAIN from the AUX firewall and delete its per-server snapshot. */
  async detachParallelMain(serverId: string): Promise<void> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX.');
    const server = this.requireServer(serverId);
    const primary = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (primary.role !== 'main' || aux.role !== 'aux') throw new Error('Роли основного каскада не соответствуют MAIN/AUX.');
    if (server.id === primary.id) throw new Error('Нельзя отключить основной MAIN этой операцией.');
    const secretRef = parallelMainSecretRef(cascade.id, serverId);
    const stored = await this.secrets.get(secretRef).catch(() => undefined);
    // The parallel snapshot is written only after AUX firewall sync starts;
    // without it there is no app-managed deployment to detach from AUX.
    if (!stored) {
      this.secrets.delete(secretRef);
      this.store.setServerRole(serverId, 'retired');
      this.store.updateServerStatus(serverId, 'retired');
      return;
    }
    const remainingIps: string[] = [];
    const primaryIp = await this.resolvePeerIp(primary, aux);
    if (!isIP(primaryIp)) throw new Error('Не удалось определить IP основного MAIN с AUX.');
    remainingIps.push(primaryIp);
    for (const parallel of await this.activeParallelMains(cascade)) {
      if (parallel.id === serverId) continue;
      const ip = await this.resolvePeerIp(parallel, aux);
      if (!isIP(ip)) throw new Error(`Не удалось определить IP параллельного MAIN (${parallel.host}) с AUX.`);
      if (!remainingIps.includes(ip)) remainingIps.push(ip);
    }
    await this.syncAuxFirewallForMains(aux, remainingIps, cascade.settings.auxPort);
    if (this.store.getSettings().serverSideCoverAuto) {
      const markerId = `${cascade.id}-${serverId}`;
      const cleanup = await this.ssh.execScript(
        aux.id,
        buildCoverAutoAuxCleanupScript(cascade.id, markerId),
        30000,
        { allowNonZeroExit: true }
      );
      if (!cleanup.stdout.includes('CASCADE_AUX_AGENT_CLEANED=1')) {
        throw new Error(`Не удалось отозвать AUX-ключ агента параллельного MAIN ${server.label}: ${safeError(cleanup.stderr || cleanup.stdout || 'нет ответа')}`);
      }
      try {
        const removed = await this.ssh.execScript(serverId, buildCoverAutoUninstallScript(), 30000, { allowNonZeroExit: true });
        if (!removed.stdout.includes('CASCADE_COVER_AUTO_REMOVED=1')) {
          this.store.addEvent('warning', 'Авто-замена cover target', `AUX-ключ агента отозван, но локальный агент на ${server.label} (${server.host}) не подтвердил удаление: ${safeError(removed.stderr || removed.stdout || 'нет ответа')}`);
        }
      } catch (error) {
        this.store.addEvent('warning', 'Авто-замена cover target', `AUX-ключ агента отозван, но удалить локальный агент на ${server.label} (${server.host}) не удалось: ${safeError(error)}`);
      }
    }
    this.secrets.delete(secretRef);
    this.store.setServerRole(serverId, 'retired');
    this.store.updateServerStatus(serverId, 'retired');
    this.store.addEvent('warning', 'Параллельный MAIN отключён', `${server.label} (${server.host}) отключён от AUX ${aux.host}. Основной MAIN и клиентские ключи не изменены.`);
  }

  /** Re-copy 3x-ui clients from the primary MAIN to an already attached parallel MAIN. */
  async syncParallelMainClients(serverId: string): Promise<{ syncedClients: number }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX.');
    const primary = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    const target = this.requireServer(serverId);
    if (primary.role !== 'main' || aux.role !== 'aux') throw new Error('Роли основного каскада не соответствуют MAIN/AUX.');
    if (target.role !== 'main-parallel') throw new Error('Сервер не является параллельным MAIN.');
    if (!target.hostKeyFingerprint) throw new Error('SSH host key параллельного MAIN не подтверждён.');
    const { snapshot } = await this.getMainSnapshotContext(cascade, target);
    if (snapshot.stage3?.status !== 'ready' && snapshot.deployInfo?.status !== 'ready') {
      throw new Error('Параллельный MAIN ещё не активирован. Сначала завершите его подключение к AUX.');
    }
    const targetIp = await this.resolvePeerIp(target, aux);
    const allowedMainIps = await this.resolveAuxAllowedMainIps(aux, targetIp, target);
    await this.verifyAuxFirewall(aux, allowedMainIps, cascade.settings.auxPort);
    const syncedClients = await this.replicateClientsToParallelMain(primary, target);
    await this.syncClientShareAddress(undefined, target.id).catch(() => false);
    this.store.updateServerStatus(target.id, 'ready');
    this.store.addEvent('success', 'Клиенты параллельного MAIN синхронизированы', `Список клиентов 3x-ui скопирован с основного MAIN ${primary.host} на параллельный MAIN ${target.host}: ${syncedClients}.`);
    return { syncedClients };
  }

  /**
   * Replace the active MAIN with another trusted server. Client Reality keys
   * and the AUX credentials are reused, so existing client links remain valid
   * whenever they already point at a public domain. The old MAIN is retired.
   */
  async replaceMainServer(newMainId: string, runHardening = true): Promise<{ main: MainDeployState; stage3: Stage3DeployState }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    await this.assertNoParallelMains('Замена основного MAIN');
    const oldMain = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    const newMain = this.requireServer(newMainId);
    if (newMain.id === oldMain.id) throw new Error('Выбранный сервер уже является текущим MAIN.');
    if (newMain.role !== 'main') throw new Error('Заменяющий сервер должен иметь роль MAIN.');
    if (!newMain.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key нового MAIN.');
    if (!aux.hostKeyFingerprint) throw new Error('SSH host key AUX не подтверждён.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище недоступно; ключи нельзя безопасно перенести.');
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const raw = await this.secrets.get(ref);
    if (!raw) throw new Error('Защищённый снапшот каскада не найден. Замена MAIN невозможна.');
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== oldMain.id || snapshot.auxServerId !== aux.id) {
      throw new Error('Снапшот не соответствует текущему составу каскада. Замена MAIN остановлена.');
    }

    this.store.addEvent('warning', 'Замена MAIN', `Начинаю замену ${oldMain.host} → ${newMain.host}. Клиентские ключи и AUX сохраняются.`);
    this.emit('replace-main-preflight', 'running', 'Проверяю новый MAIN и выполняю харденинг.');
    if (runHardening) {
      const hardening = await this.harden([newMain.id], false);
      if (!hardening.ok) {
        const reason = hardening.results.filter((item) => !item.ok).map((item) => item.message).join('; ');
        throw new Error(`Харденинг нового MAIN не пройден: ${reason || 'неизвестная ошибка'}`);
      }
    }
    this.emit('replace-main-firewall', 'running', 'Разрешаю новому MAIN доступ к AUX и переношу снапшот.');
    const newMainIp = await this.resolvePeerIp(newMain, aux);
    await this.ssh.execScript(aux.id, buildAuxAllowNewMainScript(newMainIp, cascade.settings.auxPort), 30000);
    await this.ssh.execScript(aux.id, buildAuxRemoveStaleMainScript(newMainIp, cascade.settings.auxPort), 20000);
    await this.ssh.execScript(aux.id, buildAuxFirewallVerificationScript(newMainIp, cascade.settings.auxPort), 15000);

    const migrated: DeploymentSecrets = {
      ...snapshot,
      mainServerId: newMain.id,
      panelUsername: `cv_${randomBytes(6).toString('hex')}`,
      panelPassword: randomBytes(24).toString('base64url'),
      panelWebBasePath: randomBytes(20).toString('hex'),
      mainStage: undefined,
      stage3: undefined,
      stage3Backup: undefined,
      deployInfo: undefined,
      mainXrayTemplateBackup: undefined,
      mainXrayTemplateBackupAt: undefined,
      panelPublic: undefined
    };
    await this.secrets.put(JSON.stringify(migrated), ref);
    this.store.saveCascade(newMain.id, aux.id, cascade.settings);
    this.store.setServerRole(oldMain.id, 'retired');
    this.store.updateServerStatus(oldMain.id, 'retired');
    this.store.updateServerStatus(newMain.id, 'provisioning');

    try {
      this.emit('replace-main-stage2', 'running', 'Устанавливаю 3x-ui и клиентский inbound на новом MAIN.');
      const main = await this.deployMainOnly();
      this.emit('replace-main-stage3', 'running', 'Активирую routing, клиентский порт и выполняю E2E.');
      const stage3 = await this.deployStage3();
      await this.saveCoverPoolOnMain();
      if (this.store.getSettings().serverSideCoverAuto) {
        try {
          await this.installCoverAutoAgent(this.store.getSettings().monitorIntervalSec);
        } catch (error) {
          this.store.addEvent('warning', 'Замена MAIN', `Каскад заменён, но серверный агент cover target не переустановлен: ${safeError(error)}`);
        }
      }
      this.store.addEvent('success', 'Замена MAIN', `Каскад переведён на ${newMain.host}. Клиентские ключи и AUX не изменены; старый MAIN помечен retired.`);
      return { main, stage3 };
    } catch (error) {
      this.store.addEvent('error', 'Замена MAIN', `Замена не завершена: ${safeError(error)}. Новый MAIN сохранён в каскаде, старый помечен retired. Повторите Stage 2/3 после проверки.`);
      throw error;
    }
  }

  /**
   * Read-only preflight of a candidate replacement AUX. It does not change
   * servers, the cascade or the secure snapshot. It checks accessibility,
   * preflight resources, SWAP, port availability, existing Xray version (no
   * downgrade), SNI, external IPv4, mutual peer IPs and MAIN → AUX network
   * reachability. When the candidate already listens with Xray on the AUX port,
   * TLS and a real Reality data-path check are executed as well; otherwise the
   * report warns that data flow is verified automatically after Stage 1 and
   * before MAIN is switched.
   */
  async precheckAuxReplacement(newAuxId: string): Promise<AuxPrecheckReport> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    await this.assertNoParallelMains('Замена AUX');
    const main = this.requireServer(cascade.mainServerId);
    const oldAux = this.requireServer(cascade.auxServerId);
    const newAux = this.requireServer(newAuxId);
    if (main.role !== 'main') throw new Error('В каскаде не найден активный MAIN.');
    if (oldAux.role !== 'aux') throw new Error('Текущий AUX каскада не имеет роль AUX.');
    if (newAux.id === oldAux.id) throw new Error('Выбранный сервер уже является текущим AUX.');
    if (!canBeAuxReplacement(newAux.role)) {
      throw new Error('Заменяющий сервер должен иметь роль AUX, «Резервный AUX» или «Выведен».');
    }

    const settings = cascade.settings;
    const checks: AuxPrecheckReport['checks'] = [];
    const addCheck = (key: string, label: string, ok: boolean | 'warning', value: string, detail?: string): void => {
      checks.push(detail ? { key, label, ok, value, detail } : { key, label, ok, value });
    };
    const buildReport = (dataPathChecked: boolean, egressIp?: string): AuxPrecheckReport => {
      const failed = checks.filter((check) => check.ok === false);
      const ok = failed.length === 0;
      const message = !ok
        ? `Новый AUX не прошёл проверку: ${failed.map((check) => `${check.label}: ${check.value}`).join('; ')}`
        : dataPathChecked
          ? 'Новый AUX доступен, готов и данные через него идут.'
          : 'Новый AUX доступен и готов к Stage 1; реальный проход данных будет проверен автоматически после Stage 1 и до переключения MAIN.';
      return {
        serverId: newAux.id,
        serverLabel: newAux.label,
        host: newAux.host,
        ok,
        checkedAt: Date.now(),
        checks,
        dataPathChecked,
        ...(egressIp ? { egressIp } : {}),
        message
      };
    };

    const accessProblems: string[] = [];
    if (!main.hostKeyFingerprint) accessProblems.push('SSH host key MAIN не подтверждён');
    if (!newAux.hostKeyFingerprint) accessProblems.push('SSH host key нового AUX не подтверждён');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) {
      accessProblems.push('защищённое постоянное хранилище недоступно');
    }
    addCheck(
      'access',
      'SSH host key и защищённое хранилище',
      accessProblems.length === 0,
      accessProblems.length === 0 ? 'подтверждены' : 'есть проблемы',
      accessProblems.length === 0 ? undefined : accessProblems.join('; ')
    );
    if (accessProblems.length) return buildReport(false);

    let snapshot: DeploymentSecrets | undefined;
    const snapshotProblems: string[] = [];
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    try {
      const raw = await this.secrets.get(ref);
      if (!raw) snapshotProblems.push('защищённый снапшот каскада не найден');
      else {
        let parsed: DeploymentSecrets | undefined;
        try { parsed = JSON.parse(raw) as DeploymentSecrets; }
        catch { snapshotProblems.push('снапшот повреждён'); }
        if (parsed) {
          if (parsed.schema !== 1 || parsed.cascadeId !== cascade.id || parsed.mainServerId !== main.id || parsed.auxServerId !== oldAux.id) {
            snapshotProblems.push('снапшот не соответствует текущему составу каскада');
          } else if (!parsed.mainStage || parsed.mainStage.status !== 'ready') {
            snapshotProblems.push('Stage 2 MAIN не завершён');
          } else if (!parsed.panelUsername || !parsed.panelPassword || !parsed.panelWebBasePath) {
            snapshotProblems.push('в снапшоте отсутствуют учётные данные панели MAIN');
          } else {
            snapshot = parsed;
          }
        }
      }
    } catch (error) {
      snapshotProblems.push(safeError(error));
    }
    addCheck(
      'snapshot',
      'Снапшот и готовность MAIN',
      snapshotProblems.length === 0,
      snapshotProblems.length === 0 ? 'Stage 2 MAIN завершён' : 'есть проблемы',
      snapshotProblems.length === 0 ? 'Ключи Reality, UUID и shortId AUX будут взяты из защищённого снапшота.' : snapshotProblems.join('; ')
    );

    let preflightReport: Awaited<ReturnType<SshService['preflight']>>;
    try {
      preflightReport = await this.ssh.preflight(newAux.id);
    } catch (error) {
      addCheck('preflight', 'SSH и Preflight', false, 'недоступен', safeError(error));
      return buildReport(false);
    }

    const osOk = preflightReport.osId === 'ubuntu' && preflightReport.osVersion === '24.04';
    const archOk = ['amd64', 'arm64', 'x86_64', 'aarch64'].includes(preflightReport.arch ?? '');
    const resourceAssessment = assessVpsResources({
      cpuCount: preflightReport.cpuCount ?? 0,
      memoryMiB: preflightReport.memoryMb ?? 0,
      diskDeviceGb: preflightReport.diskDeviceGb ?? 0,
      rootFilesystemGiB: preflightReport.diskFsTotalGib ?? 0,
      role: 'aux',
      swapMiB: preflightReport.swapMb ?? 0
    });
    const blockingChecks = preflightReport.checks.filter((check) => check.ok === false);
    const lowMemoryRoleException = !preflightReport.ok && newAux.role !== 'aux' &&
      blockingChecks.length === 1 && blockingChecks[0]?.key === 'resources' &&
      resourceAssessment.ok && osOk && archOk;
    if (osOk && archOk && (preflightReport.ok || lowMemoryRoleException)) {
      addCheck(
        'preflight',
        'SSH и Preflight',
        lowMemoryRoleException || resourceAssessment.warning ? 'warning' : true,
        `Ubuntu 24.04 · ${preflightReport.arch} · ${preflightReport.cpuCount ?? 0} vCPU · ${preflightReport.memoryMb ?? 0} MiB RAM`,
        lowMemoryRoleException
          ? 'Сервер подходит для профиля Low-Memory AUX (от 512 MiB RAM при активном SWAP ≥ 512 MiB) после назначения роли AUX.'
          : undefined
      );
    } else {
      const failedDetails = blockingChecks.map((check) => `${check.label}: ${check.value}`).join('; ');
      addCheck(
        'preflight',
        'SSH и Preflight',
        false,
        !osOk
          ? `требуется Ubuntu 24.04 LTS (сейчас ${preflightReport.osName ?? preflightReport.osId} ${preflightReport.osVersion ?? ''})`
          : !archOk
            ? `неподдерживаемая архитектура ${preflightReport.arch ?? 'unknown'}`
            : failedDetails || 'Preflight не пройден',
        'Stage 1 остановится до изменений сервера.'
      );
      return buildReport(false);
    }

    addCheck(
      'resources',
      'Ресурсы для AUX',
      resourceAssessment.ok ? (resourceAssessment.warning ? 'warning' : true) : false,
      `${preflightReport.cpuCount ?? 0} vCPU · ${preflightReport.memoryMb ?? 0} MiB RAM · диск ${preflightReport.diskTotalGb ?? 0} GB · свободно ${preflightReport.diskFreeGb ?? 0} GiB`,
      resourceAssessment.lowMemoryAuxAccepted
        ? 'Профиль Low-Memory AUX: допускается при активном SWAP не менее 512 MiB.'
        : undefined
    );

    const memoryMb = preflightReport.memoryMb ?? 0;
    const swapMb = preflightReport.swapMb ?? 0;
    if (memoryMb < 900 && swapMb < 512) {
      addCheck('swap', 'SWAP', false, `${swapMb} MiB`, 'Low-Memory AUX (менее 900 MiB RAM) требует минимум 512 MiB активного SWAP. Stage 1 остановится до изменений.');
    } else if (swapMb < 512) {
      addCheck('swap', 'SWAP', 'warning', `${swapMb} MiB`, 'SWAP рекомендуется; при необходимости Stage 1 создаст его во время харденинга.');
    } else {
      addCheck('swap', 'SWAP', true, `${swapMb} MiB`);
    }

    let auxListening = Boolean(preflightReport.listeningPorts?.includes(String(settings.auxPort)));
    let portBlocked = false;
    try {
      await this.assertPortAvailable(newAux.id, preflightReport, settings.auxPort, 'порт Xray AUX', ['xray']);
      addCheck(
        'port',
        `Порт AUX ${settings.auxPort}/tcp`,
        true,
        auxListening ? 'слушается xray' : 'свободен'
      );
    } catch (error) {
      portBlocked = true;
      auxListening = false;
      addCheck('port', `Порт AUX ${settings.auxPort}/tcp`, false, 'занят', safeError(error));
    }

    try {
      const installedVersion = await this.readInstalledAuxXrayVersion(newAux);
      if (!installedVersion) {
        addCheck('xray-version', 'Версия Xray', true, 'не установлен', `Stage 1 установит закреплённую версию ${XRAY_VERSION}.`);
      } else if (compareVersions(installedVersion, XRAY_VERSION) > 0) {
        addCheck(
          'xray-version',
          'Версия Xray',
          false,
          installedVersion,
          `Установлена более новая версия, чем закреплённая ${XRAY_VERSION}; автоматическое понижение запрещено.`
        );
      } else {
        addCheck(
          'xray-version',
          'Версия Xray',
          true,
          installedVersion,
          compareVersions(installedVersion, XRAY_VERSION) === 0
            ? 'Соответствует закреплённой версии.'
            : `При Stage 1 будет обновлена до ${XRAY_VERSION}.`
        );
      }
    } catch (error) {
      addCheck('xray-version', 'Версия Xray', false, 'не определена', safeError(error));
    }

    try {
      const { stdout, stderr } = await this.ssh.execScript(newAux.id, buildSniProbeScript(settings.auxSni), 45000);
      const probe = parseSniProbeOutput({
        serverId: newAux.id,
        serverLabel: `AUX · ${newAux.label}`,
        sni: settings.auxSni,
        output: `${stdout}\n${stderr}`
      });
      if (probe.ok) {
        addCheck(
          'aux-sni',
          `SNI ${settings.auxSni}`,
          true,
          `TLS ${probe.tlsVersion} · ${probe.alpn}`,
          probe.certificateSubject ?? undefined
        );
      } else {
        addCheck('aux-sni', `SNI ${settings.auxSni}`, false, 'не пройден', probe.message);
      }
    } catch (error) {
      addCheck('aux-sni', `SNI ${settings.auxSni}`, false, 'ошибка проверки', safeError(error));
    }

    let auxEgressIp: string | undefined;
    try {
      const result = await this.ssh.exec(newAux.id, 'curl -4 -fsS --max-time 20 https://api.ipify.org', 25000);
      const ip = result.stdout.trim();
      if (isIpv4Address(ip)) {
        auxEgressIp = ip;
        addCheck('public-ip', 'Внешний IPv4 AUX', true, ip);
      } else {
        addCheck(
          'public-ip',
          'Внешний IPv4 AUX',
          false,
          'не определён',
          `сервис вернул некорректный IPv4: ${ip.slice(0, 120) || 'пусто'}`
        );
      }
    } catch (error) {
      addCheck('public-ip', 'Внешний IPv4 AUX', false, 'не определён', safeError(error));
    }

    try {
      const [mainIpAsSeenByAux, auxIpAsSeenByMain] = await Promise.all([
        this.resolvePeerIp(main, newAux),
        this.resolvePeerIp(newAux, main)
      ]);
      if (isIP(mainIpAsSeenByAux) && isIP(auxIpAsSeenByMain)) {
        addCheck(
          'peer-ip',
          'Взаимные IP MAIN ↔ AUX',
          true,
          `MAIN ${mainIpAsSeenByAux} · AUX ${auxIpAsSeenByMain}`
        );
      } else {
        addCheck(
          'peer-ip',
          'Взаимные IP MAIN ↔ AUX',
          false,
          'не определены',
          'Не удалось получить достоверные IP-адреса обоих узлов.'
        );
      }
    } catch (error) {
      addCheck('peer-ip', 'Взаимные IP MAIN ↔ AUX', false, 'не определены', safeError(error));
    }

    const probePort = auxListening ? settings.auxPort : newAux.sshPort;
    try {
      const network = await this.probeMainToAuxNetwork(main, newAux, probePort);
      if (network.tcp) {
        addCheck(
          'main-to-aux-network',
          `Сеть MAIN → AUX (${probePort}/tcp)`,
          true,
          'TCP доступен',
          network.icmp ? 'ICMP также доступен.' : 'ICMP не ответил, но TCP-соединение установлено.'
        );
      } else if (network.icmp) {
        addCheck(
          'main-to-aux-network',
          `Сеть MAIN → AUX (${probePort}/tcp)`,
          'warning',
          'ICMP доступен, TCP нет',
          auxListening
            ? 'С MAIN не удалось подключиться к порту AUX; проверка данных ниже покажет фактическую доступность.'
            : 'Порт SSH с MAIN недоступен по TCP; после Stage 1 firewall AUX будет настроен заново, но проверьте сеть между VPS.'
        );
      } else {
        addCheck(
          'main-to-aux-network',
          `Сеть MAIN → AUX (${probePort}/tcp)`,
          false,
          'недоступен',
          'С MAIN не проходят ни TCP, ни ICMP к новому AUX. Данные к нему не пойдут.'
        );
      }
    } catch (error) {
      addCheck('main-to-aux-network', `Сеть MAIN → AUX (${probePort}/tcp)`, false, 'ошибка проверки', safeError(error));
    }

    let dataPathChecked = false;
    if (auxListening) {
      try {
        await this.verifyMainToAux(main, newAux, settings.auxPort, settings.auxSni);
        addCheck('aux-tls', `TLS MAIN → AUX (${settings.auxSni})`, true, 'TLS 1.3 + h2 подтверждены');
      } catch (error) {
        addCheck('aux-tls', `TLS MAIN → AUX (${settings.auxSni})`, false, 'не пройдена', safeError(error));
      }
      if (!snapshot) {
        addCheck(
          'aux-data-path',
          'Реальный проход данных MAIN → AUX',
          false,
          'невозможна',
          'Нет корректного защищённого снапшота с ключами AUX для проверки Reality-подключения.'
        );
      } else if (!auxEgressIp) {
        addCheck(
          'aux-data-path',
          'Реальный проход данных MAIN → AUX',
          false,
          'невозможна',
          'Не удалось определить внешний IPv4 нового AUX для сравнения.'
        );
      } else {
        try {
          await this.verifyAuxDirectDataPath(main, newAux, settings, snapshot, {
            expectedEgressIp: auxEgressIp,
            verifyTls: false
          });
          dataPathChecked = true;
          addCheck(
            'aux-data-path',
            'Реальный проход данных MAIN → AUX',
            true,
            `данные идут · IP ${auxEgressIp}`,
            'Временный Reality-клиент на MAIN подключился к новому AUX с ключами из снапшота и получил внешний IP нового AUX.'
          );
        } catch (error) {
          addCheck('aux-data-path', 'Реальный проход данных MAIN → AUX', false, 'данные не идут', safeError(error));
        }
      }
    } else if (portBlocked) {
      addCheck(
        'aux-data-path',
        'Реальный проход данных MAIN → AUX',
        'warning',
        'не проверялась',
        'Порт AUX занят другим процессом; реальный проход данных будет проверен после устранения конфликта и Stage 1.'
      );
    } else {
      addCheck(
        'aux-data-path',
        'Реальный проход данных MAIN → AUX',
        'warning',
        'будет проверен после Stage 1',
        'На новом AUX сейчас нет слушающего Xray на порту AUX. После Stage 1 приложение автоматически проверит реальный проход данных до переключения outbound MAIN и при ошибке оставит каскад на старом AUX.'
      );
    }

    return buildReport(dataPathChecked, auxEgressIp);
  }

  /**
   * Replace the active AUX with another trusted server. The MAIN client
   * inbound, client Reality keys and client links are preserved. Existing AUX
   * Reality credentials are reused, the new AUX is prepared through Stage 1,
   * then real data flow MAIN → new AUX is verified before switching the
   * transactional aux outbound on MAIN. Stage 3 verifies the full path.
   */
  async replaceAuxServer(newAuxId: string): Promise<{ aux: AuxDeployState; stage3: Stage3DeployState }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    await this.assertNoParallelMains('Замена AUX');
    if (this.auxReplaceInFlight.has(cascade.id)) {
      throw new Error('Замена AUX уже выполняется для этого каскада.');
    }
    if (cascade.status === 'deploying') {
      throw new Error('Каскад уже выполняет развёртывание; замена AUX отложена до завершения текущей операции.');
    }
    this.auxReplaceInFlight.add(cascade.id);
    try {
      return await this.replaceAuxServerUnlocked(newAuxId);
    } finally {
      this.auxReplaceInFlight.delete(cascade.id);
    }
  }

  private async replaceAuxServerUnlocked(newAuxId: string): Promise<{ aux: AuxDeployState; stage3: Stage3DeployState }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    const main = this.requireServer(cascade.mainServerId);
    const oldAux = this.requireServer(cascade.auxServerId);
    const newAux = this.requireServer(newAuxId);
    if (main.role !== 'main') throw new Error('В каскаде не найден активный MAIN.');
    if (oldAux.role !== 'aux') throw new Error('Текущий AUX каскада не имеет роль AUX.');
    if (newAux.id === oldAux.id) throw new Error('Выбранный сервер уже является текущим AUX.');
    if (!canBeAuxReplacement(newAux.role)) {
      throw new Error('Заменяющий сервер должен иметь роль AUX, «Резервный AUX» или «Выведен».');
    }
    if (!main.hostKeyFingerprint) throw new Error('SSH host key MAIN не подтверждён.');
    if (!newAux.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key нового AUX.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) {
      throw new Error('Защищённое постоянное хранилище недоступно; ключи нельзя безопасно перенести.');
    }
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const raw = await this.secrets.get(ref);
    if (!raw) throw new Error('Защищённый снапшот каскада не найден. Замена AUX невозможна.');
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== main.id || snapshot.auxServerId !== oldAux.id) {
      throw new Error('Снапшот не соответствует текущему составу каскада. Замена AUX остановлена.');
    }
    if (!snapshot.mainStage || snapshot.mainStage.status !== 'ready') {
      throw new Error('Быстрая замена AUX доступна после завершённого Stage 2 MAIN: нужна панель 3x-ui для переключения outbound AUX.');
    }
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) {
      throw new Error('В снапшоте отсутствуют учётные данные панели MAIN. Замена AUX остановлена.');
    }

    const settings = cascade.settings;
    const previousCascadeStatus = cascade.status;
    const previousSnapshot = structuredClone(snapshot);
    const previousAuxState = { role: oldAux.role, status: oldAux.status, lastError: oldAux.lastError };
    const newAuxOriginalRole = newAux.role;
    const updateDeployInfoAux = (target: DeploymentSecrets): void => {
      if (!target.deployInfo) return;
      target.deployInfo = {
        ...target.deployInfo,
        auxHost: newAux.host,
        auxPort: settings.auxPort
      };
    };

    const restoreOldAuxSelection = async (newStatus: ServerRecord['status'], newError?: string): Promise<void> => {
      await this.secrets.put(JSON.stringify(previousSnapshot), ref).catch(() => undefined);
      this.store.saveCascade(main.id, oldAux.id, settings);
      this.store.updateCascadeStatus(cascade.id, previousCascadeStatus);
      this.store.setServerRole(oldAux.id, previousAuxState.role);
      this.store.updateServerStatus(oldAux.id, previousAuxState.status, previousAuxState.lastError);
      this.store.setServerRole(newAux.id, newAuxOriginalRole);
      this.store.updateServerStatus(newAux.id, newStatus, newError);
    };

    this.store.addEvent('warning', 'Замена AUX', `Начинаю замену ${oldAux.host} → ${newAux.host}. Клиентские ключи и MAIN сохраняются.`);
    this.emit('replace-aux-preflight', 'running', 'Проверяю и готовлю новый AUX через Stage 1.');

    const migrated: DeploymentSecrets = {
      ...snapshot,
      auxServerId: newAux.id,
      auxStage: undefined
    };
    await this.secrets.put(JSON.stringify(migrated), ref);
    this.store.saveCascade(main.id, newAux.id, settings);
    this.store.updateCascadeStatus(cascade.id, 'deploying');
    this.store.setServerRole(oldAux.id, 'retired');
    this.store.updateServerStatus(oldAux.id, 'retired');
    this.store.setServerRole(newAux.id, 'aux');
    this.store.updateServerStatus(newAux.id, 'provisioning');

    let auxState: AuxDeployState;
    try {
      auxState = await this.deployAuxOnly();
    } catch (error) {
      await restoreOldAuxSelection('degraded', safeError(error));
      this.store.addEvent('error', 'Замена AUX', `Новый AUX ${newAux.host} не подготовлен. Каскад оставлен на старом AUX (${oldAux.host}): ${safeError(error)}`);
      throw new Error(`Замена AUX не завершена: новый AUX не подготовлен, каскад оставлен на старом AUX (${oldAux.host}). Причина: ${safeError(error)}`);
    }

    const preparedRaw = await this.secrets.get(ref);
    if (!preparedRaw) {
      await restoreOldAuxSelection('degraded', 'снапшот не найден после Stage 1');
      throw new Error('Снапшот каскада пропал после подготовки нового AUX; каскад возвращён на старый AUX.');
    }
    let preparedSnapshot: DeploymentSecrets;
    try { preparedSnapshot = JSON.parse(preparedRaw) as DeploymentSecrets; }
    catch {
      await restoreOldAuxSelection('degraded', 'снапшот повреждён после Stage 1');
      throw new Error('Снапшот каскада повреждён после подготовки нового AUX; каскад возвращён на старый AUX.');
    }
    if (preparedSnapshot.schema !== 1 || preparedSnapshot.cascadeId !== cascade.id || preparedSnapshot.mainServerId !== main.id || preparedSnapshot.auxServerId !== newAux.id) {
      await restoreOldAuxSelection('degraded', 'снапшот не совпал после Stage 1');
      throw new Error('Снапшот каскада не совпал после подготовки нового AUX; каскад возвращён на старый AUX.');
    }

    try {
      this.emit('replace-aux-data-path', 'running', `Проверяю реальный проход данных MAIN → новый AUX ${newAux.host} до переключения MAIN.`);
      await this.verifyAuxDirectDataPath(main, newAux, settings, preparedSnapshot);
    } catch (error) {
      await restoreOldAuxSelection('degraded', safeError(error));
      this.store.addEvent('error', 'Замена AUX', `Новый AUX ${newAux.host} не прошёл проверку данных до переключения MAIN. Каскад оставлен на старом AUX (${oldAux.host}): ${safeError(error)}`);
      throw new Error(`Замена AUX не завершена: новый AUX не прошёл проверку данных MAIN → AUX, каскад оставлен на старом AUX (${oldAux.host}). Причина: ${safeError(error)}`);
    }

    let agentPaused = false;
    try {
      try {
        this.emit('replace-aux-main', 'running', `Переключаю outbound aux на MAIN: ${oldAux.host} → ${newAux.host}.`);
        await this.acquireCoverAutoPause(main.id);
        agentPaused = true;
        const panelPort = preparedSnapshot.mainStage?.panelPort ?? preparedSnapshot.deployInfo?.panelPort ?? settings.panelPort;
        await this.applyMainAuxOutboundHost(main, oldAux, newAux, panelPort, preparedSnapshot, settings);
      } catch (error) {
        const rollbackConfirmed = !(error instanceof MainOutboundSwitchError) || error.rollbackConfirmed;
        if (!rollbackConfirmed) {
          updateDeployInfoAux(preparedSnapshot);
          await this.secrets.put(JSON.stringify(preparedSnapshot), ref).catch(() => undefined);
          this.store.updateCascadeStatus(cascade.id, 'incomplete');
          this.store.updateServerStatus(newAux.id, 'degraded', safeError(error));
          this.store.addEvent('error', 'Замена AUX', `Не удалось подтвердить откат outbound aux на MAIN: ${safeError(error)}. Новый AUX (${newAux.host}) оставлен в каскаде; проверьте MAIN вручную.`);
          throw new Error(`Не удалось переключить MAIN на новый AUX и не подтверждён автоматический откат шаблона MAIN: ${safeError(error)}. Новый AUX оставлен в каскаде; проверьте MAIN вручную.`);
        }
        await restoreOldAuxSelection('degraded', safeError(error));
        this.store.addEvent('error', 'Замена AUX', `MAIN не переключён на новый AUX ${newAux.host}. Каскад оставлен на старом AUX (${oldAux.host}): ${safeError(error)}`);
        throw new Error(`Замена AUX не завершена: MAIN не переключён, каскад оставлен на старом AUX (${oldAux.host}). Причина: ${safeError(error)}`);
      }

      updateDeployInfoAux(preparedSnapshot);
      await this.secrets.put(JSON.stringify(preparedSnapshot), ref);

      let stage3: Stage3DeployState;
      try {
        this.emit('replace-aux-stage3', 'running', 'Проверяю MAIN → новый AUX и сквозное подключение.');
        stage3 = await this.deployStage3();
      } catch (error) {
        const message = safeError(error);
        this.store.updateCascadeStatus(cascade.id, 'incomplete');
        this.store.updateServerStatus(newAux.id, 'degraded', message);
        this.store.addEvent('error', 'Замена AUX', `AUX в каскаде заменён на ${newAux.host}, но Stage 3 не завершён: ${message}`);
        throw new Error(`AUX заменён на ${newAux.host}, но Stage 3 не завершён: ${message}. Повторите Stage 3 после проверки нового AUX.`);
      }
      this.store.updateCascadeStatus(cascade.id, 'ready');

      const poolRefreshed = await this.refreshCoverPoolAfterAuxChange(newAux.id).catch(() => false);
      if (!poolRefreshed) await this.saveCoverPoolOnMain().catch(() => undefined);
      if (this.store.getSettings().serverSideCoverAuto) {
        try {
          await this.installCoverAutoAgent(this.store.getSettings().monitorIntervalSec);
        } catch (error) {
          this.store.addEvent('warning', 'Замена AUX', `Каскад переведён на новый AUX, но серверный агент cover target не переустановлен: ${safeError(error)}`);
        }
      }
      if (oldAux.hostKeyFingerprint) {
        let cleanupError = '';
        try {
          const cleanup = await this.ssh.execScript(
            oldAux.id,
            buildCoverAutoAuxCleanupScript(cascade.id),
            30000,
            { allowNonZeroExit: true }
          );
          if (!cleanup.stdout.includes('CASCADE_AUX_AGENT_CLEANED=1')) {
            cleanupError = safeError(cleanup.stderr || cleanup.stdout || 'нет ответа');
          }
        } catch (error) {
          cleanupError = safeError(error);
        }
        if (cleanupError) {
          this.store.addEvent('warning', 'Замена AUX', `Старый AUX выведен из каскада, но очистка helper агента на нём не подтверждена: ${cleanupError}`);
        }
      }
      this.store.updateServerStatus(newAux.id, 'ready');
      this.store.addEvent('success', 'Замена AUX', `Каскад переведён на новый AUX ${newAux.host}. Клиентские ключи, UUID, shortId и ссылки не изменены; старый AUX (${oldAux.host}) помечен retired.`);
      return { aux: auxState, stage3 };
    } finally {
      if (agentPaused) await this.releaseCoverAutoPause(main.id);
    }
  }

  /** Stage 2: prepare MAIN without enabling the public client listener or final routing. */
  async deployMainOnly(): Promise<MainDeployState> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');

    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    if (!main.hostKeyFingerprint || !aux.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key обоих серверов.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище ОС недоступно. Пароли панели и ключи Reality нельзя безопасно сохранить.');

    const snapshot = await this.getOrCreateSnapshot(cascade, main, aux);
    return this.deployMainOnlyWithContext({
      cascade,
      main,
      aux,
      ref: `${DEPLOY_SECRET_PREFIX}${cascade.id}`,
      snapshot,
      primary: true,
    });
  }

  private async deployMainOnlyWithContext(ctx: MainDeployContext): Promise<MainDeployState> {
    const { cascade, main, aux, ref, snapshot, primary } = ctx;
    if ((main.role !== 'main' && main.role !== 'main-parallel') || aux.role !== 'aux') {
      throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    }
    if (!main.hostKeyFingerprint || !aux.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key обоих серверов.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище ОС недоступно. Пароли панели и ключи Reality нельзя безопасно сохранить.');
    const auxStage = snapshot.auxStage;
    if (!auxStage || auxStage.status !== 'ready' || auxStage.host !== aux.host ||
        auxStage.port !== cascade.settings.auxPort || auxStage.sni !== cascade.settings.auxSni) {
      throw new Error('Stage 1 AUX не подтверждён для текущих адреса, порта и SNI. Повторно выполните Stage 1 — AUX.');
    }

    const clientPort = cascade.settings.clientPort;
    const configuredPanelPort = cascade.settings.panelPort;
    let panelPort = configuredPanelPort;
    if (!Number.isInteger(panelPort) || panelPort < 20000 || panelPort > 60000 || panelPort === clientPort) {
      do {
        panelPort = 20000 + crypto.randomInt(0, 40001);
      } while (panelPort === clientPort);
    }
    const settings = { ...cascade.settings, panelPort };
    if (primary && panelPort !== configuredPanelPort) this.store.saveCascade(main.id, aux.id, settings);

    const startedAt = Date.now();
    const state: MainDeployState = {
      status: 'running',
      version: XUI_VERSION,
      host: main.host,
      panelPort,
      clientPort,
      startedAt,
      message: primary ? 'Выполняется Stage 2 — подготовка MAIN.' : 'Выполняется Stage 2 — подготовка параллельного MAIN.'
    };
    snapshot.mainStage = state;
    await this.secrets.put(JSON.stringify(snapshot), ref);
    this.store.updateServerStatus(main.id, 'provisioning');
    this.emit('main-preflight', 'running', 'Проверяю MAIN и повторно проверяю готовность AUX.');
    let currentStage = 'Preflight';

    try {
      const [mainReport, auxReport] = await Promise.all([
        this.ssh.preflight(main.id),
        this.ssh.preflight(aux.id)
      ]);
      this.assertPreflight(main, mainReport);
      this.assertPreflight(aux, auxReport);
      currentStage = 'проверка SNI клиента на MAIN';
      this.emit('main-client-sni', 'running', `Проверяю SNI ${settings.clientSni} с MAIN до установки панели и изменения конфигурации.`);
      const clientSniProbe = await this.probeSni(main.id, settings.clientSni);
      if (!clientSniProbe.ok) throwError(clientSniProbe.message);
      this.emit('main-client-sni', 'success', clientSniProbe.message);
      currentStage = 'проверка готовности AUX';
      await this.verifyAux(aux, settings.auxPort);

      currentStage = 'определение IP и проверка firewall AUX';
      const mainIpAsSeenByAux = await this.resolvePeerIp(main, aux);
      const auxIpAsSeenByMain = await this.resolvePeerIp(aux, main);
      if (!isIP(mainIpAsSeenByAux) || !isIP(auxIpAsSeenByMain)) {
        throwError('Не удалось достоверно определить публичные IP обоих узлов. Stage 2 остановлен до изменений MAIN.');
      }
      const allowedMainIps = await this.resolveAuxAllowedMainIps(aux, mainIpAsSeenByAux, main);
      await this.verifyAuxFirewall(aux, allowedMainIps, settings.auxPort);

      currentStage = 'проверка занятости портов MAIN';
      await this.assertPortAvailable(main.id, mainReport, panelPort, 'Порт панели 3x-ui', ['x-ui']);
      await this.assertPortAvailable(main.id, mainReport, clientPort, 'Клиентский порт MAIN', []);
      await this.assertMainStagePortsClosed(main, clientPort, panelPort);

      currentStage = 'харденинг MAIN';
      this.emit('main-hardening', 'running', 'Применяю Hardening MAIN без открытия клиентского порта.');
      const hardeningOutput = await this.ssh.applyScriptAndVerify(
        main.id,
        buildHardeningScript(auxIpAsSeenByMain, 'main', clientPort, false),
        900000
      );
      if (!hardeningOutput.includes('CASCADE_HARDENING_OK')) throwError('Hardening MAIN не подтвердил завершение.');
      await this.rebootIfRequired(main);

      currentStage = 'установка 3x-ui';
      this.emit('main-install', 'running', `Устанавливаю 3x-ui ${XUI_VERSION} на MAIN с loopback-only панелью.`);
      await this.installMain(main, panelPort, snapshot);

      currentStage = 'настройка 3x-ui и Xray';
      let subscriptionPort = 0;
      const expectedAux = {
        host: aux.host,
        port: settings.auxPort,
        uuid: snapshot.auxUuid,
        publicKey: snapshot.auxPublicKey,
        shortId: snapshot.auxShortId,
        sni: settings.auxSni
      };

      this.emit('main-api', 'running', 'Подключаюсь к 3x-ui только через локальный SSH-туннель.');
      await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();

        const availableVersions = await api.getAvailableXrayVersions();
        if (!availableVersions.includes(XRAY_VERSION)) {
          throw new Error(`Закреплённая версия Xray ${XRAY_VERSION} отсутствует в списке 3x-ui ${XUI_VERSION}. Установка остановлена без выбора latest.`);
        }

        const installedVersion = await this.readPanelXrayVersion(main);
        if (installedVersion && compareVersions(installedVersion, XRAY_VERSION) > 0) {
          throw new Error(`На MAIN уже установлена более новая версия Xray ${installedVersion}. Автоматическое понижение запрещено.`);
        }

        this.emit('main-xray', 'running', `Устанавливаю Xray ${XRAY_VERSION} через API 3x-ui.`);
        await api.installXray(XRAY_VERSION);
        await this.waitForPanelXray(main, XRAY_VERSION);

        const initialTemplate = await api.getXrayTemplate();
        if (!snapshot.mainXrayTemplateBackup) {
          snapshot.mainXrayTemplateBackup = structuredClone(initialTemplate.template);
          snapshot.mainXrayTemplateBackupAt = Date.now();
          await this.secrets.put(JSON.stringify(snapshot), ref);
        }

        let inbounds = await api.listInbounds();
        const managedInbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        const portConflict = inbounds.find((item) => Number(item.port) === clientPort && item.remark !== 'Cascade VPN Manager');
        if (portConflict) {
          throw new Error(`Порт ${clientPort} уже занят другим inbound 3x-ui (${portConflict.remark || `ID ${portConflict.id ?? '?'}`}). Существующий inbound не изменён.`);
        }

        const expectedInbound = {
          port: clientPort,
          uuid: snapshot.clientUuid,
          privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId,
          sni: settings.clientSni,
          targetHost: settings.clientCoverTarget ?? settings.clientSni,
          enabled: false
        };

        if (managedInbound) {
          assertManagedInboundCompatible(managedInbound as Record<string, unknown>, expectedInbound);
        } else {
          this.emit('main-inbound', 'running', 'Создаю клиентский inbound MAIN в выключенном состоянии.');
          await api.addInbound(buildClientInbound({
            port: clientPort,
            uuid: snapshot.clientUuid,
            privateKey: snapshot.clientPrivateKey,
            publicKey: snapshot.clientPublicKey,
            shortId: snapshot.clientShortId,
            sni: settings.clientSni,
            targetHost: settings.clientCoverTarget ?? settings.clientSni,
            publicHost: main.publicHost,
            enabled: false
          }));
        }

        inbounds = await api.listInbounds();
        const savedInbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        if (!savedInbound) throw new Error('3x-ui не вернула созданный клиентский inbound.');
        assertManagedInboundCompatible(savedInbound as Record<string, unknown>, expectedInbound);

        const currentTemplate = await api.getXrayTemplate();
        const templateBeforeUpdate = structuredClone(currentTemplate.template);
        const stage2Template = mergeMainAuxOutbound(currentTemplate.template, buildAuxOutbound(expectedAux));
        verifyMainAuxOutbound(stage2Template, expectedAux);

        this.emit('main-outbound', 'running', 'Добавляю AUX outbound без изменения routing и DNS.');
        try {
          await api.updateXrayTemplate(stage2Template, currentTemplate.outboundTestUrl);
          await api.restartXray();
          const assembled = await api.getAssembledConfig();
          verifyMainAuxOutbound(assembled, expectedAux);
        } catch (applyError) {
          try {
            await api.updateXrayTemplate(templateBeforeUpdate, currentTemplate.outboundTestUrl);
            await api.restartXray();
          } catch (rollbackError) {
            throw new Error(`Не удалось применить AUX outbound (${safeError(applyError)}); восстановление предыдущего Xray template тоже не подтверждено (${safeError(rollbackError)}).`);
          }
          throw applyError;
        }

        await api.disableSubscriptionServer();
        const panelSettings = await api.getPanelSettings();
        if (panelSettings.subEnable !== false) throw new Error('Не удалось отключить сервер подписок 3x-ui.');
        subscriptionPort = Number(panelSettings.subPort ?? 0);
      });

      currentStage = 'перезапуск 3x-ui';
      this.emit('main-panel-restart', 'running', 'Перезапускаю 3x-ui и проверяю сохранение настроек после перезапуска.');
      await this.ssh.exec(main.id, 'systemctl restart x-ui && systemctl is-active --quiet x-ui', 45000);
      await this.ssh.exec(
        main.id,
        `for i in $(seq 1 30); do code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:${panelPort}/${snapshot.panelWebBasePath}/ || true); [[ "$code" == 200 || "$code" == 302 ]] && exit 0; sleep 1; done; echo '3x-ui HTTP endpoint did not recover after restart' >&2; exit 1`,
        40000
      );
      await this.waitForPanelXray(main, XRAY_VERSION);

      await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();
        const panelSettings = await api.getPanelSettings();
        if (panelSettings.subEnable !== false) throw new Error('Сервер подписок 3x-ui снова включён после перезапуска.');
        subscriptionPort = Number(panelSettings.subPort ?? subscriptionPort);

        const inbounds = await api.listInbounds();
        const savedInbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        if (!savedInbound) throw new Error('Клиентский inbound MAIN отсутствует после перезапуска 3x-ui.');
        assertManagedInboundCompatible(savedInbound as Record<string, unknown>, {
          port: clientPort,
          uuid: snapshot.clientUuid,
          privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId,
          sni: settings.clientSni,
          targetHost: settings.clientCoverTarget ?? settings.clientSni,
          enabled: false
        });

        const assembled = await api.getAssembledConfig();
        verifyMainAuxOutbound(assembled, expectedAux);
      });

      currentStage = 'проверка приватности панели MAIN';
      await this.verifyMainPanelPrivate(main, panelPort, subscriptionPort);
      currentStage = 'проверка изоляции портов MAIN';
      await this.verifyMainStageIsolation(main, clientPort, panelPort);

      const ready: MainDeployState = {
        ...state,
        status: 'ready',
        finishedAt: Date.now(),
        message: `MAIN подготовлен: 3x-ui ${XUI_VERSION}, Xray ${XRAY_VERSION}. Панель доступна только через SSH-туннель; клиентский inbound выключен, клиентский порт закрыт до Stage 3.`
      };
      snapshot.mainStage = ready;
      await this.secrets.put(JSON.stringify(snapshot), ref);
      // A parallel MAIN becomes active only after Stage 3 opens its client
      // listener and passes E2E; until then it stays in provisioning.
      this.store.updateServerStatus(main.id, primary ? 'ready' : 'provisioning');
      if (primary) this.store.updateCascadeStatus(cascade.id, 'incomplete');
      this.store.addEvent('success', primary ? 'Этап 2 завершён: MAIN' : `Этап 2 завершён: параллельный MAIN ${main.label}`, ready.message);
      this.emit('main-complete', 'success', ready.message);
      return ready;
    } catch (error) {
      const message = `Шаг «${currentStage}»: ${safeError(error)}`;
      snapshot.mainStage = { ...state, status: 'incomplete', finishedAt: Date.now(), message };
      await this.secrets.put(JSON.stringify(snapshot), ref).catch(() => undefined);
      this.store.updateServerStatus(main.id, 'degraded', message);
      if (primary) this.store.updateCascadeStatus(cascade.id, 'incomplete');
      this.store.addEvent('error', 'Этап MAIN не завершён', message);
      this.emit('main-failed', 'error', message);
      throw new Error(`Этап MAIN не завершён. Ключи и резервная копия Xray template сохранены; повторный запуск продолжит с теми же данными. Причина: ${message}`);
    }
  }

  async inspect(): Promise<DeployInspection> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада не соответствуют MAIN/AUX.');
    const [mainReport, auxReport] = await Promise.all([this.ssh.preflight(main.id), this.ssh.preflight(aux.id)]);
    return {
      main: mainReport,
      aux: auxReport,
      existing: { mainXui: mainReport.xuiInstalled === true, auxXray: auxReport.xrayInstalled === true }
    };
  }
  async fullDeploy(): Promise<DeployResult> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (main.role !== 'main' || aux.role !== 'aux') throw new Error('Роли серверов каскада изменились. MAIN и AUX должны иметь соответствующие роли.');
    if (!main.hostKeyFingerprint || !aux.hostKeyFingerprint) throw new Error('Сначала получите и подтвердите SSH host key обоих серверов.');
    if (!(await this.secrets.isPersistentEncryptionAvailable())) throw new Error('Защищённое постоянное хранилище ОС недоступно. Полный деплой остановлен: ключи Reality и пароли панели нельзя безопасно сохранить.');

    const snapshot = await this.getOrCreateSnapshot(cascade, main, aux);
    this.store.updateCascadeStatus(cascade.id, 'deploying');
    this.emit('preflight', 'running', 'Проверяю оба VPS перед изменениями.');
    try {
      const [mainPreflight, auxPreflight] = await Promise.all([this.ssh.preflight(main.id), this.ssh.preflight(aux.id)]);
      this.assertPreflight(main, mainPreflight);
      this.assertPreflight(aux, auxPreflight);

      const selectedPanelPort = cascade.settings.panelPort >= 20000 && cascade.settings.panelPort <= 60000
        ? cascade.settings.panelPort : 20000 + crypto.randomInt(0, 40001);
      const cascadeSettings = { ...cascade.settings, panelPort: selectedPanelPort };
      if (selectedPanelPort !== cascade.settings.panelPort) {
        this.store.saveCascade(main.id, aux.id, cascadeSettings);
      }
      await this.assertPortAvailable(main.id, mainPreflight, selectedPanelPort, 'порт панели', ['x-ui']);
      await this.assertPortAvailable(main.id, mainPreflight, cascadeSettings.clientPort, 'клиентский порт MAIN', ['xray', 'x-ui']);
      await this.assertPortAvailable(aux.id, auxPreflight, cascadeSettings.auxPort, 'порт AUX', ['xray']);

      const mainIpForAux = await this.resolvePeerIp(main, aux);
      this.emit('hardening', 'running', 'Применяю обязательный харденинг сначала на AUX, затем на MAIN.');
      const hardened = await this.harden([main.id, aux.id], true);
      if (!hardened.ok) throwError(`Харденинг не завершён: ${hardened.results.find((r) => !r.ok)?.message ?? 'неизвестная ошибка'}`);
      await this.rebootIfRequired(aux);
      await this.rebootIfRequired(main);

      this.emit('aux-install', 'running', `Устанавливаю официальный Xray ${XRAY_VERSION} на AUX.`);
      await this.installAux(aux, cascadeSettings.auxPort, cascadeSettings.auxSni, snapshot);

      this.emit('aux-verify', 'running', 'Проверяю конфигурацию Xray, systemd и порт AUX.');
      await this.verifyAux(aux, cascadeSettings.auxPort);

      this.emit('main-install', 'running', `Устанавливаю 3x-ui ${XUI_VERSION} на MAIN в неинтерактивном режиме.`);
      await this.installMain(main, selectedPanelPort, snapshot);

      this.emit('panel-api', 'running', 'Открываю API 3x-ui только через SSH-туннель на MAIN.');
      let assembled: Record<string, unknown> | undefined;
      let subscriptionPort = 0;
      await this.ssh.withLocalForward(main.id, selectedPanelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();
        // The 3x-ui-managed Xray binary is versioned independently from the OS package.
        // Refuse to call the install endpoint unless this pinned version is advertised
        // by the exact panel version installed on the MAIN host.
        const availableXrayVersions = await api.getAvailableXrayVersions();
        if (!availableXrayVersions.includes(XRAY_VERSION)) {
          throw new Error(`Закреплённая версия Xray ${XRAY_VERSION} отсутствует в списке версий, опубликованном 3x-ui ${XUI_VERSION}. Доступны: ${availableXrayVersions.slice(0, 12).join(', ') || 'список пуст'}. Установка остановлена без выбора latest.`);
        }
        const currentPanelXray = await this.readPanelXrayVersion(main);
        if (currentPanelXray && compareVersions(currentPanelXray, XRAY_VERSION) > 0) {
          throw new Error(`На MAIN уже установлена более новая версия Xray ${currentPanelXray}. Закреплённая версия ${XRAY_VERSION}; автоматическое понижение запрещено.`);
        }
        await api.installXray(XRAY_VERSION);
        await this.waitForPanelXray(main, XRAY_VERSION);
        const templateResponse = await api.getXrayTemplate();
        // Keep the original panel-owned template in encrypted local storage before mutation.
        // This remains the rollback point on every resume after a partial deployment.
        if (!snapshot.mainXrayTemplateBackup) {
          snapshot.mainXrayTemplateBackup = structuredClone(templateResponse.template);
          snapshot.mainXrayTemplateBackupAt = Date.now();
          await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
        }
        const inbounds = await api.listInbounds();
        const clientInbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        const portConflict = inbounds.find((item) => Number(item.port) === cascadeSettings.clientPort && item.remark !== 'Cascade VPN Manager');
        if (portConflict) throw new Error(`Порт ${cascadeSettings.clientPort} уже занят другим inbound 3x-ui (${portConflict.remark || `ID ${portConflict.id ?? '?'}`}). Существующий inbound не изменён.`);
        if (!clientInbound) {
          await api.addInbound(buildClientInbound({
            port: cascadeSettings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
            publicKey: snapshot.clientPublicKey,
            shortId: snapshot.clientShortId, sni: cascadeSettings.clientSni,
            targetHost: cascadeSettings.clientCoverTarget ?? cascadeSettings.clientSni,
            publicHost: main.publicHost
          }));
        } else {
          assertManagedInboundCompatible(clientInbound, {
            port: cascadeSettings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
            shortId: snapshot.clientShortId, sni: cascadeSettings.clientSni,
            targetHost: cascadeSettings.clientCoverTarget ?? cascadeSettings.clientSni
          });
        }
        // Re-read after addInbound: panel-managed inbound data must not be lost
        // when the routing template is updated.
        const currentTemplateResponse = await api.getXrayTemplate();
        const merged = mergeMainTemplate(currentTemplateResponse.template, buildAuxOutbound({
          host: aux.host, port: cascadeSettings.auxPort, uuid: snapshot.auxUuid,
          publicKey: snapshot.auxPublicKey, shortId: snapshot.auxShortId, sni: cascadeSettings.auxSni
        }), cascadeSettings);
        assertMainTemplateReady(merged, cascadeSettings.clientPort);
        try {
          await api.updateXrayTemplate(merged, currentTemplateResponse.outboundTestUrl);
          await api.restartXray();
          assembled = await api.getAssembledConfig();
          verifyAssembledMainConfig(assembled, {
            clientPort: cascadeSettings.clientPort, clientUuid: snapshot.clientUuid,
            clientShortId: snapshot.clientShortId, clientSni: cascadeSettings.clientSni,
            clientTargetHost: cascadeSettings.clientCoverTarget ?? cascadeSettings.clientSni,
            auxHost: aux.host, auxPort: cascadeSettings.auxPort, auxUuid: snapshot.auxUuid,
            auxPublicKey: snapshot.auxPublicKey, auxShortId: snapshot.auxShortId, auxSni: cascadeSettings.auxSni
          });
        } catch (applyError) {
          // Best-effort rollback of the previous panel template. Do not conceal the original failure.
          try {
            if (snapshot.mainXrayTemplateBackup) {
              await api.updateXrayTemplate(snapshot.mainXrayTemplateBackup, templateResponse.outboundTestUrl);
              await api.restartXray();
            }
          } catch (rollbackError) {
            throw new Error(`Применение Xray-шаблона MAIN завершилось ошибкой (${safeError(applyError)}); автоматический откат шаблона тоже не подтверждён (${safeError(rollbackError)}).`);
          }
          throw applyError;
        }
        // The panel subscription service is enabled by default in 3x-ui. Disable it explicitly.
        await api.disableSubscriptionServer();
      });
      // Setting changes take effect after the panel service is restarted. Do this over SSH,
      // then create a fresh tunnel and re-read both settings and the active Xray config.
      this.emit('panel-restart', 'running', 'Перезапускаю 3x-ui, чтобы гарантированно отключить сервер подписок.');
      await this.ssh.exec(main.id, 'systemctl restart x-ui && systemctl is-active --quiet x-ui', 45000);
      await this.ssh.exec(main.id, `for i in $(seq 1 30); do code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:${selectedPanelPort}/${snapshot.panelWebBasePath}/ || true); [[ \"$code\" == 200 || \"$code\" == 302 ]] && exit 0; sleep 1; done; echo '3x-ui HTTP endpoint did not recover after restart' >&2; exit 1`, 40000);
      await this.ssh.withLocalForward(main.id, selectedPanelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();
        const panelSettings = await api.getPanelSettings();
        if (panelSettings.subEnable !== false) throw new Error('Сервер подписок 3x-ui остался включённым. Деплой остановлен, порт подписок не открывается в firewall.');
        subscriptionPort = Number(panelSettings.subPort ?? 0);
        assembled = await api.getAssembledConfig();
      });
      if (!assembled) throwError('Не удалось получить активную конфигурацию Xray MAIN после применения шаблона.');
      verifyAssembledMainConfig(assembled, {
        clientPort: cascadeSettings.clientPort, clientUuid: snapshot.clientUuid,
        clientShortId: snapshot.clientShortId, clientSni: cascadeSettings.clientSni,
        clientTargetHost: cascadeSettings.clientCoverTarget ?? cascadeSettings.clientSni,
        auxHost: aux.host, auxPort: cascadeSettings.auxPort, auxUuid: snapshot.auxUuid,
        auxPublicKey: snapshot.auxPublicKey, auxShortId: snapshot.auxShortId, auxSni: cascadeSettings.auxSni
      });

      this.emit('network-verify', 'running', 'Проверяю сетевой доступ MAIN → AUX TLS cover-handshake.');
      await this.verifyMainToAux(main, aux, cascadeSettings.auxPort, cascadeSettings.auxSni);
      await this.verifyMainPanelPrivate(main, selectedPanelPort, subscriptionPort);
      await this.verifyFirewall(main, aux, cascadeSettings.clientPort, cascadeSettings.auxPort, selectedPanelPort, mainIpForAux);

      const clientLink = buildVlessShareLink({
        uuid: snapshot.clientUuid, host: clientHost(main), port: cascadeSettings.clientPort,
        publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
        sni: cascadeSettings.clientSni, remark: 'first'
      });
      const clientQr = await QRCode.toDataURL(clientLink, { errorCorrectionLevel: 'M', margin: 1, width: 360 });
      const info: DeployInfo = {
        status: 'ready', clientLink, clientQr, clientUuid: snapshot.clientUuid,
        mainHost: clientHost(main), clientPort: cascadeSettings.clientPort,
        auxHost: aux.host, auxPort: cascadeSettings.auxPort,
        panelPort: selectedPanelPort, panelBasePath: snapshot.panelWebBasePath,
        panelUsername: snapshot.panelUsername, panelPassword: snapshot.panelPassword,
        deployedAt: Date.now(),
        note: 'Проверены preflight, харденинг, Xray AUX, 3x-ui API, активный routing-шаблон MAIN, MAIN → AUX TLS cover handshake и закрытый снаружи порт панели. Полная клиентская E2E-проверка внешнего IP и российской геомаршрутизации ещё не выполнялась.'
      };
      await this.secrets.put(JSON.stringify({ ...snapshot, deployInfo: info }), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
      this.store.updateCascadeStatus(cascade.id, 'ready');
      this.store.updateServerStatus(main.id, 'ready');
      this.store.updateServerStatus(aux.id, 'ready');
      this.store.addEvent('success', 'Каскад развёрнут', 'Xray AUX, 3x-ui MAIN, outbound и routing успешно настроены и прошли проверки.');
      this.emit('complete', 'success', 'Каскад настроен. Все обязательные проверки пройдены; полная клиентская E2E-проверка IP остаётся отдельным этапом.');
      return { ok: true, info };
    } catch (error) {
      const message = safeError(error);
      this.store.updateCascadeStatus(cascade.id, 'incomplete');
      this.store.updateServerStatus(main.id, 'degraded', message);
      this.store.updateServerStatus(aux.id, 'degraded', message);
      this.store.addEvent('error', 'Деплой каскада не завершён', message);
      this.emit('failed', 'error', message);
      throw new Error(`Деплой не завершён. Уже выполненные шаги сохранены, повторный запуск продолжит настройку: ${message}`);
    }
  }

  /** Resolve the encrypted snapshot and secret ref for the primary or a parallel MAIN. */
  private async getMainSnapshotContext(
    cascade: CascadeRecord,
    main: ServerRecord
  ): Promise<{ ref: string; snapshot: DeploymentSecrets }> {
    const ref = main.id === cascade.mainServerId
      ? `${DEPLOY_SECRET_PREFIX}${cascade.id}`
      : parallelMainSecretRef(cascade.id, main.id);
    const raw = await this.secrets.get(ref);
    if (!raw) {
      throw new Error(main.id === cascade.mainServerId
        ? 'Защищённый снапшот каскада не найден. Сначала завершите Stage 3.'
        : 'Снапшот параллельного MAIN не найден. Сначала подключите параллельный MAIN.');
    }
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== main.id || snapshot.auxServerId !== cascade.auxServerId) {
      throw new Error('Снапшот каскада не соответствует текущим серверам.');
    }
    return { ref, snapshot };
  }

  /** Open an authenticated 3x-ui API session through the SSH tunnel. */
  private async withMainPanelApi<T>(
    fn: (api: PanelApiClient, snapshot: DeploymentSecrets, main: ServerRecord) => Promise<T>,
    mainId?: string
  ): Promise<T> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = mainId ? this.requireServer(mainId) : this.requireServer(cascade.mainServerId);
    if (main.role !== 'main' && main.role !== 'main-parallel') throw new Error('Управление клиентами доступно только на MAIN.');
    if (!main.hostKeyFingerprint) throw new Error(`Сначала подтвердите SSH host key MAIN (${main.label}).`);
    const { snapshot } = await this.getMainSnapshotContext(cascade, main);
    const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? (main.role === 'main' ? cascade.settings.panelPort : undefined);
    if (!Number.isInteger(panelPort) || Number(panelPort) < 20000 || Number(panelPort) > 60000) throw new Error('В снапшоте отсутствует корректный порт панели MAIN.');
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) throw new Error('В снапшоте отсутствуют учётные данные панели MAIN.');
    return this.ssh.withLocalForward(main.id, Number(panelPort), async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      return fn(api, snapshot, main);
    });
  }

  /** All active MAINs (primary first, then connected parallel MAINs). */
  private async activeMainPanelServers(): Promise<ServerRecord[]> {
    const cascade = this.store.getCascade();
    if (!cascade) return [];
    const primary = this.store.getServer(cascade.mainServerId);
    if (!primary || primary.role !== 'main') return [];
    return [primary, ...(await this.activeParallelMains(cascade)).filter((item) => item.id !== primary.id)];
  }

  private async ensureMainPanelsReachable(targets: ServerRecord[]): Promise<void> {
    for (const target of targets) {
      try {
        await this.withMainPanelApi(async () => undefined, target.id);
      } catch (error) {
        throw new Error(`Панель MAIN ${target.label} (${target.host}) недоступна: ${safeError(error)}`);
      }
    }
  }

  private async replicateClientsToParallelMain(primary: ServerRecord, parallel: ServerRecord): Promise<number> {
    const sourceRows = await this.withMainPanelApi(async (api) => api.listClients());
    const source = sourceRows
      .map((row) => this.toManagedClient(row))
      .filter((row) => row.email.trim() !== '');
    await this.withMainPanelApi(async (api) => {
      const inbounds = await api.listInbounds();
      const managed = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!managed || !Number.isInteger(Number(managed.id)) || Number(managed.id) < 1) {
        throw new Error('На параллельном MAIN не найден управляемый inbound.');
      }
      const inboundId = Number(managed.id);
      const targetRows = await api.listClients();
      const target = new Map(
        targetRows
          .map((row) => this.toManagedClient(row))
          .filter((row) => row.email.trim() !== '')
          .map((row) => [row.email.trim().toLowerCase(), row] as const)
      );
      const expectedEmails = new Set(source.map((row) => row.email.trim().toLowerCase()));

      for (const row of source) {
        const email = row.email.trim();
        const flow: 'xtls-rprx-vision' | '' = row.flow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '';
        const existing = target.get(email.toLowerCase());
        if (existing) {
          if (existing.uuid !== row.uuid) {
            throw new Error(`Клиент ${email} уже существует на параллельном MAIN с другим UUID. Автоматическая перезапись остановлена.`);
          }
          const patch: ManagedClientPatch = {};
          if (existing.flow !== flow) patch.flow = flow;
          if (existing.enable !== row.enable) patch.enable = row.enable;
          if (existing.expiryTime !== row.expiryTime) patch.expiryTime = row.expiryTime;
          if (existing.totalGB !== row.totalGB) patch.totalGB = row.totalGB;
          if (Object.keys(patch).length) await api.updateClient(email, patch, inboundId);
        } else {
          await api.addClient(email, row.uuid, inboundId, flow);
          const patch: ManagedClientPatch = {};
          if (!row.enable) patch.enable = false;
          if (row.expiryTime) patch.expiryTime = row.expiryTime;
          if (row.totalGB) patch.totalGB = row.totalGB;
          if (Object.keys(patch).length) await api.updateClient(email, patch, inboundId);
        }
      }
      for (const row of targetRows) {
        const email = this.toManagedClient(row).email.trim();
        if (email && !expectedEmails.has(email.toLowerCase())) {
          await api.deleteClient(email);
        }
      }
      const verified = await api.listClients();
      const verifiedByEmail = new Map(
        verified
          .map((row) => this.toManagedClient(row))
          .filter((row) => row.email.trim() !== '')
          .map((row) => [row.email.trim().toLowerCase(), row] as const)
      );
      for (const row of source) {
        const match = verifiedByEmail.get(row.email.trim().toLowerCase());
        if (!match || match.uuid !== row.uuid) {
          throw new Error(`Клиент ${row.email} не подтверждён на параллельном MAIN (${primary.label} → ${parallel.label}).`);
        }
      }
    }, parallel.id);
    return source.length;
  }

  private toManagedClient(row: {
    id?: number; email?: string; uuid?: string; enable?: boolean; flow?: string;
    inboundIds?: unknown; expiryTime?: number; totalGB?: number; up?: number; down?: number;
    traffic?: { up?: number; down?: number };
  }, online = false): ManagedClientSummary {
    const inboundIds = Array.isArray(row.inboundIds)
      ? row.inboundIds.map((value) => Number(value)).filter((value) => Number.isInteger(value) && value > 0)
      : [];
    return {
      id: Number.isInteger(row.id) ? Number(row.id) : 0,
      email: typeof row.email === 'string' ? row.email : '',
      uuid: typeof row.uuid === 'string' ? row.uuid : '',
      enable: row.enable === true,
      online,
      flow: typeof row.flow === 'string' ? row.flow : '',
      inboundIds,
      expiryTime: Number.isFinite(row.expiryTime) ? Number(row.expiryTime) : 0,
      totalGB: Number.isFinite(row.totalGB) ? Number(row.totalGB) : 0,
      up: Number.isFinite(row.traffic?.up) ? Number(row.traffic!.up) : (Number.isFinite(row.up) ? Number(row.up) : 0),
      down: Number.isFinite(row.traffic?.down) ? Number(row.traffic!.down) : (Number.isFinite(row.down) ? Number(row.down) : 0)
    };
  }

  async listPanelClients(): Promise<ManagedClientSummary[]> {
    const targets = await this.activeMainPanelServers();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    let lastError: unknown;
    const merged = new Map<string, ManagedClientSummary>();
    let successes = 0;
    for (const target of targets) {
      try {
        const rows = await this.withMainPanelApi(async (api) => {
          const list = await api.listClients();
          const online = await api.getOnlineClients().catch(() => [] as string[]);
          const onlineSet = new Set(online.map((email) => email.trim().toLowerCase()));
          return list.map((row) => this.toManagedClient(row, onlineSet.has(String(row.email ?? '').trim().toLowerCase())));
        }, target.id);
        successes += 1;
        for (const row of rows) {
          if (!row.email.trim()) continue;
          const key = row.email.trim().toLowerCase();
          const existing = merged.get(key);
          if (existing) {
            existing.online = existing.online || row.online;
            existing.up += row.up;
            existing.down += row.down;
            existing.inboundIds = [...new Set([...existing.inboundIds, ...row.inboundIds])];
          } else {
            merged.set(key, { ...row });
          }
        }
      } catch (error) {
        lastError = error;
      }
    }
    if (!successes) throw lastError instanceof Error ? lastError : new Error('Не удалось прочитать клиентов ни с одного активного MAIN.');
    return [...merged.values()];
  }

  async getPanelClient(email: string): Promise<ManagedClientDetails> {
    const targets = await this.activeMainPanelServers();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    let lastError: unknown;
    for (const target of targets) {
      try {
        return await this.withMainPanelApi(async (api, snapshot, main) => {
          const details = await api.getClientByEmail(email);
          const online = await api.getOnlineClients().catch(() => [] as string[]);
          const record = details.client as Record<string, unknown>;
          const summary = this.toManagedClient({
            id: typeof record.id === 'number' ? record.id : undefined,
            email: typeof record.email === 'string' ? record.email : '',
            uuid: typeof record.uuid === 'string' ? record.uuid : '',
            enable: record.enable === true,
            flow: typeof record.flow === 'string' ? record.flow : '',
            inboundIds: details.inboundIds,
            expiryTime: typeof record.expiryTime === 'number' ? record.expiryTime : undefined,
            totalGB: typeof record.totalGB === 'number' ? record.totalGB : undefined
          }, online.some((item) => item.trim().toLowerCase() === email.trim().toLowerCase()));
          const cascade = this.store.getCascade();
          const sni = cascade?.settings.clientSni ?? '';
          const clientPort = snapshot.mainStage?.clientPort ?? cascade?.settings.clientPort ?? 443;
          const link = buildVlessShareLink({
            uuid: summary.uuid, host: clientHost(main), port: clientPort,
            publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
            sni, remark: summary.email
          });
          const endpoints = targets.map((server) => ({
            serverId: server.id,
            label: server.label,
            host: clientHost(server),
            sshHost: server.host,
            role: server.role === 'main-parallel' ? 'main-parallel' as const : 'main' as const,
            port: clientPort,
            link: buildVlessShareLink({
              uuid: summary.uuid, host: clientHost(server), port: clientPort,
              publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
              sni, remark: summary.email
            })
          }));
          return { ...summary, publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
            sni, host: clientHost(main), clientPort, link, endpoints };
        }, target.id);
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError instanceof Error ? lastError : new Error('Не удалось прочитать клиента ни с одного активного MAIN.');
  }

  async getPanelClientStats(email: string): Promise<ManagedClientStats> {
    const targets = await this.activeMainPanelServers();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    let lastError: unknown;
    for (const target of targets) {
      try {
        return await this.getPanelClientStatsOn(email, target.id);
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError instanceof Error ? lastError : new Error('Не удалось прочитать статистику клиента ни с одного активного MAIN.');
  }

  private async getPanelClientStatsOn(email: string, mainId?: string): Promise<ManagedClientStats> {
    return this.withMainPanelApi(async (api) => {
      // A single SSH local forward is more reliable with sequential panel calls:
      // seven parallel keep-alive sockets occasionally race with ssh2 channel setup
      // and surface as an opaque "fetch failed" for the whole Promise.all.
      const details = await api.getClientByEmail(email);
      const traffic = await api.getClientTraffic(email).catch((): PanelClientTraffic => ({ up: details.traffic.up, down: details.traffic.down }));
      const online = await api.getOnlineClients().catch(() => [] as string[]);
      const lastOnlineMap = await api.getClientsLastOnline().catch(() => ({} as Record<string, number>));
      const ipResult = await this.readPanelClientIps(api, email);
      const devices = await api.getClientHwids(email).catch(() => []);
      const history = await api.getClientUsageHistory(email).catch(() => ({ windows: [], changes: [], lifetimeUp: 0, lifetimeDown: 0 }));
      const record = details.client as Record<string, unknown>;
      const up = details.traffic.up || traffic.up || 0;
      const down = details.traffic.down || traffic.down || 0;
      const events: ClientUsageEvent[] = [];
      for (const item of ipResult.ips) {
        const at = item.timestamp && item.timestamp > 0
          ? item.timestamp * 1000
          : (/^\d+$/.test(item.time ?? '') ? Number(item.time) * 1000 : Date.parse(item.time ?? ''));
        events.push({
          at: Number.isFinite(at) ? at : 0, kind: 'ip',
          title: `Подключение с IP ${item.ip}`,
          detail: item.node || 'MAIN'
        });
      }
      for (const window of history.windows ?? []) {
        events.push({
          at: window.at ?? 0,
          kind: window.reason === 'renew' ? 'renew' : 'reset',
          title: window.reason === 'renew' ? 'Автопродление сбросило счётчик' : 'Сброс счётчика трафика',
          detail: `↑ ${window.up ?? 0} Б · ↓ ${window.down ?? 0} Б`
        });
      }
      for (const change of history.changes ?? []) {
        events.push({
          at: change.at ?? 0, kind: 'change',
          title: `Изменение: ${change.field ?? 'поле'}`,
          detail: `${change.oldValue ?? '—'} → ${change.newValue ?? '—'} (${change.source ?? 'panel'})`
        });
      }
      const lastOnline = lastOnlineMap[email] ?? traffic.lastOnline ?? 0;
      if (lastOnline > 0) events.push({ at: lastOnline, kind: 'online', title: 'Последняя активность', detail: 'Клиент был онлайн' });
      events.sort((a, b) => b.at - a.at);
      const resetPeriod = traffic.reset ?? 0;
      const resetInfo = resetPeriod > 0
        ? `каждые ${resetPeriod} дн.${traffic.resetDay ? `, число ${traffic.resetDay}` : ''}${traffic.resetMax ? `, макс. ${traffic.resetMax}` : ''}`
        : 'не настроен';
      const onlineNow = online.some((item) => item.trim().toLowerCase() === email.trim().toLowerCase());
      const cascadeId = this.store.getCascade()?.id;
      const recordWarning = this.recordPanelClientIps(email, ipResult.ips);
      const sessions = cascadeId ? this.store.listClientIpSessions(cascadeId, email) : [];
      const currentIps = new Set(ipResult.ips.map((item) => item.ip ?? '').filter(Boolean));
      const newestByIp = new Map<string, number>();
      for (const session of sessions) newestByIp.set(session.ip, Math.max(newestByIp.get(session.ip) ?? 0, session.lastSeen));
      const ipsForUi: ManagedClientStats['ips'] = sessions.length
        ? sessions.map((session) => ({
            ip: session.ip,
            node: session.node,
            time: String(Math.floor(session.lastSeen / 1000)),
            firstSeen: session.firstSeen,
            lastSeen: session.lastSeen,
            online: onlineNow && currentIps.has(session.ip) && newestByIp.get(session.ip) === session.lastSeen
          }))
        : ipResult.ips.map((item) => ({ ip: item.ip ?? '', time: item.time ?? '', node: item.node ?? '' }));
      const ipLogWarning = ipResult.warning ?? recordWarning ?? (onlineNow && ipResult.ips.length === 0
        ? 'Клиент подключён, но 3x-ui пока не вернула его IP. Панель опрашивает подключения раз в 10 секунд — обновите статистику через минуту. Если IP так и не появился, проверьте, что установлена 3x-ui v3.12+ и Xray собран со statsUserOnline.'
        : undefined);
      return {
        email: typeof record.email === 'string' ? record.email : email,
        online: onlineNow,
        enable: record.enable === true,
        usedTraffic: details.usedTraffic || up + down,
        lifetimeUp: history.lifetimeUp ?? 0,
        lifetimeDown: history.lifetimeDown ?? 0,
        up, down,
        totalGB: typeof record.totalGB === 'number' ? record.totalGB : (traffic.total ?? 0),
        expiryTime: typeof record.expiryTime === 'number' ? record.expiryTime : (traffic.expiryTime ?? 0),
        lastOnline,
        lastSubFetch: traffic.lastSubFetch ?? 0,
        resetInfo,
        ips: ipsForUi,
        ipLogWarning,
        devices: devices.map((item) => ({
          id: item.id ?? 0, firstSeen: item.firstSeen ?? 0, lastSeen: item.lastSeen ?? 0,
          userAgent: item.userAgent ?? '', deviceOs: item.deviceOs ?? '',
          osVersion: item.osVersion ?? '', deviceModel: item.deviceModel ?? ''
        })),
        events
      };
    }, mainId);
  }

  /**
   * Prefer the grouped API because it returns numeric Unix timestamps, then
   * fall back to the per-client endpoint for this email. The grouped endpoint
   * may be missing on older panels, and the per-client one also carries the
   * node label shown in the UI.
   */
  private async readPanelClientIps(api: PanelApiClient, email: string): Promise<{ ips: PanelClientIpInfo[]; warning?: string }> {
    try {
      const grouped = await api.getClientIpsByGuid();
      const own = grouped[email];
      if (own && own.length > 0) return { ips: own };
      return { ips: await api.getClientIps(email) };
    } catch {
      try {
        return { ips: await api.getClientIps(email) };
      } catch (error) {
        return { ips: [], warning: `3x-ui не отдала IP-лог: ${safeError(error)}. Показана локальная история.` };
      }
    }
  }

  private recordPanelClientIps(email: string, ips: PanelClientIpInfo[]): string | undefined {
    if (!ips.length) return undefined;
    const cascadeId = this.store.getCascade()?.id;
    if (!cascadeId) return undefined;
    try {
      this.store.recordClientIpSamples(cascadeId, ips.map((item) => ({
        email,
        ip: item.ip ?? '',
        node: item.node ?? '',
        // The per-client endpoint formats time without a timezone; using it
        // directly would shift the history when the VPS and desktop differ.
        // The grouped endpoint's numeric Unix time is safe; otherwise record
        // the moment this app observed the IP.
        seenAt: item.timestamp ?? Date.now()
      })));
      return undefined;
    } catch (error) {
      return `Не удалось сохранить локальную историю IP: ${safeError(error)}.`;
    }
  }

  /**
   * Persist every client IP currently known to 3x-ui. 3x-ui keeps its own IP
   * records for only ~30 minutes; polling while the app is open is what turns
   * them into a durable connection history on this computer.
   */
  async syncClientIpLog(): Promise<{ observed: number; error?: string }> {
    if (this.ipLogSyncInFlight) return { observed: 0 };
    const cascade = this.store.getCascade();
    if (!cascade) return { observed: 0 };
    this.ipLogSyncInFlight = true;
    try {
      return await this.withMainPanelApi(async (api) => {
        const grouped: Record<string, PanelClientIpInfo[]> = {};
        try { Object.assign(grouped, await api.getClientIpsByGuid()); }
        catch {
          const clients = await api.listClients();
          for (const client of clients) {
            const clientEmail = typeof client.email === 'string' ? client.email.trim() : '';
            if (!clientEmail) continue;
            const ips = await api.getClientIps(clientEmail).catch(() => [] as PanelClientIpInfo[]);
            if (ips.length) grouped[clientEmail] = ips;
          }
        }
        let observed = 0;
        for (const [clientEmail, ips] of Object.entries(grouped)) {
          const samples = ips
            .filter((item) => normalizeClientIp(item.ip) !== '')
            .map((item) => ({
              email: clientEmail,
              ip: item.ip ?? '',
              node: item.node ?? '',
              seenAt: item.timestamp ?? Date.now()
            }));
          if (!samples.length) continue;
          observed += samples.length;
          this.store.recordClientIpSamples(cascade.id, samples);
        }
        return { observed };
      });
    } catch (error) {
      return { observed: 0, error: safeError(error) };
    } finally {
      this.ipLogSyncInFlight = false;
    }
  }

  async addPanelClient(email: string, flow: 'xtls-rprx-vision' | ''): Promise<ManagedClientDetails> {
    const uuid = randomUUID();
    const targets = [...(await this.activeMainPanelServers())].reverse();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    await this.ensureMainPanelsReachable(targets);
    const completed: ServerRecord[] = [];
    try {
      for (const target of targets) {
        await this.withMainPanelApi(async (api) => {
          const inbounds = await api.listInbounds();
          const managed = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
          if (!managed || !Number.isInteger(Number(managed.id)) || Number(managed.id) < 1) {
            throw new Error(`Не найден управляемый inbound MAIN (${target.label}).`);
          }
          await api.addClient(email, uuid, Number(managed.id), flow);
        }, target.id);
        completed.push(target);
      }
    } catch (error) {
      for (const done of completed) {
        await this.withMainPanelApi(async (api) => api.deleteClient(email), done.id).catch(() => undefined);
      }
      throw new Error(`Не удалось добавить клиента на все активные MAIN: ${safeError(error)}`);
    }
    return this.getPanelClient(email);
  }

  async updatePanelClient(email: string, patch: ManagedClientPatch): Promise<void> {
    const targets = [...(await this.activeMainPanelServers())].reverse();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    await this.ensureMainPanelsReachable(targets);
    const changed: ServerRecord[] = [];
    try {
      for (const target of targets) {
        await this.withMainPanelApi(async (api) => api.updateClient(email, patch), target.id);
        changed.push(target);
      }
    } catch (error) {
      const done = changed.map((item) => `${item.label} (${item.host})`).join(', ');
      throw new Error(`Не удалось обновить клиента на всех активных MAIN: ${safeError(error)}${done ? `. Изменение уже применено: ${done}` : ''}`);
    }
  }

  async setPanelClientEnabled(email: string, enabled: boolean): Promise<void> {
    await this.updatePanelClient(email, { enable: enabled });
  }

  async deletePanelClient(email: string): Promise<void> {
    const targets = [...(await this.activeMainPanelServers())].reverse();
    if (!targets.length) throw new Error('В каскаде нет активного MAIN.');
    await this.ensureMainPanelsReachable(targets);
    for (const target of targets) {
      try {
        await this.withMainPanelApi(async (api) => api.deleteClient(email), target.id);
      } catch (error) {
        throw new Error(`Не удалось удалить клиента на MAIN ${target.label} (${target.host}): ${safeError(error)}`);
      }
    }
    const cascadeId = this.store.getCascade()?.id;
    if (cascadeId) this.store.removeClientIpSessions(cascadeId, email);
  }

  /**
   * Switch the already deployed MAIN panel from loopback-only to direct HTTPS
   * access. Deliberately self-signed: the panel is already protected by a
   * random base path, a strong password and fail2ban. The provider firewall
   * must still allow the panel port from the outside.
   */
  async exposeMainPanel(mainId?: string): Promise<PanelAccess> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = mainId ? this.requireServer(mainId) : this.requireServer(cascade.mainServerId);
    if (main.role !== 'main' && main.role !== 'main-parallel') throw new Error('Панель можно открыть только на сервере MAIN.');
    if (!main.hostKeyFingerprint) throw new Error(`Сначала подтвердите SSH host key MAIN (${main.label}).`);
    let ctx: { ref: string; snapshot: DeploymentSecrets };
    try {
      ctx = await this.getMainSnapshotContext(cascade, main);
    } catch (error) {
      throw new Error(`Защищённый снапшот MAIN (${main.label}) не найден или повреждён. Прямой доступ к панели не изменён: ${safeError(error)}`);
    }
    const { ref, snapshot } = ctx;
    const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
    if (!Number.isInteger(panelPort) || panelPort < 20000 || panelPort > 60000) {
      throw new Error('В снапшоте отсутствует корректный порт панели MAIN.');
    }
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) {
      throw new Error('В снапшоте отсутствуют учётные данные панели MAIN.');
    }
    const basePath = snapshot.panelWebBasePath.replace(/^\/+|\/+$/g, '');
    let certificate: 'letsencrypt-ip' | 'self-signed' = 'self-signed';
    try {
      const script = `set -Eeuo pipefail
CURRENT_STEP='check-x-ui'
panel_fail() { local rc="$1"; printf "CASCADE_PANEL_FAILED_STEP=%s\\nCASCADE_PANEL_EXIT_CODE=%s\\n" "$CURRENT_STEP" "$rc" >&2; exit "$rc"; }
trap 'panel_fail $?' ERR
systemctl is-active --quiet x-ui </dev/null || { echo '3x-ui is not active' >&2; panel_fail 11; }
cert_mode=self-signed
le_dir=/root/cert/ip
CURRENT_STEP='certificate'
if [[ -s "$le_dir/fullchain.pem" && -s "$le_dir/privkey.pem" ]]; then
  cert_mode=letsencrypt-ip
elif command -v ss >/dev/null 2>&1 && ss -ltnH | grep -Eq '(:|\\]):80[[:space:]]'; then
  echo 'Port 80 busy; IP certificate skipped' >&2
else
  ufw allow 80/tcp </dev/null >/dev/null 2>&1 || true
  if [[ ! -x ~/.acme.sh/acme.sh ]]; then
    curl -s --max-time 30 https://get.acme.sh </dev/null | sh >/dev/null 2>&1 || true
  fi
  if [[ -x ~/.acme.sh/acme.sh ]]; then
    CURRENT_STEP='acme-set-default-ca'
    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force </dev/null >/dev/null 2>&1 || true
    CURRENT_STEP='acme-issue'
    if timeout 90 ~/.acme.sh/acme.sh --issue -d ${shellQuote(main.host)} --standalone --server letsencrypt --certificate-profile shortlived --days 6 --httpport 80 --force </dev/null >/tmp/cascade-acme-ip.log 2>&1; then
      mkdir -p "$le_dir"
      CURRENT_STEP='acme-install-cert'
      if timeout 60 ~/.acme.sh/acme.sh --installcert --force -d ${shellQuote(main.host)} --key-file "$le_dir/privkey.pem" --fullchain-file "$le_dir/fullchain.pem" --reloadcmd 'systemctl restart x-ui </dev/null' </dev/null >/dev/null 2>&1; then
        ~/.acme.sh/acme.sh --upgrade --auto-upgrade </dev/null >/dev/null 2>&1 || true
        chmod 600 "$le_dir/privkey.pem"
        chmod 644 "$le_dir/fullchain.pem"
        [[ -s "$le_dir/fullchain.pem" && -s "$le_dir/privkey.pem" ]] && cert_mode=letsencrypt-ip
      fi
    fi
  fi
fi
CURRENT_STEP='configure-certificate'
cert_file="$le_dir/fullchain.pem"
key_file="$le_dir/privkey.pem"
if [[ "$cert_mode" != letsencrypt-ip ]]; then
  cert_file=/etc/x-ui/cascade-panel.crt
  key_file=/etc/x-ui/cascade-panel.key
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \\
    -subj ${shellQuote(`/CN=${main.host}`)} -keyout "$key_file" -out "$cert_file" </dev/null >/dev/null 2>&1
  chmod 600 "$key_file"
  chmod 644 "$cert_file"
fi
CURRENT_STEP='configure-panel'
/usr/local/x-ui/x-ui setting -listenIP 0.0.0.0 </dev/null >/dev/null
if ! /usr/local/x-ui/x-ui setting -webCert "$cert_file" -webCertKey "$key_file" </dev/null >/dev/null 2>&1; then
  /usr/local/x-ui/x-ui cert -webCert "$cert_file" -webCertKey "$key_file" </dev/null >/dev/null
fi
CURRENT_STEP='open-ufw'
ufw allow ${panelPort}/tcp </dev/null >/dev/null 2>&1 || true
CURRENT_STEP='restart-x-ui'
systemctl restart x-ui </dev/null
CURRENT_STEP='wait-listener'
for i in $(seq 1 30); do
  ss -ltnH | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' >/dev/null && break
  sleep 1
done
if ! ss -ltnH | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' >/dev/null; then
  set +o pipefail
  active_state=$(systemctl is-active x-ui 2>/dev/null || echo unknown)
  listen_state=$(ss -ltnH | grep -F ":${panelPort}" | head -n 3 | tr '\\n' ' ')
  listen_setting=$(/usr/local/x-ui/x-ui setting -getListen true </dev/null 2>/dev/null | grep -E 'listenIP|^0\\.0\\.0\\.0|^127\\.' | tail -n 1 || true)
  cert_setting=$(/usr/local/x-ui/x-ui setting -getCert true </dev/null 2>/dev/null | grep -E '^cert:|^key:' | tail -n 2 | tr '\\n' ' ' || true)
  journal_error=$(journalctl -u x-ui -n 15 --no-pager 2>/dev/null | grep -Ei 'error|fail|panic|listen|cert' | tail -n 3 | tr '\\n' ' ')
  echo "Panel not public: x-ui=$active_state listen=[$listen_state] setting=[$listen_setting] cert=[$cert_setting] journal=[$journal_error]" >&2
  panel_fail 12
fi
CURRENT_STEP='verify-https'
code=$(curl -ksS -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:${panelPort}/${basePath}/ </dev/null || true)
[[ "$code" == 200 || "$code" == 302 ]] || { echo "Panel HTTPS endpoint did not respond (HTTP \${code:-none})" >&2; panel_fail 13; }
echo "PANEL_PUBLIC_OK mode=$cert_mode"`;
      const certRun = await this.ssh.execScript(main.id, script, 180000, { allowNonZeroExit: true });
      const combined = `${certRun.stdout}\n${certRun.stderr}`;
      if (certRun.code !== 0 || !combined.includes('PANEL_PUBLIC_OK')) {
        const step = certRun.stderr.match(/^CASCADE_PANEL_FAILED_STEP=([^\r\n]+)$/m)?.[1] ?? '';
        const cleanErr = certRun.stderr
          .replace(/^CASCADE_PANEL_(?:FAILED_STEP|EXIT_CODE)=.*\r?\n?/gm, '')
          .trim();
        const cleanOut = certRun.stdout.replace(/^PANEL_PUBLIC_OK.*$/gm, '').trim();
        const detail = (cleanErr || cleanOut || 'нет вывода').replace(/\s+/g, ' ').slice(-400);
        throw new Error(`Шаг «${step || 'выполнение'}», код ${certRun.code === null || certRun.code === undefined ? 'неизвестен' : certRun.code}: ${detail}`);
      }
      certificate = /mode=letsencrypt-ip/.test(combined) ? 'letsencrypt-ip' : 'self-signed';
    } catch (error) {
      const message = `Не удалось открыть прямой доступ к панели MAIN: ${safeError(error)}`;
      this.store.addEvent('error', 'Панель 3x-ui: ошибка прямого доступа', message);
      this.emit('panel-public', 'error', message);
      throw new Error(message);
    }

    const displayHost = main.host.includes(':') && !main.host.startsWith('[') ? `[${main.host}]` : main.host;
    const url = `https://${displayHost}:${panelPort}/${basePath}/`;
    snapshot.panelPublic = { port: panelPort, exposedAt: Date.now() };
    if (snapshot.deployInfo) snapshot.deployInfo = { ...snapshot.deployInfo, publicPanelUrl: url, panelExposed: true, panelCertificate: certificate };
    await this.secrets.put(JSON.stringify(snapshot), ref);
    const certNote = certificate === 'letsencrypt-ip'
      ? "Используется доверенный IP-сертификат Let's Encrypt (auto-renew через acme.sh)."
      : 'Используется самоподписанный сертификат — браузер покажет предупреждение. Для доверенного сертификата откройте TCP 80 и повторите операцию.';
    const warning = `Панель 3x-ui (${main.label}, ${main.host}) открыта для прямого HTTPS-доступа: ${url}. ${certNote} Не забудьте открыть TCP ${panelPort} в firewall провайдера, иначе доступ извне не будет работать.`;
    this.store.addEvent(certificate === 'letsencrypt-ip' ? 'success' : 'warning', 'Панель 3x-ui открыта напрямую', warning);
    this.emit('panel-public', 'success', warning);
    return { url, panelPort, panelBasePath: basePath, username: snapshot.panelUsername, password: snapshot.panelPassword, certificate };
  }

  async getDeployInfo(): Promise<DeployInfo | null> {
    const cascade = this.store.getCascade();
    if (!cascade) return null;
    const raw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<DeploymentSecrets>;
      const info = parsed.deployInfo;
      if (!info) return null;
      const main = this.store.getServer(cascade.mainServerId);
      const host = main ? clientHost(main) : info.mainHost;
      if (host !== info.mainHost && parsed.clientUuid && parsed.clientPublicKey && parsed.clientShortId) {
        const clientLink = buildVlessShareLink({
          uuid: parsed.clientUuid, host, port: info.clientPort,
          publicKey: parsed.clientPublicKey, shortId: parsed.clientShortId,
          sni: cascade.settings.clientSni, remark: 'first'
        });
        const updated: DeployInfo = {
          ...info, mainHost: host, clientLink,
          clientQr: await QRCode.toDataURL(clientLink, { errorCorrectionLevel: 'M', margin: 1, width: 360 })
        };
        parsed.deployInfo = updated;
        await this.secrets.put(JSON.stringify(parsed), `${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
        return updated;
      }
      return info;
    } catch { return null; }
  }

  getHardeningPreview(): { ssh: string; fail2ban: string; sysctl: string; firewall: string } {
    return {
      ssh: 'PasswordAuthentication yes\nPermitRootLogin yes\nPubkeyAuthentication yes\nMaxAuthTries 3\nLoginGraceTime 30\nAllowTcpForwarding yes',
      fail2ban: '[sshd] enabled=true · backend=systemd · mode=normal · maxretry=3 · bantime=1h · progressive up to 1w',
      sysctl: 'Если SWAP отсутствует — создать persistent-файл 1 GiB; затем BBR + fq · tcp_syncookies=1 · ICMP redirects disabled · source routing disabled · ip_forward unchanged · swappiness=10',
      firewall: 'Сначала allow фактического SSH-порта. Клиентский порт MAIN остаётся закрытым до Stage 3; AUX принимает соединения только с IP MAIN. По умолчанию панель 3x-ui доступна только через loopback и SSH-туннель; прямой HTTPS-доступ включается отдельным действием после развёртывания.'
    };
  }

  private async getOrCreateSnapshot(cascade: CascadeRecord, main: ServerRecord, aux: ServerRecord): Promise<DeploymentSecrets> {
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const stored = await this.secrets.get(ref);
    if (stored) {
      try {
        const parsed = JSON.parse(stored) as DeploymentSecrets;
        if (parsed.schema === 1 && parsed.cascadeId === cascade.id && parsed.mainServerId === main.id && parsed.auxServerId === aux.id) return parsed;
      } catch { /* malformed snapshot is not silently reused */ }
      throw new Error('Найден защищённый снапшот другого состава каскада или повреждённый снапшот. Не меняю ключи автоматически: удалите/пересоздайте конфигурацию каскада после резервного копирования.');
    }
    const clientKeys = createRealityKeys();
    const auxKeys = createRealityKeys();
    const snapshot: DeploymentSecrets = {
      schema: 1, cascadeId: cascade.id, mainServerId: main.id, auxServerId: aux.id,
      clientUuid: randomUUID(), clientPrivateKey: clientKeys.privateKey, clientPublicKey: clientKeys.publicKey,
      clientShortId: randomBytes(8).toString('hex'),
      auxUuid: randomUUID(), auxPrivateKey: auxKeys.privateKey, auxPublicKey: auxKeys.publicKey,
      auxShortId: randomBytes(8).toString('hex'),
      panelUsername: `cv_${randomBytes(6).toString('hex')}`,
      panelPassword: randomBytes(24).toString('base64url'),
      panelWebBasePath: randomBytes(20).toString('hex'), createdAt: Date.now()
    };
    await this.secrets.put(JSON.stringify(snapshot), ref);
    return snapshot;
  }

  private async installAux(aux: ServerRecord, port: number, sni: string, snapshot: DeploymentSecrets): Promise<void> {
    // SNI was tested from AUX before any hardening or installation changes.
    // Run the backup as a checked script so failures here retain their remote output.
    const backupScript = `#!/usr/bin/env bash
set -Eeuo pipefail
CURRENT_STEP='check-existing-aux-config'
trap 'rc=$?; printf "CASCADE_FAILED_STEP=%s\\nCASCADE_EXIT_CODE=%s\\n" "$CURRENT_STEP" "$rc" >&2; exit "$rc"' ERR
if [ -f /usr/local/etc/xray/config.json ]; then
  CURRENT_STEP='create-aux-backup-directory'
  install -d -m 0700 /var/backups/cascade
  CURRENT_STEP='copy-existing-aux-config'
  backup_path="/var/backups/cascade/aux-config.$(date +%Y%m%d%H%M%S).json"
  cp -a /usr/local/etc/xray/config.json "$backup_path"
  echo "CASCADE_AUX_CONFIG_BACKUP=$backup_path"
else
  echo 'CASCADE_AUX_CONFIG_BACKUP=not-present'
fi
CURRENT_STEP='complete'
echo 'CASCADE_AUX_BACKUP_OK=1'
`;
    const backupResult = await this.ssh.execScript(aux.id, backupScript, 15000, { allowNonZeroExit: true });
    if (backupResult.code !== 0) {
      throw new Error(formatAuxScriptFailure('Не удалось создать резервную копию существующего конфига AUX.', backupResult));
    }
    const script = `#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
CURRENT_STEP='initialize'
trap 'rc=$?; printf "CASCADE_FAILED_STEP=%s\\nCASCADE_EXIT_CODE=%s\\n" "$CURRENT_STEP" "$rc" >&2; exit "$rc"' ERR

CURRENT_STEP='detect-installed-xray-version'
xray_bin="$(command -v xray || true)"
if [ -z "$xray_bin" ] && [ -x /usr/local/bin/xray ]; then xray_bin='/usr/local/bin/xray'; fi
current_version=''
if [ -n "$xray_bin" ]; then
  current_version="$("$xray_bin" version 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if ($i ~ /^v?[0-9]+\\.[0-9]+\\.[0-9]+$/) {gsub(/^v/, "", $i); print $i; exit}}' || true)"
fi
target_version=${shellQuote(XRAY_VERSION.replace(/^v/, ''))}
if [ -n "$current_version" ] && [ "$(printf '%s\\n%s\\n' "$current_version" "$target_version" | sort -V | tail -n1)" = "$current_version" ] && [ "$current_version" != "$target_version" ]; then
  echo "Installed Xray $current_version is newer than pinned $target_version; refusing an automatic downgrade." >&2
  echo 'CASCADE_FAILED_STEP=refuse-version-downgrade' >&2
  exit 44
fi

if [ "$current_version" != "$target_version" ]; then
  CURRENT_STEP='check-curl'
  if ! command -v curl >/dev/null 2>&1; then
    CURRENT_STEP='install-curl'
    apt-get update
    apt-get install -y curl ca-certificates
  fi

  CURRENT_STEP='download-official-installer'
  curl -fsSL ${shellQuote(XRAY_INSTALL_URL)} -o /tmp/cascade-xray-install.sh
  CURRENT_STEP='set-installer-permissions'
  chmod 700 /tmp/cascade-xray-install.sh

  CURRENT_STEP='run-official-xray-installer'
  bash /tmp/cascade-xray-install.sh install --version ${XRAY_VERSION}
else
  echo 'CASCADE_XRAY_INSTALL=skipped-already-at-target-version'
fi

CURRENT_STEP='verify-xray-binary'
xray_bin="$(command -v xray || true)"
if [ -z "$xray_bin" ] && [ -x /usr/local/bin/xray ]; then xray_bin='/usr/local/bin/xray'; fi
if [ -z "$xray_bin" ]; then echo 'Xray binary was not found after installation.' >&2; echo 'CASCADE_FAILED_STEP=verify-xray-binary' >&2; exit 45; fi
detected_version="$("$xray_bin" version 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if ($i ~ /^v?[0-9]+\\.[0-9]+\\.[0-9]+$/) {gsub(/^v/, "", $i); print $i; exit}}' || true)"
if [ "$detected_version" != "$target_version" ]; then
  echo "Expected Xray $target_version but detected '$detected_version'." >&2
  echo 'CASCADE_FAILED_STEP=verify-xray-version' >&2
  exit 46
fi

CURRENT_STEP='enable-xray-service'
systemctl enable xray >/dev/null
CURRENT_STEP='complete'
echo "CASCADE_XRAY_VERSION=$detected_version"
`;
    const installResult = await this.ssh.execScript(aux.id, script, 240000, { allowNonZeroExit: true });
    if (installResult.code !== 0) {
      throw new Error(formatAuxInstallFailure(installResult));
    }
    const config = serializeXrayConfig(buildAuxXrayConfig({ uuid: snapshot.auxUuid, port, sni, privateKey: snapshot.auxPrivateKey, shortId: snapshot.auxShortId }));
    // The JSON contains the REALITY private key. It is sent on SSH stdin via a
    // quoted heredoc rather than embedded as a base64 argument in a remote command.
    const configApplyResult = await this.ssh.execScript(
      aux.id,
      buildAuxConfigApplyScript(config, port),
      60000,
      { allowNonZeroExit: true }
    );
    if (configApplyResult.code !== 0) {
      throw new Error(formatAuxScriptFailure('Не удалось применить Reality-конфигурацию AUX.', configApplyResult));
    }
    if (!configApplyResult.stdout.includes('CASCADE_AUX_CONFIG_APPLY_OK=1')) {
      throw new Error(formatAuxScriptFailure('Применение Reality-конфигурации AUX не подтвердило успешное завершение.', configApplyResult));
    }
  }

  private async installMain(main: ServerRecord, panelPort: number, snapshot: DeploymentSecrets): Promise<void> {
    const probe = await this.ssh.exec(main.id, `if command -v x-ui >/dev/null 2>&1 || test -x /usr/local/x-ui/x-ui; then echo XUI_PRESENT=yes; else echo XUI_PRESENT=no; fi; if ss -ltnH | grep -E '[:.]${panelPort}[[:space:]]' >/dev/null; then echo PANEL_PORT_BUSY=yes; else echo PANEL_PORT_BUSY=no; fi`, 30000);
    const present = /XUI_PRESENT=yes/.test(probe.stdout);
    if (/PANEL_PORT_BUSY=yes/.test(probe.stdout) && !present) throw new Error(`Порт панели ${panelPort} занят неизвестным процессом на MAIN.`);
    const installScript = `#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive XUI_ENABLE_FAIL2BAN=false
install -d -m 0700 /var/backups/cascade
if [ -f /etc/x-ui/x-ui.db ]; then cp -a /etc/x-ui/x-ui.db "/var/backups/cascade/x-ui.db.$(date +%Y%m%d%H%M%S)"; fi
if [ -x /usr/local/x-ui/x-ui ]; then
  current_version=$(/usr/local/x-ui/x-ui -v 2>&1 | grep -Eo 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | sed 's/^v//' || true)
  if [ -z "$current_version" ]; then echo 'Installed x-ui binary does not report a parseable version; refusing automatic upgrade.' >&2; exit 46; fi
else
  current_version=''
fi
target_version=${shellQuote(XUI_VERSION.replace(/^v/, ''))}
if [ -n "$current_version" ] && [ "$(printf '%s\n%s\n' "$current_version" "$target_version" | sort -V | tail -n 1)" = "$current_version" ] && [ "$current_version" != "$target_version" ]; then
  echo "Installed 3x-ui $current_version is newer than pinned $target_version; refusing an automatic downgrade." >&2
  exit 45
fi
if [ "$current_version" != "$target_version" ]; then
  curl -fsSL ${shellQuote(XUI_INSTALL_URL)} -o /tmp/cascade-3x-ui-install.sh
  chmod 700 /tmp/cascade-3x-ui-install.sh
  XUI_NONINTERACTIVE=1 XUI_ENABLE_FAIL2BAN=false XUI_USERNAME=${shellQuote(snapshot.panelUsername)} XUI_PASSWORD=${shellQuote(snapshot.panelPassword)} XUI_PANEL_PORT=${panelPort} XUI_WEB_BASE_PATH=${shellQuote(snapshot.panelWebBasePath)} XUI_SSL_MODE=none bash /tmp/cascade-3x-ui-install.sh ${XUI_VERSION}
fi
# Persist the opt-out: 3x-ui's lifecycle hook reads this file before deciding
# whether to install its own host-wide IP-limit fail2ban jail.
if grep -q '^XUI_ENABLE_FAIL2BAN=' /etc/default/x-ui 2>/dev/null; then
  sed -i 's/^XUI_ENABLE_FAIL2BAN=.*/XUI_ENABLE_FAIL2BAN=false/' /etc/default/x-ui
else
  printf '\nXUI_ENABLE_FAIL2BAN=false\n' >> /etc/default/x-ui
fi
/usr/local/x-ui/x-ui setting -username ${shellQuote(snapshot.panelUsername)} -password ${shellQuote(snapshot.panelPassword)} -port ${panelPort} -webBasePath ${shellQuote(`/${snapshot.panelWebBasePath}/`)} -listenIP 127.0.0.1
install -d -m 0755 /etc/systemd/system/x-ui.service.d
cat > /etc/systemd/system/x-ui.service.d/20-cascade-loopback.conf <<'CASCADE_XUI_EOF'
[Service]
Environment=XUI_ENABLE_FAIL2BAN=false
CASCADE_XUI_EOF
systemctl daemon-reload
systemctl restart x-ui
systemctl enable x-ui
systemctl is-active --quiet x-ui
installed_version=$(/usr/local/x-ui/x-ui -v 2>&1 | grep -Eo 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | sed 's/^v//' || true)
if [ "$installed_version" != "$target_version" ]; then
  echo "Expected 3x-ui $target_version, got ${'${installed_version:-unparsed}'}" >&2
  exit 47
fi
for i in $(seq 1 30); do ss -ltnH | grep -E '127\\.0\\.0\\.1:${panelPort}[[:space:]]' >/dev/null && break; sleep 1; done
ss -ltnH | grep -E '127\\.0\\.0\\.1:${panelPort}[[:space:]]' >/dev/null || { echo '3x-ui panel is not listening on loopback'; exit 42; }
ufw --force delete allow ${panelPort}/tcp >/dev/null 2>&1 || true
`;
    await this.ssh.execScript(main.id, installScript, 420000);
  }

  private async readPanelXrayVersion(main: ServerRecord): Promise<string | null> {
    const script = `set -Eeuo pipefail
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo unsupported-arch; exit 3;; esac
bin="/usr/local/x-ui/bin/xray-linux-$arch"
if [ ! -x "$bin" ]; then echo PANEL_XRAY_VERSION=missing; exit 0; fi
output=$("$bin" version 2>&1 || true)
version=$(printf '%s\\n' "$output" | head -n 1 | grep -Eo 'v?[0-9]+\\.[0-9]+\\.[0-9]+' | head -n 1 | sed 's/^v//' || true)
if [ -z "$version" ]; then echo 'Could not parse current MAIN Xray version' >&2; exit 48; fi
printf 'PANEL_XRAY_VERSION=%s\\n' "$version"`;
    const { stdout } = await this.ssh.exec(main.id, script, 30000);
    const value = stdout.match(/^PANEL_XRAY_VERSION=([^\r\n]+)/m)?.[1];
    if (!value || value === 'missing') return null;
    return value;
  }

  private async waitForPanelXray(main: ServerRecord, expectedVersion: string): Promise<void> {
    const expected = expectedVersion.replace(/^v/, '');
    const script = `set -Eeuo pipefail
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo unsupported-arch; exit 3;; esac
bin="/usr/local/x-ui/bin/xray-linux-$arch"
target=${shellQuote(expected)}
for i in $(seq 1 60); do
  if [ -x "$bin" ]; then
    version_output=$("$bin" version 2>&1 || true)
    actual=$(printf '%s\n' "$version_output" | head -n 1 | grep -Eo 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | sed 's/^v//' || true)
    if [ "$actual" = "$target" ] && [ -s /usr/local/x-ui/bin/geoip.dat ] && [ -s /usr/local/x-ui/bin/geosite.dat ]; then
      printf 'PANEL_XRAY_VERSION=%s\n' "$actual"
      exit 0
    fi
  fi
  sleep 5
done
echo "Expected Xray $target with geodata; got ${'${actual:-missing}'}" >&2
exit 4`;
    await this.ssh.exec(main.id, script, 310000);
  }

  private async verifyMainClientListener(main: ServerRecord, port: number, waitMs = 15000): Promise<void> {
    const attempts = Math.max(1, Math.ceil(waitMs / 500));
    const { stdout } = await this.ssh.exec(main.id, `set -Eeuo pipefail
listener_ready=0
for attempt in $(seq 1 ${attempts}); do
  if ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then listener_ready=1; break; fi
  sleep 0.5
done
if [[ "$listener_ready" != 1 ]]; then
  active_state=$(systemctl is-active x-ui 2>/dev/null || echo unknown)
  listen_state=$(ss -H -ltn "sport = :${port}" 2>/dev/null | head -n 3 | tr '\\n' ' ')
  xray_bin=$(ls /usr/local/x-ui/bin/xray-linux-* 2>/dev/null | head -n 1)
  config_error=$([[ -n "$xray_bin" ]] && { "$xray_bin" run -test -config /usr/local/x-ui/bin/config.json 2>&1 || true; } | grep -Ei 'failed|error|invalid|cannot|not found' | tail -n 2 | cut -c1-180 | tr '\\n' ' ' || echo 'xray binary missing')
  journal_error=$(journalctl -u x-ui -n 25 --no-pager 2>/dev/null | grep -Ei 'error|fail|panic|config' | tail -n 3 | tr '\\n' ' ')
  echo "Listener :${port} not ready: x-ui=$active_state listen=[$listen_state] config=[$config_error] journal=[$journal_error]" >&2
  exit 79
fi
printf 'MAIN_CLIENT_LISTENER_OK=1\\n'`, waitMs + 10000);
    if (!stdout.includes('MAIN_CLIENT_LISTENER_OK=1')) throw new Error('Не удалось подтвердить слушающий клиентский порт MAIN.');
  }

  /**
   * The routing policy uses geosite:located-in-ru. Older geodata shipped by
   * 3x-ui does not contain that category and Xray refuses to start, so refresh
   * GeoIP Lite / GeoSite Standard from XTLS/Xray-rules-dat with checksum checks.
   */
  private async ensureMainGeodata(main: ServerRecord): Promise<void> {
    const script = `set -Eeuo pipefail
bin=/usr/local/x-ui/bin
if grep -aq 'located-in-ru' "$bin/geosite.dat" 2>/dev/null; then
  echo CASCADE_GEODATA_OK
  exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base='https://github.com/XTLS/Xray-rules-dat/releases/latest/download'
for asset in geoip-lite.dat.gz geosite.dat.gz; do
  curl -fL --retry 3 --max-time 90 "$base/$asset" -o "$tmp/$asset"
  curl -fL --retry 3 --max-time 30 "$base/$asset.sha256sum" -o "$tmp/$asset.sha256sum"
  expected=$(awk 'NR==1 {print $1}' "$tmp/$asset.sha256sum")
  actual=$(sha256sum "$tmp/$asset" | awk '{print $1}')
  [[ -n "$expected" && "$expected" == "$actual" ]] || { echo "Checksum mismatch for $asset" >&2; exit 1; }
  gzip -t "$tmp/$asset"
done
gzip -dc "$tmp/geoip-lite.dat.gz" > "$tmp/geoip.dat"
gzip -dc "$tmp/geosite.dat.gz" > "$tmp/geosite.dat"
[[ -s "$tmp/geoip.dat" && -s "$tmp/geosite.dat" ]] || { echo 'Decompressed geodata is empty' >&2; exit 1; }
cp -a "$bin/geoip.dat" "$bin/geoip.dat.cascade-backup" 2>/dev/null || true
cp -a "$bin/geosite.dat" "$bin/geosite.dat.cascade-backup" 2>/dev/null || true
install -m 0644 "$tmp/geoip.dat" "$bin/geoip.dat"
install -m 0644 "$tmp/geosite.dat" "$bin/geosite.dat"
echo CASCADE_GEODATA_UPDATED`;
    const { stdout } = await this.ssh.exec(main.id, script, 180000);
    if (!stdout.includes('CASCADE_GEODATA_OK') && !stdout.includes('CASCADE_GEODATA_UPDATED')) {
      throw new Error('Не удалось обновить геоданные Xray MAIN для правила geosite:located-in-ru.');
    }
    this.emit('stage3-geodata', 'success', stdout.includes('CASCADE_GEODATA_UPDATED')
      ? 'Геоданные Xray MAIN обновлены с XTLS/Xray-rules-dat.'
      : 'Геоданные Xray MAIN уже содержат geosite:located-in-ru.');
  }

  /** Fail early with a short reason if 3x-ui wrote a config Xray cannot load. */
  private async assertMainXrayConfigValid(main: ServerRecord): Promise<void> {
    const { stdout } = await this.ssh.exec(main.id, `set -Eeuo pipefail
xray_bin=$(ls /usr/local/x-ui/bin/xray-linux-* 2>/dev/null | head -n 1)
[[ -n "$xray_bin" ]] || exit 0
out=$("$xray_bin" run -test -config /usr/local/x-ui/bin/config.json 2>&1 || true)
printf '%s\\n' "$out" | grep -Ei 'failed|error|invalid|cannot|not found' | tail -n 2 | cut -c1-200 || true`, 30000);
    if (stdout.trim()) throw new Error(`MAIN Xray-конфиг не проходит проверку: ${stdout.trim()}`);
  }

  /** One controlled Xray restart if the listener was slow after Stage 3 changes. */
  private async ensureMainClientListener(main: ServerRecord, port: number, panelPort: number, snapshot: DeploymentSecrets): Promise<void> {
    try {
      await this.verifyMainClientListener(main, port, 15000);
      return;
    } catch (firstError) {
      await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
        const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
        await api.login();
        await api.restartXray();
      });
      try {
        await this.verifyMainClientListener(main, port, 20000);
      } catch {
        throw new Error(`Клиентский слушатель MAIN не поднялся после повторного перезапуска Xray. ${safeError(firstError)}`);
      }
    }
  }

  private async verifyStage3Current(
    main: ServerRecord,
    aux: ServerRecord,
    settings: CascadeRecord['settings'],
    snapshot: DeploymentSecrets,
    mainIp: string,
    allowedMainIps: string[] = [mainIp]
  ): Promise<{ auxEgressIp: string; clientChainIp: string }> {
    await this.verifyAux(aux, settings.auxPort);
    await this.verifyAuxFirewall(aux, allowedMainIps.length > 1 ? allowedMainIps : mainIp, settings.auxPort);
    await this.verifyMainToAux(main, aux, settings.auxPort, settings.auxSni);
    await this.verifyMainClientListener(main, settings.clientPort);
    const firewall = await this.ssh.exec(main.id, buildMainClientFirewallVerificationScript(settings.clientPort), 15000);
    if (!firewall.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_OK=1')) throw new Error('Firewall MAIN не подтвердил публичный TCP-порт клиента.');

    let subscriptionPort = 0;
    await this.ssh.withLocalForward(main.id, snapshot.mainStage!.panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const panelSettings = await api.getPanelSettings();
      if (panelSettings.subEnable !== false) throw new Error('Сервер подписок 3x-ui включён; Stage 3 не считается готовым.');
      subscriptionPort = Number(panelSettings.subPort ?? 0);
      const inbounds = await api.listInbounds();
      const inbound = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!inbound || inbound.enable !== true) throw new Error('Клиентский inbound MAIN отсутствует или выключен после Stage 3.');
      const managedTargetHost = readValidatedManagedInboundTarget(inbound);
      assertManagedInboundCompatible(inbound as Record<string, unknown>, {
        port: settings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId, sni: settings.clientSni,
        targetHost: managedTargetHost, enabled: true, network: 'tcp'
      });
      const assembled = await api.getAssembledConfig();
      verifyAssembledMainConfig(assembled, {
        clientPort: settings.clientPort, clientUuid: snapshot.clientUuid,
        clientShortId: snapshot.clientShortId, clientSni: settings.clientSni,
        clientTargetHost: managedTargetHost,
        auxHost: aux.host, auxPort: settings.auxPort, auxUuid: snapshot.auxUuid,
        auxPublicKey: snapshot.auxPublicKey, auxShortId: snapshot.auxShortId, auxSni: settings.auxSni,
        dnsRouting: settings.dnsRouting,
        settings
      });
    });
    await this.verifyMainPanelPrivate(main, snapshot.mainStage!.panelPort, subscriptionPort, snapshot.panelPublic !== undefined);

    const auxIpResult = await this.ssh.exec(aux.id, 'curl -4 -fsS --max-time 20 https://api.ipify.org', 25000);
    const auxEgressIp = auxIpResult.stdout.trim();
    if (!isIpv4Address(auxEgressIp)) throw new Error(`AUX не вернул корректный внешний IPv4 через api.ipify.org: ${auxEgressIp.slice(0, 120)}`);

    const e2eResult = await this.ssh.execScript(main.id, buildMainCascadeE2eScript({
      clientPort: settings.clientPort, clientUuid: snapshot.clientUuid,
      clientPublicKey: snapshot.clientPublicKey, clientShortId: snapshot.clientShortId,
      clientSni: settings.clientSni
    }), 60000, { allowNonZeroExit: true });
    if (e2eResult.code !== 0 || !e2eResult.stdout.includes('CASCADE_E2E_OK=1')) {
      throw new Error(formatAuxScriptFailure('Сквозная проверка временным Reality-клиентом MAIN не пройдена.', e2eResult));
    }
    const clientChainIp = e2eResult.stdout.match(/^CASCADE_E2E_CLIENT_IP=([0-9.]+)$/m)?.[1] ?? '';
    if (!isIpv4Address(clientChainIp)) throw new Error('E2E-проверка не вернула корректный IPv4 через клиентский inbound MAIN.');
    if (clientChainIp !== auxEgressIp) {
      throw new Error(`Fail-closed/E2E-проверка не пройдена: клиент через MAIN получил ${clientChainIp}, а прямой выход AUX — ${auxEgressIp}. Клиентский порт будет закрыт автоматическим откатом.`);
    }
    return { auxEgressIp, clientChainIp };
  }

  private async verifyAux(aux: ServerRecord, port: number): Promise<void> {
    const expected = XRAY_VERSION.replace(/^v/, '');
    const { stdout } = await this.ssh.exec(aux.id, `set -Eeuo pipefail
systemctl is-active --quiet xray
version_output=$(xray version 2>&1)
actual=$(printf '%s\n' "$version_output" | head -n 1 | grep -Eo 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 | sed 's/^v//' || true)
[[ "$actual" == ${shellQuote(expected)} ]] || { echo "Unexpected Xray version: ${'${actual:-missing}'}" >&2; exit 5; }
service_user=$(systemctl show -p User --value xray)
[[ -n "$service_user" && "$service_user" != root ]] || { echo 'Xray must run as a non-root service user' >&2; exit 6; }
test -r /usr/local/etc/xray/config.json
runuser -u "$service_user" -- test -r /usr/local/etc/xray/config.json
listener_ready=0
for attempt in $(seq 1 30); do
  if ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then listener_ready=1; break; fi
  sleep 0.5
done
[[ "$listener_ready" == 1 ]] || { echo 'Xray AUX is not listening on configured TCP port after 15 seconds' >&2; systemctl status xray --no-pager -l >&2 || true; journalctl -u xray -n 40 --no-pager >&2 || true; ss -ltnp >&2 || true; exit 7; }
printf 'XRAY_VERSION=%s\n' "$actual"
printf 'XRAY_SERVICE_USER=%s\n' "$service_user"`, 25000);
    if (!stdout.includes(`XRAY_VERSION=${expected}`)) throw new Error(`На AUX не подтверждена закреплённая версия Xray ${XRAY_VERSION} или сервисный пользователь. ${stdout.slice(0, 300)}`);
  }

  private async verifyAuxFirewall(aux: ServerRecord, mainIps: string | string[], auxPort: number): Promise<void> {
    const normalized = (Array.isArray(mainIps) ? mainIps : [mainIps]).map((ip) => ip.trim()).filter(Boolean);
    if (!normalized.length) throw new Error('Не задан IP-адрес MAIN для проверки firewall AUX.');
    const script = buildAuxFirewallVerificationScript(normalized.length === 1 ? normalized[0]! : normalized, auxPort);
    const { stdout } = await this.ssh.exec(aux.id, script, 30000);
    if (!stdout.includes('AUX_FIREWALL_OK')) throw new Error('Firewall AUX не подтверждён.');
  }

  /** Panel/deploy details of a connected parallel MAIN (for display in the UI). */
  async getParallelMainDeployInfo(serverId: string): Promise<DeployInfo | null> {
    const cascade = this.store.getCascade();
    if (!cascade) return null;
    const server = this.store.getServer(serverId);
    if (!server || server.role !== 'main-parallel') return null;
    const raw = await this.secrets.get(parallelMainSecretRef(cascade.id, serverId)).catch(() => undefined);
    if (!raw) return null;
    try {
      const snapshot = JSON.parse(raw) as DeploymentSecrets;
      if (
        snapshot.schema !== 1 ||
        snapshot.cascadeId !== cascade.id ||
        snapshot.mainServerId !== serverId ||
        snapshot.auxServerId !== cascade.auxServerId
      ) return null;
      if (snapshot.stage3?.status !== 'ready' && snapshot.deployInfo?.status !== 'ready') return null;
      return snapshot.deployInfo ?? null;
    } catch {
      return null;
    }
  }

  /** IDs of parallel MAINs that are actually attached (have a ready snapshot), not merely SSH-reachable. */
  async connectedParallelMainIds(): Promise<string[]> {
    const cascade = this.store.getCascade();
    if (!cascade) return [];
    return (await this.activeParallelMains(cascade)).map((server) => server.id);
  }

  /** Parallel MAINs that have completed activation and still belong to the active cascade. */
  private async activeParallelMains(cascade: CascadeRecord): Promise<ServerRecord[]> {
    const result: ServerRecord[] = [];
    for (const server of this.store.listServers().filter((item) => item.role === 'main-parallel')) {
      const ref = parallelMainSecretRef(cascade.id, server.id);
      const raw = await this.secrets.get(ref).catch(() => undefined);
      if (!raw) continue;
      try {
        const snapshot = JSON.parse(raw) as DeploymentSecrets;
        if (
          snapshot.schema === 1 &&
          snapshot.cascadeId === cascade.id &&
          snapshot.mainServerId === server.id &&
          snapshot.auxServerId === cascade.auxServerId &&
          (snapshot.stage3?.status === 'ready' || snapshot.deployInfo?.status === 'ready')
        ) {
          result.push(server);
        }
      } catch {
        /* malformed parallel snapshot is ignored until redeployed */
      }
    }
    return result.sort((a, b) => a.createdAt - b.createdAt);
  }

  private async assertNoParallelMains(action: string): Promise<void> {
    const cascade = this.store.getCascade();
    if (!cascade) return;
    const parallels = await this.activeParallelMains(cascade);
    if (parallels.length) {
      throw new Error(
        `${action} недоступно, пока к AUX подключены параллельные MAIN: ${parallels.map((item) => `${item.label} (${item.host})`).join(', ')}. ` +
        'Удалите их записи на странице «Серверы» (это отключит их от AUX), выполните операцию и при необходимости подключите параллельные MAIN заново.',
      );
    }
  }

  /** Snapshots of the primary MAIN and every connected parallel MAIN. */
  private async activeMainContexts(
    cascade: CascadeRecord
  ): Promise<Array<{ main: ServerRecord; ref: string; snapshot: DeploymentSecrets; primary: boolean }>> {
    const primary = this.requireServer(cascade.mainServerId);
    if (primary.role !== 'main') throw new Error('В каскаде не найден активный MAIN.');
    const mains = [primary, ...(await this.activeParallelMains(cascade))];
    const contexts: Array<{ main: ServerRecord; ref: string; snapshot: DeploymentSecrets; primary: boolean }> = [];
    for (const item of mains) {
      const isPrimary = item.id === primary.id;
      const ref = isPrimary ? `${DEPLOY_SECRET_PREFIX}${cascade.id}` : parallelMainSecretRef(cascade.id, item.id);
      const raw = await this.secrets.get(ref);
      if (!raw) {
        if (isPrimary) continue;
        throw new Error(`Снапшот параллельного MAIN ${item.label} не найден.`);
      }
      let snapshot: DeploymentSecrets;
      try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
      catch { throw new Error(`Защищённый снапшот MAIN ${item.label} повреждён.`); }
      if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== item.id || snapshot.auxServerId !== cascade.auxServerId) {
        throw new Error(`Снапшот MAIN ${item.label} не соответствует текущему составу каскада.`);
      }
      contexts.push({ main: item, ref, snapshot, primary: isPrimary });
    }
    return contexts;
  }

  /**
   * Resolve the exact AUX-side allow list: every active MAIN plus an optional
   * MAIN that is currently being attached (its snapshot is not active yet).
   */
  private async resolveAuxAllowedMainIps(
    aux: ServerRecord,
    targetMainIp: string,
    targetMain?: ServerRecord
  ): Promise<string[]> {
    const cascade = this.store.getCascade();
    if (!cascade) return [targetMainIp];
    const servers: ServerRecord[] = [];
    const primary = this.store.getServer(cascade.mainServerId);
    if (primary && primary.role === 'main') servers.push(primary);
    for (const parallel of await this.activeParallelMains(cascade)) {
      if (!servers.some((item) => item.id === parallel.id)) servers.push(parallel);
    }
    if (targetMain && !servers.some((item) => item.id === targetMain.id)) servers.push(targetMain);
    const ips: string[] = [];
    for (const server of servers) {
      const ip = server.id === targetMain?.id && isIP(targetMainIp) ? targetMainIp : await this.resolvePeerIp(server, aux);
      if (!isIP(ip)) throw new Error(`Не удалось определить IP активного MAIN (${server.host}) с AUX.`);
      if (!ips.includes(ip)) ips.push(ip);
    }
    if (!ips.includes(targetMainIp)) ips.unshift(targetMainIp);
    return ips;
  }

  private async syncAuxFirewallForMains(aux: ServerRecord, mainIps: string[], auxPort: number): Promise<void> {
    const result = await this.ssh.execScript(aux.id, buildAuxFirewallSyncScript(mainIps, auxPort), 30000, { allowNonZeroExit: true });
    if (result.code !== 0 || !result.stdout.includes('AUX_FIREWALL_SYNCED=1')) {
      throw new Error(`Не удалось синхронизировать firewall AUX для активных MAIN: ${safeError(result.stderr || result.stdout || 'нет ответа')}`);
    }
    await this.verifyAuxFirewall(aux, mainIps, auxPort);
  }

  /**
   * Replace ONLY the Reality cover target on MAIN. The accepted client SNI,
   * Reality keys, short IDs and UUID are preserved, so clients keep their
   * existing VLESS link unchanged. Used when the cover domain becomes
   * unreachable from MAIN (for example, an IP-level block by the provider).
   */
  async applyClientCoverTarget(rawTarget: string): Promise<{ previousTarget: string; target: string; sni: string }> {
    const target = sniHostnameSchema.parse(rawTarget);
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const primary = this.requireServer(cascade.mainServerId);
    const aux = this.requireServer(cascade.auxServerId);
    if (primary.role !== 'main' || !primary.hostKeyFingerprint) throw new Error('Cover target можно изменить только на подтверждённом MAIN.');
    if (aux.role !== 'aux') throw new Error('Роль AUX в каскаде не соответствует AUX.');
    const contexts = await this.activeMainContexts(cascade);
    const readyContexts = contexts.filter((ctx) =>
      ctx.snapshot.mainStage?.status === 'ready' || ctx.snapshot.deployInfo?.status === 'ready'
    );
    if (!readyContexts.length) throw new Error('В каскаде нет готового MAIN для изменения cover target.');
    // Restoring the original client SNI needs no probe: that domain was already known to work.
    if (target !== cascade.settings.clientSni) {
      for (const ctx of readyContexts) {
        const probe = await this.probeSni(ctx.main.id, target);
        if (!probe.ok) {
          throw new Error(`Cover target не применён: MAIN ${ctx.main.label} (${ctx.main.host}): ${probe.message}`);
        }
      }
    }

    const applied: Array<{ main: ServerRecord; previousTarget: string }> = [];
    let primaryPrevious = '';
    try {
      for (const ctx of readyContexts) {
        const result = await this.applyClientCoverTargetOnMain(ctx.main, cascade, aux, target);
        if (ctx.primary) primaryPrevious = result.previousTarget;
        applied.push({ main: ctx.main, previousTarget: result.previousTarget });
      }
    } catch (error) {
      const rollbackErrors: string[] = [];
      for (const item of applied.reverse()) {
        try {
          await this.applyClientCoverTargetOnMain(item.main, cascade, aux, item.previousTarget);
        } catch (rollbackError) {
          rollbackErrors.push(`${item.main.label}: ${safeError(rollbackError)}`);
        }
      }
      if (rollbackErrors.length) {
        throw new Error(`Cover target не применён на всех MAIN (${safeError(error)}); откат не подтверждён: ${rollbackErrors.join('; ')}.`);
      }
      throw error;
    }
    const nextSettings = { ...cascade.settings, clientCoverTarget: target };
    const saved = this.store.saveCascade(cascade.mainServerId, cascade.auxServerId, nextSettings);
    this.store.updateCascadeStatus(saved.id, cascade.status);
    const hosts = readyContexts.map((ctx) => ctx.main.host).join(', ');
    const suffix = readyContexts.length > 1 ? ` на всех MAIN (${hosts})` : '';
    this.store.addEvent('success', 'Cover target MAIN', `Reality target заменён${suffix} на ${target}:443. SNI клиента ${cascade.settings.clientSni}, UUID, ключи и shortId не изменены — клиентам обновлять ссылку не нужно.`);
    return { previousTarget: primaryPrevious, target, sni: cascade.settings.clientSni };
  }

  private async applyClientCoverTargetOnMain(
    main: ServerRecord,
    cascade: CascadeRecord,
    aux: ServerRecord,
    target: string
  ): Promise<{ previousTarget: string; target: string; sni: string }> {
    return this.withMainPanelApi(async (api, snapshot) => {
      const inbounds = await api.listInbounds();
      const current = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!current || !Number.isInteger(Number(current.id)) || Number(current.id) < 1) {
        throw new Error(`В 3x-ui MAIN ${main.label} не найден управляемый клиентский inbound. Cover target не изменён.`);
      }
      const inboundId = Number(current.id);
      const sni = readManagedInboundSni(current);
      if (!sni || sni !== cascade.settings.clientSni) {
        throw new Error(`SNI в client inbound MAIN ${main.label} (${sni || 'не определён'}) не совпадает с сохранённым. Cover target не изменён.`);
      }
      const previousTarget = readManagedInboundTarget(current);
      const expectation = (targetHost: string) => ({
        port: snapshot.mainStage?.clientPort ?? cascade.settings.clientPort,
        uuid: snapshot.clientUuid,
        privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId,
        sni,
        targetHost
      });
      assertManagedInboundCompatible(current as Record<string, unknown>, expectation(previousTarget));
      if (previousTarget === target) return { previousTarget, target, sni };

      const original = structuredClone(current);
      const updated = replaceManagedClientInboundTarget(current as Record<string, unknown>, target);
      let changed = false;
      try {
        await api.updateInbound(inboundId, updated);
        await api.restartXray();
        changed = true;
        const verifiedList = await api.listInbounds();
        const verified = verifiedList.find((item) => Number(item.id) === inboundId);
        if (!verified) {
          throwError(`После изменения cover target inbound MAIN ${main.label} пропал из 3x-ui.`);
        }
        assertManagedInboundCompatible(verified as Record<string, unknown>, expectation(target));
        const assembled = await api.getAssembledConfig();
        verifyAssembledMainConfig(assembled, {
          clientPort: cascade.settings.clientPort, clientUuid: snapshot.clientUuid,
          clientShortId: snapshot.clientShortId, clientSni: sni, clientTargetHost: target,
          auxHost: aux.host, auxPort: cascade.settings.auxPort, auxUuid: snapshot.auxUuid,
          auxPublicKey: snapshot.auxPublicKey, auxShortId: snapshot.auxShortId, auxSni: cascade.settings.auxSni,
          dnsRouting: cascade.settings.dnsRouting, settings: cascade.settings
        });
      } catch (error) {
        if (original && changed) {
          try {
            await api.updateInbound(inboundId, original as Record<string, unknown>);
            await api.restartXray();
            const rollbackList = await api.listInbounds();
            const rolledBack = rollbackList.find((item) => Number(item.id) === inboundId);
            if (!rolledBack) {
              throwError(`inbound MAIN ${main.label} не найден после отката`);
            }
            assertManagedInboundCompatible(rolledBack as Record<string, unknown>, expectation(previousTarget));
          } catch (rollbackError) {
            throw new Error(`Cover target MAIN ${main.label} не подтверждён (${safeError(error)}); автоматический откат также не подтверждён (${safeError(rollbackError)}).`);
          }
        }
        throw error;
      }
      return { previousTarget, target, sni };
    }, main.id);
  }

  /** Persist the pool in the local profile and on MAIN without touching other form fields. */
  async persistCoverPool(candidates: string[]): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const normalized = [...new Set(candidates.map((value) => value.trim().toLowerCase()).filter(Boolean))];
    const saved = this.store.saveCascade(cascade.mainServerId, cascade.auxServerId, {
      ...cascade.settings,
      coverTargetCandidates: normalized.length ? normalized : undefined
    });
    this.store.updateCascadeStatus(saved.id, cascade.status);
    return this.saveCoverPoolOnMain(normalized);
  }

  /** Persist the operator's SNI pool on MAIN. The agent re-reads pool.json on every cycle. */
  async saveCoverPoolOnMain(candidatesOverride?: string[]): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || !main.hostKeyFingerprint) return false;
    const base = resolveCoverTargetCandidates({
      coverTargetCandidates: candidatesOverride?.length
        ? candidatesOverride
        : cascade.settings.coverTargetCandidates,
      clientSni: cascade.settings.clientSni
    });
    const mains = [main, ...(await this.activeParallelMains(cascade).catch(() => [] as ServerRecord[]))];
    const errors: string[] = [];
    for (const target of mains) {
      if (!target.hostKeyFingerprint) {
        errors.push(`${target.label}: SSH host key не подтверждён`);
        continue;
      }
      try {
        const result = await this.ssh.execScript(target.id, buildCoverPoolSyncScript(base), 20000);
        if (!result.stdout.includes('CASCADE_COVER_POOL_SAVED=1')) {
          errors.push(`${target.label}: сервер не подтвердил запись pool.json`);
        }
      } catch (error) {
        errors.push(`${target.label}: ${safeError(error)}`);
      }
    }
    if (!errors.length) return true;
    this.store.addEvent('warning', 'Пул SNI на MAIN', `Не удалось сохранить пул на всех MAIN: ${errors.join('; ')}`);
    return false;
  }

  private coverAutoStandbyServers(activeAuxId: string): ServerRecord[] {
    return this.store.listServers()
      .filter((server) => server.id !== activeAuxId && server.role === 'aux-standby' && Boolean(server.hostKeyFingerprint))
      .sort((a, b) => Number(b.status === 'ready') - Number(a.status === 'ready') || a.createdAt - b.createdAt);
  }

  private async setupCoverAutoAuxHelper(
    server: ServerRecord,
    cascadeId: string,
    publicKey: string,
    helperScript: string,
    agentId?: string
  ): Promise<void> {
    const result = await this.ssh.execScript(
      server.id,
      buildCoverAutoAuxSetupScript({ cascadeId, ...(agentId ? { agentId } : {}), publicKey, helperScript }),
      30000
    );
    if (!result.stdout.includes('CASCADE_AUX_AGENT_SETUP=1')) {
      throw new Error(safeError(result.stderr || result.stdout || 'нет ответа'));
    }
  }

  private async probeCoverAutoAuxHelper(
    mainId: string,
    target: ServerRecord,
    knownHostLine: string
  ): Promise<{ ok: boolean; sni: string; egressIp: string; error: string }> {
    const result = await this.ssh.execScript(
      mainId,
      buildCoverAutoAuxAccessProbeScript({
        host: target.host,
        sshPort: target.sshPort,
        sshUser: target.sshUser,
        knownHostsLine: knownHostLine
      }),
      60000,
      { allowNonZeroExit: true }
    );
    const rawSni = result.stdout.match(/^CASCADE_AUX_SNI=([^\r\n]+)$/m)?.[1]?.trim().toLowerCase() ?? '';
    const sni = rawSni && sniHostnameSchema.safeParse(rawSni).success ? rawSni : '';
    const rawEgress = result.stdout.match(/^CASCADE_AUX_EGRESS_IP=([^\r\n]+)$/m)?.[1]?.trim() ?? '';
    const egressIp = isIpv4Address(rawEgress) ? rawEgress : '';
    const ok = Boolean(sni && egressIp) && !result.stdout.includes('CASCADE_AUX_ERROR=');
    const error = ok
      ? ''
      : safeError(result.stderr || result.stdout || `helper-доступ с MAIN не подтверждён (код ${result.code ?? 'неизвестен'})`);
    return { ok, sni, egressIp, error };
  }

  /** Prepare a trusted standby AUX through the same Stage 1 pipeline as the active AUX. */
  private async prepareCoverAutoStandby(
    main: ServerRecord,
    standby: ServerRecord,
    settings: CascadeRecord['settings'],
    snapshot: DeploymentSecrets,
    preferredAuxSni: string
  ): Promise<void> {
    const report = await this.ssh.preflight(standby.id);
    this.assertPreflight(standby, report);
    const lowMemoryAux = (report.memoryMb ?? 0) < 900;
    if (lowMemoryAux && (report.swapMb ?? 0) < 512) {
      throw new Error('Low-Memory AUX требует минимум 512 MiB активного SWAP. Hardening и установка остановлены до изменений.');
    }
    await this.assertPortAvailable(standby.id, report, settings.auxPort, 'порт Xray AUX', ['xray']);
    const mainPeerIp = await this.resolvePeerIp(main, standby);
    if (!isIP(mainPeerIp)) throw new Error('Не удалось получить достоверный IP MAIN. Порт AUX останется закрытым.');

    const candidates: string[] = [];
    for (const raw of [preferredAuxSni, settings.auxSni]) {
      const value = raw.trim().toLowerCase();
      if (value && !candidates.includes(value)) candidates.push(value);
    }
    let sni = '';
    let lastProbeMessage = '';
    for (const candidate of candidates) {
      this.emit('cover-auto-standby', 'running', `Проверяю SNI ${candidate} с резервного AUX ${standby.host} перед Stage 1.`);
      const probe = await this.probeSni(standby.id, candidate);
      if (probe.ok) {
        sni = candidate;
        break;
      }
      lastProbeMessage = probe.message;
    }
    if (!sni) throw new Error(lastProbeMessage || 'SNI AUX недоступен с резервного сервера.');

    this.emit('cover-auto-standby', 'running', `Готовлю резервный AUX ${standby.host} через Stage 1 (харденинг, Xray, firewall).`);
    const hardeningOutput = await this.ssh.applyScriptAndVerify(
      standby.id,
      buildHardeningScript(mainPeerIp, 'aux', settings.auxPort, true, lowMemoryAux),
      900000
    );
    if (!hardeningOutput.includes('CASCADE_HARDENING_OK')) {
      throw new Error('Скрипт харденинга AUX не подтвердил завершение.');
    }
    await this.rebootIfRequired(standby);
    await this.installAux(standby, settings.auxPort, sni, snapshot);
    await this.verifyAux(standby, settings.auxPort);
    await this.verifyAuxFirewall(standby, mainPeerIp, settings.auxPort);
  }

  private async coverScanCidrForHost(host: string): Promise<string> {
    const value = host.trim();
    let ip = '';
    if (isIP(value) === 4) {
      ip = value;
    } else if (isIP(value) === 0) {
      try {
        const resolved = await lookup(value, { family: 4 });
        if (isIP(resolved.address) === 4) ip = resolved.address;
      } catch {
        return '';
      }
    }
    return ip ? `${ip.replace(/\.\d+$/, '.0')}/24` : '';
  }

  /**
   * After the active AUX changes, rescan the /24 neighbors of MAIN and the new
   * AUX, probe discovered domains from both servers and replace the SNI pool
   * with the best working candidates. Best-effort: failures keep the old pool.
   */
  async refreshCoverPoolAfterAuxChange(auxId: string): Promise<boolean> {
    const scanner = this.sniScanner;
    if (!scanner) return false;
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = this.store.getServer(cascade.mainServerId);
    const aux = this.store.getServer(auxId);
    if (!main || !aux) return false;
    if (cascade.auxServerId !== aux.id) return false;
    const guardKey = `${cascade.id}:${aux.id}`;
    if (this.coverPoolRescanInFlight.has(guardKey)) return false;
    this.coverPoolRescanInFlight.add(guardKey);
    try {
      const cidrs = new Set<string>();
      for (const server of [main, aux]) {
        const cidr = await this.coverScanCidrForHost(server.host);
        if (cidr) cidrs.add(cidr);
      }
      if (!cidrs.size) {
        this.store.addEvent('warning', 'Скан SNI после смены AUX', `Не удалось определить IPv4-сеть MAIN/AUX ${aux.host}; пул SNI оставлен без изменений.`);
        return false;
      }
      const discovered = new Map<string, number>();
      let scanSucceeded = false;
      for (const cidr of cidrs) {
        this.emit('cover-pool-scan', 'running', `Сканирую SNI в сети ${cidr} после смены AUX на ${aux.host}.`);
        try {
          const results = await scanner.scan(cidr, (progress) => {
            this.emit('cover-pool-scan', 'running', `Скан ${progress.cidr}: ${progress.scanned}/${progress.total}, найдено ${progress.found}`);
          });
          scanSucceeded = true;
          for (const item of results) {
            if (!item.domain) continue;
            const previous = discovered.get(item.domain);
            discovered.set(item.domain, previous === undefined ? item.latencyMs : Math.min(previous, item.latencyMs));
          }
        } catch (error) {
          this.store.addEvent('warning', 'Скан SNI после смены AUX', `Не удалось просканировать сеть ${cidr}: ${safeError(error)}`);
        }
      }
      if (!scanSucceeded) return false;
      const probeList = [...discovered.entries()]
        .sort((a, b) => a[1] - b[1])
        .slice(0, 40)
        .map(([domain]) => domain);
      if (!probeList.length) {
        this.store.addEvent('warning', 'Скан SNI после смены AUX', `Сканирование сетей ${[...cidrs].join(', ')} не нашло доменов с TLS 1.3 и h2; пул SNI оставлен без изменений.`);
        return false;
      }
      this.emit('cover-pool-scan', 'running', `Проверяю ${probeList.length} найденных SNI с MAIN и новым AUX ${aux.host}.`);
      const mainProbes = await this.probeSniBatch(main.id, probeList);
      const auxProbes = await this.probeSniBatch(aux.id, probeList);
      const mainByDomain = new Map(mainProbes.map((item) => [item.sni, item]));
      const auxByDomain = new Map(auxProbes.map((item) => [item.sni, item]));
      const ranked = probeList
        .map((domain) => {
          const mainProbe = mainByDomain.get(domain);
          const auxProbe = auxByDomain.get(domain);
          const score = (mainProbe?.ok ? 1 : 0) + (auxProbe?.ok ? 1 : 0);
          const latencies = [mainProbe?.latencyMs, auxProbe?.latencyMs].filter(
            (value): value is number => typeof value === 'number'
          );
          return {
            domain,
            score,
            avgLatency: latencies.length
              ? Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length)
              : 999999
          };
        })
        .filter((item) => item.score > 0)
        .sort((a, b) => b.score - a.score || a.avgLatency - b.avgLatency)
        .slice(0, 20)
        .map((item) => item.domain);
      if (!ranked.length) {
        this.store.addEvent('warning', 'Скан SNI после смены AUX', `Ни один найденный домен не прошёл проверку с MAIN и AUX ${aux.host}; пул SNI оставлен без изменений.`);
        return false;
      }
      const saved = await this.persistCoverPool(ranked);
      this.store.addEvent(
        saved ? 'success' : 'warning',
        'Скан SNI после смены AUX',
        saved
          ? `Пул SNI обновлён после смены AUX на ${aux.host}: ${ranked.length} лучших доменов проверены с MAIN и новым AUX и сохранены в профиле и на MAIN.`
          : `Пул SNI после смены AUX на ${aux.host} сохранён в профиле, но MAIN не подтвердил запись pool.json.`
      );
      return saved;
    } catch (error) {
      this.store.addEvent('warning', 'Скан SNI после смены AUX', `Не удалось обновить пул SNI после смены AUX на ${aux.host}: ${safeError(error)}`);
      return false;
    } finally {
      this.coverPoolRescanInFlight.delete(guardKey);
    }
  }

  /** Install the server-side watchdog on MAIN. It keeps working with the app closed. */
  async installCoverAutoAgent(
    intervalSec: number,
    currentTargetOverride?: string,
    preserved?: { originalTarget?: string; originalAuxSni?: string; currentAuxSni?: string },
    autoFailoverAuxOverride?: boolean
  ): Promise<CoverAutoStatus> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    if (main.role !== 'main' || !main.hostKeyFingerprint) throw new Error('Агент устанавливается только на подтверждённый MAIN.');
    const aux = this.requireServer(cascade.auxServerId);
    if (aux.role !== 'aux' || !aux.hostKeyFingerprint) throw new Error('Для управления SNI AUX сначала подтвердите SSH host key AUX.');
    const contexts = await this.activeMainContexts(cascade);
    const primaryContext = contexts.find((ctx) => ctx.primary);
    if (!primaryContext) throw new Error('Защищённый снапшот каскада не найден. Сначала завершите Stage 3.');
    const snapshot = primaryContext.snapshot;
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath || !snapshot.clientUuid || !snapshot.clientPublicKey || !snapshot.clientShortId) {
      throw new Error('В снапшоте отсутствуют данные, необходимые для агента авто-замены.');
    }
    if (!snapshot.auxUuid || !snapshot.auxPublicKey || !snapshot.auxShortId) {
      throw new Error('В снапшоте отсутствуют ключи AUX, необходимые для автоматического failover.');
    }
    const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
    if (!Number.isInteger(panelPort)) throw new Error('Не удалось определить порт панели MAIN.');
    const parallelReady = contexts.filter((ctx) =>
      !ctx.primary &&
      (ctx.snapshot.stage3?.status === 'ready' || ctx.snapshot.deployInfo?.status === 'ready')
    );
    const multiMain = parallelReady.length > 0;
    const candidates = resolveCoverTargetCandidates(cascade.settings);
    const originalTarget = preserved?.originalTarget || cascade.settings.clientSni;
    const currentTarget = currentTargetOverride ?? cascade.settings.clientCoverTarget ?? originalTarget;
    const originalAuxSni = preserved?.originalAuxSni || cascade.settings.auxSni;
    const preservedAuxSni = preserved?.currentAuxSni || cascade.settings.auxSni;
    const appSettings = this.store.getSettings();
    let failoverEnabled = typeof autoFailoverAuxOverride === 'boolean'
      ? autoFailoverAuxOverride
      : appSettings.autoFailoverAux === true;
    if (multiMain && failoverEnabled) {
      failoverEnabled = false;
      this.store.addEvent('warning', 'Авто-замена cover target', 'Автоматическое переключение резервного AUX отключено: в режиме нескольких MAIN оно не поддерживается. Cover target и SNI AUX синхронизируются между всеми MAIN.');
    }
    const helperScript = buildCoverAutoAuxHelperScript(cascade.settings.auxPort);

    // Create/keep the restricted key on MAIN and authorize the helper on the
    // active AUX. The key is reused for prepared standby AUX servers.
    const keyResult = await this.ssh.execScript(main.id, buildCoverAutoAuxKeyScript(), 30000);
    const publicKey = keyResult.stdout.match(/^CASCADE_AUX_PUBLIC_KEY=(.+)$/m)?.[1]?.trim() ?? '';
    if (!/^ssh-ed25519 [A-Za-z0-9+/=]{20,200}$/.test(publicKey)) {
      throw new Error(`Не удалось создать отдельный SSH-ключ агента для AUX: ${safeError(keyResult.stderr || keyResult.stdout || 'нет ответа')}`);
    }

    const activeKnownHostLine = await this.ssh.hostKnownHostsLine(aux.id);
    try {
      await this.setupCoverAutoAuxHelper(aux, cascade.id, publicKey, helperScript);
    } catch (error) {
      throw new Error(`Ограниченный помощник SNI AUX не установлен: ${safeError(error)}`);
    }
    const activeAccess = await this.probeCoverAutoAuxHelper(main.id, aux, activeKnownHostLine);
    if (!activeAccess.ok) {
      throw new Error(`Ограниченный помощник SNI AUX не подтвердил доступ с MAIN: ${activeAccess.error}`);
    }

    const knownHostLines = [activeKnownHostLine.trim()];
    const standbyConfigs: CoverAutoStandby[] = [];
    for (const standby of multiMain ? [] : this.coverAutoStandbyServers(aux.id)) {
      try {
        const knownHostLine = await this.ssh.hostKnownHostsLine(standby.id);
        let access = await this.probeCoverAutoAuxHelper(main.id, standby, knownHostLine);
        let preparedNow = false;
        if (!access.ok) {
          this.store.addEvent('info', 'Подготовка резервного AUX', `Резервный AUX ${standby.label} (${standby.host}) ещё не подготовлен; выполняю Stage 1.`);
          await this.prepareCoverAutoStandby(main, standby, cascade.settings, snapshot, activeAccess.sni || preservedAuxSni);
          preparedNow = true;
        }
        // Always rewrite the helper on trusted standbys (including already
        // prepared ones) so the installed script matches the current agent.
        await this.setupCoverAutoAuxHelper(standby, cascade.id, publicKey, helperScript);
        if (preparedNow) {
          access = await this.probeCoverAutoAuxHelper(main.id, standby, knownHostLine);
        }
        if (!access.ok) {
          this.store.addEvent('warning', 'Подготовка резервного AUX', `Резервный AUX ${standby.label} (${standby.host}) исключён из failover: helper-доступ с MAIN не подтверждён: ${access.error}`);
          continue;
        }
        knownHostLines.push(knownHostLine.trim());
        standbyConfigs.push({ id: standby.id, host: standby.host, sshPort: standby.sshPort, sshUser: standby.sshUser });
        this.store.addEvent('success', 'Подготовка резервного AUX', `Резервный AUX ${standby.label} (${standby.host}) готов к автоматическому переключению.`);
      } catch (error) {
        this.store.addEvent('warning', 'Подготовка резервного AUX', `Резервный AUX ${standby.label} (${standby.host}) исключён из failover: ${safeError(error)}`);
      }
    }

    const currentAuxSni = activeAccess.sni || preservedAuxSni;
    const config: CoverAutoConfigInput = {
      panelPort,
      basePath: snapshot.panelWebBasePath,
      username: snapshot.panelUsername,
      password: snapshot.panelPassword,
      clientPort: snapshot.mainStage?.clientPort ?? cascade.settings.clientPort,
      clientUuid: snapshot.clientUuid,
      clientPublicKey: snapshot.clientPublicKey,
      clientShortId: snapshot.clientShortId,
      clientSni: cascade.settings.clientSni,
      originalTarget,
      currentTarget,
      auxServerId: aux.id,
      auxHost: aux.host,
      auxPort: cascade.settings.auxPort,
      auxSshPort: aux.sshPort,
      auxSshUser: aux.sshUser,
      auxUuid: snapshot.auxUuid,
      auxPublicKey: snapshot.auxPublicKey,
      auxShortId: snapshot.auxShortId,
      originalAuxSni,
      currentAuxSni,
      autoFailoverAux: failoverEnabled,
      standbys: standbyConfigs,
      candidates,
      intervalSec
    };
    const state = {
      currentTarget,
      originalTarget,
      currentAuxSni,
      originalAuxSni,
      auxServerId: aux.id,
      auxHost: aux.host,
      auxPort: cascade.settings.auxPort,
      auxSshPort: aux.sshPort,
      auxSshUser: aux.sshUser,
      auxEgressIp: activeAccess.egressIp
    };
    const files: Record<string, string> = {
      'config.json': buildCoverAutoConfig(config),
      'pool.json': buildCoverPoolBody(candidates),
      'state.json': JSON.stringify(state, null, 2),
      'e2e.sh': buildCoverAutoE2eScript(config),
      'e2e_aux.sh': buildCoverAutoAuxE2eScript(config),
      'probe.sh': buildCoverAutoGenericProbeScript(),
      'aux_known_hosts': knownHostLines.join('\n') + '\n',
      'agent.py': buildCoverAutoAgentScript()
    };
    const result = await this.ssh.execScript(main.id, buildCoverAutoInstallScript(files), 90000);
    if (!result.stdout.includes('CASCADE_COVER_AUTO_INSTALLED=1')) {
      throw new Error(`Установка агента на MAIN не подтверждена: ${safeError(result.stderr || result.stdout || 'нет ответа')}`);
    }
    const installedMains: ServerRecord[] = [main];
    try {
      for (const ctx of parallelReady) {
        const extra = ctx.main;
        const extraSnapshot = ctx.snapshot;
        if (!extra.hostKeyFingerprint) throw new Error(`SSH host key параллельного MAIN ${extra.label} не подтверждён.`);
        if (!extraSnapshot.panelUsername || !extraSnapshot.panelPassword || !extraSnapshot.panelWebBasePath ||
            !extraSnapshot.clientUuid || !extraSnapshot.clientPublicKey || !extraSnapshot.clientShortId ||
            !extraSnapshot.auxUuid || !extraSnapshot.auxPublicKey || !extraSnapshot.auxShortId) {
          throw new Error(`В снапшоте параллельного MAIN ${extra.label} отсутствуют данные для агента.`);
        }
        const extraPanelPort = extraSnapshot.mainStage?.panelPort ?? extraSnapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
        if (!Number.isInteger(extraPanelPort)) throw new Error(`Не удалось определить порт панели параллельного MAIN ${extra.label}.`);
        const extraKeyResult = await this.ssh.execScript(extra.id, buildCoverAutoAuxKeyScript(), 30000);
        const extraPublicKey = extraKeyResult.stdout.match(/^CASCADE_AUX_PUBLIC_KEY=(.+)$/m)?.[1]?.trim() ?? '';
        if (!/^ssh-ed25519 [A-Za-z0-9+/=]{20,200}$/.test(extraPublicKey)) {
          throw new Error(`Не удалось создать SSH-ключ агента на ${extra.label}: ${safeError(extraKeyResult.stderr || extraKeyResult.stdout || 'нет ответа')}`);
        }
        const extraAgentId = `${cascade.id}-${extra.id}`;
        await this.setupCoverAutoAuxHelper(aux, cascade.id, extraPublicKey, helperScript, extraAgentId);
        // Mark as touched before probing so a failed probe also removes its AUX key.
        installedMains.push(extra);
        const extraAccess = await this.probeCoverAutoAuxHelper(extra.id, aux, activeKnownHostLine);
        if (!extraAccess.ok) {
          throw new Error(`Ограниченный помощник SNI AUX не подтвердил доступ с параллельного MAIN ${extra.label}: ${extraAccess.error}`);
        }
        const extraConfig: CoverAutoConfigInput = {
          panelPort: extraPanelPort,
          basePath: extraSnapshot.panelWebBasePath,
          username: extraSnapshot.panelUsername,
          password: extraSnapshot.panelPassword,
          clientPort: extraSnapshot.mainStage?.clientPort ?? cascade.settings.clientPort,
          clientUuid: extraSnapshot.clientUuid,
          clientPublicKey: extraSnapshot.clientPublicKey,
          clientShortId: extraSnapshot.clientShortId,
          clientSni: cascade.settings.clientSni,
          originalTarget,
          currentTarget,
          auxServerId: aux.id,
          auxHost: aux.host,
          auxPort: cascade.settings.auxPort,
          auxSshPort: aux.sshPort,
          auxSshUser: aux.sshUser,
          auxUuid: extraSnapshot.auxUuid,
          auxPublicKey: extraSnapshot.auxPublicKey,
          auxShortId: extraSnapshot.auxShortId,
          originalAuxSni,
          currentAuxSni: extraAccess.sni || preservedAuxSni,
          autoFailoverAux: false,
          standbys: [],
          candidates,
          intervalSec
        };
        const extraState = {
          currentTarget,
          originalTarget,
          currentAuxSni: extraAccess.sni || preservedAuxSni,
          originalAuxSni,
          auxServerId: aux.id,
          auxHost: aux.host,
          auxPort: cascade.settings.auxPort,
          auxSshPort: aux.sshPort,
          auxSshUser: aux.sshUser,
          auxEgressIp: extraAccess.egressIp
        };
        const extraFiles: Record<string, string> = {
          'config.json': buildCoverAutoConfig(extraConfig),
          'pool.json': buildCoverPoolBody(candidates),
          'state.json': JSON.stringify(extraState, null, 2),
          'e2e.sh': buildCoverAutoE2eScript(extraConfig),
          'e2e_aux.sh': buildCoverAutoAuxE2eScript(extraConfig),
          'probe.sh': buildCoverAutoGenericProbeScript(),
          'aux_known_hosts': activeKnownHostLine.trim() + '\n',
          'agent.py': buildCoverAutoAgentScript()
        };
        const extraInstall = await this.ssh.execScript(extra.id, buildCoverAutoInstallScript(extraFiles), 90000);
        if (!extraInstall.stdout.includes('CASCADE_COVER_AUTO_INSTALLED=1')) {
          throw new Error(`Установка агента на параллельный MAIN ${extra.label} не подтверждена: ${safeError(extraInstall.stderr || extraInstall.stdout || 'нет ответа')}`);
        }
      }
    } catch (error) {
      const rollbackErrors: string[] = [];
      for (const installed of installedMains.reverse()) {
        try {
          const removed = await this.ssh.execScript(installed.id, buildCoverAutoUninstallScript(), 30000, { allowNonZeroExit: true });
          if (!removed.stdout.includes('CASCADE_COVER_AUTO_REMOVED=1')) {
            rollbackErrors.push(`агент ${installed.label} не удалён`);
          }
        } catch (rollbackError) {
          rollbackErrors.push(`агент ${installed.label}: ${safeError(rollbackError)}`);
        }
        try {
          const agentId = installed.id === main.id ? undefined : `${cascade.id}-${installed.id}`;
          await this.ssh.execScript(
            aux.id,
            buildCoverAutoAuxCleanupScript(cascade.id, agentId),
            30000,
            { allowNonZeroExit: true }
          );
        } catch (rollbackError) {
          rollbackErrors.push(`AUX-ключ ${installed.label}: ${safeError(rollbackError)}`);
        }
      }
      throw new Error(
        `Не удалось установить агент на все MAIN: ${safeError(error)}. ` +
        (rollbackErrors.length ? `Откат не подтверждён: ${rollbackErrors.join('; ')}` : 'Частично установленный агент удалён.')
      );
    }
    this.store.saveSettings({
      ...appSettings,
      autoFailoverAux: failoverEnabled,
      monitorIntervalSec: intervalSec,
      autoCoverTarget: false,
      serverSideCoverAuto: true
    });
    const installedHosts = installedMains.map((item) => item.host).join(', ');
    const multiNote = installedMains.length > 1 ? ` на всех активных MAIN (${installedHosts})` : '';
    const failoverNote = multiMain
      ? ' Cover target и SNI AUX синхронизируются между всеми MAIN.'
      : ` failover резервных AUX (подготовлено: ${standbyConfigs.length}).`;
    this.store.addEvent('success', 'Авто-замена cover target', `Агент установлен${multiNote}: управляет cover target и SNI AUX.${failoverNote} Проверка каждые ${intervalSec} с, без участия приложения.`);
    return this.getCoverAutoStatus();
  }

  async uninstallCoverAutoAgent(): Promise<CoverAutoStatus> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Каскад не настроен.');
    const main = this.requireServer(cascade.mainServerId);
    const aux = this.store.getServer(cascade.auxServerId);
    const parallelMains = await this.activeParallelMains(cascade);
    const agentMains = [main, ...parallelMains];
    const cleanupFailures: string[] = [];
    let removedAgents = 0;
    for (const server of agentMains) {
      try {
        const result = await this.ssh.execScript(server.id, buildCoverAutoUninstallScript(), 30000, { allowNonZeroExit: true });
        if (!result.stdout.includes('CASCADE_COVER_AUTO_REMOVED=1')) {
          cleanupFailures.push(`агент ${server.label} (${server.host}): ${safeError(result.stderr || result.stdout || 'нет ответа')}`);
        } else {
          removedAgents += 1;
        }
      } catch (error) {
        cleanupFailures.push(`агент ${server.label} (${server.host}): ${safeError(error)}`);
      }
    }
    const appSettings = this.store.getSettings();
    this.store.saveSettings({ ...appSettings, serverSideCoverAuto: false });

    const cleanupJobs: Array<{ target: ServerRecord; agentId?: string }> = [];
    if (parallelMains.length === 0) {
      const cleanupTargets: ServerRecord[] = [];
      if (aux) cleanupTargets.push(aux);
      for (const server of this.store.listServers()) {
        if (server.role !== 'aux-standby' || !server.hostKeyFingerprint) continue;
        if (!cleanupTargets.some((item) => item.id === server.id)) cleanupTargets.push(server);
      }
      for (const target of cleanupTargets) cleanupJobs.push({ target });
    } else if (aux) {
      for (const server of agentMains) {
        cleanupJobs.push({
          target: aux,
          agentId: server.id === main.id ? undefined : `${cascade.id}-${server.id}`
        });
      }
      for (const server of this.store.listServers()) {
        if (server.role !== 'aux-standby' || !server.hostKeyFingerprint) continue;
        if (cleanupJobs.some((item) => item.target.id === server.id)) continue;
        cleanupJobs.push({ target: server });
      }
    }
    let cleanedCount = 0;
    for (const job of cleanupJobs) {
      const target = job.target;
      if (!target.hostKeyFingerprint) continue;
      let cleanupError = '';
      try {
        const cleanup = await this.ssh.execScript(
          target.id,
          buildCoverAutoAuxCleanupScript(cascade.id, job.agentId),
          30000,
          { allowNonZeroExit: true }
        );
        if (!cleanup.stdout.includes('CASCADE_AUX_AGENT_CLEANED=1')) {
          cleanupError = safeError(cleanup.stderr || cleanup.stdout || 'нет ответа');
        } else {
          cleanedCount += 1;
        }
      } catch (error) {
        cleanupError = safeError(error);
      }
      if (cleanupError) cleanupFailures.push(`${target.label} (${target.host}): ${cleanupError}`);
    }
    if (cleanupFailures.length) {
      this.store.addEvent('warning', 'Авто-замена cover target', `Агент удалён не полностью, очистка требует проверки: ${cleanupFailures.join('; ')}`);
    }
    const allCleaned = cleanupFailures.length === 0;
    this.store.addEvent(allCleaned ? 'success' : 'warning', 'Авто-замена cover target', allCleaned
      ? `Агент удалён с MAIN (агентов: ${removedAgents}); доступ агента к AUX отозван (серверов очищено: ${cleanedCount}).`
      : 'Агент удалён не полностью; очистка доступа к AUX требует проверки.');
    return this.getCoverAutoStatus();
  }

  /** Best-effort cleanup of the helper/key on a server before its record is removed. */
  async cleanupCoverAutoAuxOnServer(serverId: string): Promise<boolean> {
    const cascade = this.store.getCascade();
    const server = this.store.getServer(serverId);
    if (!cascade || !server || !server.hostKeyFingerprint) return false;
    const parallelMains = await this.activeParallelMains(cascade).catch(() => [] as ServerRecord[]);
    const agentIds: Array<string | undefined> = [undefined, ...parallelMains.map((item) => `${cascade.id}-${item.id}`)];
    let cleanupError = '';
    let okCount = 0;
    for (const agentId of agentIds) {
      try {
        const cleanup = await this.ssh.execScript(
          serverId,
          buildCoverAutoAuxCleanupScript(cascade.id, agentId),
          30000,
          { allowNonZeroExit: true }
        );
        if (cleanup.stdout.includes('CASCADE_AUX_AGENT_CLEANED=1')) {
          okCount += 1;
        } else {
          cleanupError = safeError(cleanup.stderr || cleanup.stdout || 'нет ответа');
        }
      } catch (error) {
        cleanupError = safeError(error);
      }
    }
    if (okCount === agentIds.length) return true;
    this.store.addEvent('warning', 'Авто-замена cover target', `Не удалось очистить helper агента на ${server.label} (${server.host}): ${cleanupError}`);
    return false;
  }

  /** Best-effort reinstall/sync of an already installed server-side agent after settings or standby changes. */
  async syncCoverAutoAgent(): Promise<void> {
    const settings = this.store.getSettings();
    if (!settings.serverSideCoverAuto || !this.store.getCascade()) return;
    try {
      await this.installCoverAutoAgent(settings.monitorIntervalSec);
    } catch (error) {
      this.store.addEvent('warning', 'Авто-замена cover target', `Не удалось синхронизировать серверный агент: ${safeError(error)}`);
    }
  }

  async getCoverAutoStatus(): Promise<CoverAutoStatus> {
    const empty: CoverAutoStatus = { installed: false, active: false, agentVersion: 0, originalTarget: '', currentTarget: '', originalAuxSni: '', currentAuxSni: '', events: [] };
    const cascade = this.store.getCascade();
    if (!cascade) return empty;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || !main.hostKeyFingerprint) return empty;
    const agentMains = [main, ...(await this.activeParallelMains(cascade).catch(() => [] as ServerRecord[]))];
    const agentPaused = agentMains.some((item) => (this.coverAutoPause.get(item.id)?.depth ?? 0) > 0);
    const result = await this.ssh.execScript(main.id, buildCoverAutoStatusScript(), 20000, { allowNonZeroExit: true });
    const active = (result.stdout.match(/^CASCADE_AGENT_ACTIVE=(\S+)$/m)?.[1] ?? 'inactive') === 'active';
    const installed = (result.stdout.match(/^CASCADE_AGENT_INSTALLED=(\d+)$/m)?.[1] ?? '0') === '1';
    const agentVersion = Number(result.stdout.match(/^CASCADE_AGENT_VERSION=(\d+)$/m)?.[1] ?? 0);
    let state: Record<string, unknown> = {};
    try {
      // state.json is written without a trailing newline by the agent; the
      // delimited block keeps it separate from the events marker.
      const stateBlock = result.stdout.match(/CASCADE_AGENT_STATE_BEGIN\r?\n([\s\S]*?)CASCADE_AGENT_STATE_END/)?.[1];
      const legacyStateLine = result.stdout.match(/^CASCADE_AGENT_STATE=(.*)$/m)?.[1];
      const rawState = (stateBlock ?? legacyStateLine ?? '').trim() || '{}';
      const parsed: unknown = JSON.parse(rawState);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) state = parsed as Record<string, unknown>;
    } catch { /* keep empty state */ }
    const originalTarget = typeof state.originalTarget === 'string' ? state.originalTarget : cascade.settings.clientSni;
    const currentTarget = typeof state.currentTarget === 'string' ? state.currentTarget : (cascade.settings.clientCoverTarget ?? originalTarget);
    const parseStateSni = (value: unknown): string => {
      if (typeof value !== 'string') return '';
      const normalized = value.trim().toLowerCase();
      return normalized && sniHostnameSchema.safeParse(normalized).success ? normalized : '';
    };
    const originalAuxSni = parseStateSni(state.originalAuxSni) || cascade.settings.auxSni;
    const currentAuxSni = parseStateSni(state.currentAuxSni) || cascade.settings.auxSni;
    const eventsBlock = result.stdout.match(/CASCADE_AGENT_EVENTS_BEGIN\r?\n([\s\S]*?)CASCADE_AGENT_EVENTS_END/)?.[1] ?? '';
    const events: CoverAutoEvent[] = [];
    for (const line of eventsBlock.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const parsed: unknown = JSON.parse(line);
        if (parsed && typeof parsed === 'object') {
          const item = parsed as Record<string, unknown>;
          const rawTs = Number(item.ts) || 0;
          const action = String(item.action ?? 'skip') as CoverAutoEvent['action'];
          const reason = String(item.reason ?? '');
          const rawScope = String(item.scope ?? '');
          const hasExplicitScope = rawScope === 'main' || rawScope === 'aux' || rawScope === 'vpn';
          const scope = hasExplicitScope ? rawScope : inferCoverAutoEventScope(action, reason);
          events.push({
            ts: rawTs > 0 && rawTs < 1_000_000_000_000 ? rawTs * 1000 : rawTs,
            action,
            from: String(item.from ?? ''),
            to: String(item.to ?? ''),
            ok: typeof item.ok === 'boolean' ? item.ok : null,
            reason,
            scope,
            ...(hasExplicitScope ? {} : { inferredScope: true })
          });
        }
      } catch { /* skip malformed line */ }
    }
    // Re-read after SSH so concurrent status polls cannot log the same sync twice.
    const latest = this.store.getCascade() ?? cascade;
    const nextSettings = { ...latest.settings };
    let cascadeChanged = false;
    const previousTarget = latest.settings.clientCoverTarget ?? originalTarget;
    const targetChanged = currentTarget !== previousTarget;
    if (targetChanged) {
      nextSettings.clientCoverTarget = currentTarget;
      cascadeChanged = true;
    }
    const stateAuxServerId = typeof state.auxServerId === 'string' ? state.auxServerId.trim() : '';
    const stateAuxHost = typeof state.auxHost === 'string' ? state.auxHost.trim().toLowerCase() : '';
    let failoverServer: ServerRecord | undefined;
    let rejectedAuxSwitch = false;
    if (stateAuxServerId && stateAuxServerId !== latest.auxServerId) {
      const candidate = !agentPaused ? this.store.getServer(stateAuxServerId) : undefined;
      if (
        candidate &&
        candidate.id !== latest.auxServerId &&
        candidate.role === 'aux-standby' &&
        Boolean(candidate.hostKeyFingerprint) &&
        stateAuxHost !== '' &&
        candidate.host.trim().toLowerCase() === stateAuxHost
      ) {
        failoverServer = candidate;
      } else {
        rejectedAuxSwitch = true;
      }
    }
    const previousAuxSni = latest.settings.auxSni;
    const auxChanged = !rejectedAuxSwitch && currentAuxSni !== previousAuxSni;
    if (auxChanged || failoverServer) {
      nextSettings.auxSni = currentAuxSni;
      cascadeChanged = true;
    }
    const nextAuxServerId = failoverServer ? failoverServer.id : latest.auxServerId;
    if (cascadeChanged && !agentPaused) {
      const saved = this.store.saveCascade(latest.mainServerId, nextAuxServerId, nextSettings);
      this.store.updateCascadeStatus(saved.id, latest.status);
    }
    if (targetChanged && !agentPaused) {
      this.store.addEvent('success', 'Авто-замена cover target', `Серверный агент сменил cover target MAIN: ${previousTarget} → ${currentTarget}. Настройки каскада синхронизированы с сервером.`);
    }
    const failoverApplied = Boolean(failoverServer) && !agentPaused;
    if (failoverApplied && failoverServer) {
      const oldAux = this.store.getServer(latest.auxServerId);
      if (oldAux && oldAux.id !== failoverServer.id) {
        this.store.setServerRole(oldAux.id, 'retired');
        this.store.updateServerStatus(oldAux.id, 'retired');
      }
      this.store.setServerRole(failoverServer.id, 'aux');
      this.store.updateServerStatus(failoverServer.id, 'ready');
      let snapshotSyncError = '';
      try {
        const snapshotRaw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${latest.id}`);
        if (snapshotRaw) {
          const snapshot = JSON.parse(snapshotRaw) as DeploymentSecrets;
          if (snapshot.schema === 1 && snapshot.cascadeId === latest.id && snapshot.mainServerId === main.id && snapshot.auxServerId === latest.auxServerId) {
            const oldStage = snapshot.auxStage;
            snapshot.auxServerId = failoverServer.id;
            snapshot.auxStage = {
              status: 'ready',
              version: oldStage?.version ?? XRAY_VERSION,
              host: failoverServer.host,
              port: latest.settings.auxPort,
              sni: currentAuxSni,
              startedAt: oldStage?.startedAt ?? Date.now(),
              finishedAt: Date.now(),
              message: `AUX переключён серверным агентом MAIN на ${failoverServer.host}; SNI ${currentAuxSni}.`
            };
            if (snapshot.deployInfo) {
              snapshot.deployInfo = {
                ...snapshot.deployInfo,
                auxHost: failoverServer.host,
                auxPort: latest.settings.auxPort
              };
            }
            if (snapshot.stage3) {
              snapshot.stage3 = { ...snapshot.stage3, auxHost: failoverServer.host };
            }
            await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${latest.id}`);
          }
        }
      } catch (error) {
        snapshotSyncError = safeError(error);
        this.store.addEvent('warning', 'Авто-замена AUX', `Серверный агент переключил AUX на ${failoverServer.host}, но не удалось обновить защищённый снапшот: ${snapshotSyncError}`);
      }
      this.store.addEvent('success', 'Авто-замена AUX', `Серверный агент MAIN переключил AUX: ${oldAux?.host ?? latest.auxServerId} → ${failoverServer.host} (SNI ${currentAuxSni}). Клиентские ключи, UUID, shortId и ссылки не изменены; настройки каскада${snapshotSyncError ? '' : ' и защищённый снапшот'} синхронизированы.`);
      await this.refreshCoverPoolAfterAuxChange(failoverServer.id).catch(() => false);
    } else if (auxChanged && !agentPaused) {
      try {
        const snapshotRaw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${latest.id}`);
        if (snapshotRaw) {
          const snapshot = JSON.parse(snapshotRaw) as DeploymentSecrets;
          if (snapshot.schema === 1 && snapshot.cascadeId === latest.id && snapshot.mainServerId === main.id && snapshot.auxServerId === latest.auxServerId) {
            if (snapshot.auxStage?.status === 'ready' && snapshot.auxStage.sni !== currentAuxSni) {
              snapshot.auxStage = {
                ...snapshot.auxStage,
                sni: currentAuxSni,
                message: `AUX готов; SNI изменён серверным агентом MAIN на ${currentAuxSni}.`
              };
              await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${latest.id}`);
            }
          }
        }
      } catch (error) {
        this.store.addEvent('warning', 'Авто-замена SNI AUX', `Агент сменил SNI AUX (${previousAuxSni} → ${currentAuxSni}), но не удалось обновить защищённый снапшот: ${safeError(error)}`);
      }
      this.store.addEvent('success', 'Авто-замена SNI AUX', `Серверный агент сменил SNI AUX: ${previousAuxSni} → ${currentAuxSni}. Настройки каскада синхронизированы с сервером.`);
    }
    const status: CoverAutoStatus = { installed, active, agentVersion, originalTarget, currentTarget, originalAuxSni, currentAuxSni, events: events.reverse() };
    const appSettings = this.store.getSettings();
    if (installed && !agentPaused && appSettings.serverSideCoverAuto && agentVersion < COVER_AUTO_AGENT_VERSION && !this.agentUpdating.has(cascade.id)) {
      const lastAttempt = this.agentUpdateAttempt.get(cascade.id) ?? 0;
      if (Date.now() - lastAttempt > 5 * 60_000) {
        this.agentUpdateAttempt.set(cascade.id, Date.now());
        this.agentUpdating.add(cascade.id);
        try {
          this.store.addEvent('info', 'Авто-обновление агента', `Обновляю серверный агент ${agentVersion || 'без версии'} → ${COVER_AUTO_AGENT_VERSION}.`);
          return await this.installCoverAutoAgent(appSettings.monitorIntervalSec, currentTarget, { originalTarget, originalAuxSni, currentAuxSni });
        } catch (error) {
          this.store.addEvent('warning', 'Авто-обновление агента', `Не удалось обновить агент: ${safeError(error)}`);
        } finally {
          this.agentUpdating.delete(cascade.id);
        }
      }
    }
    return status;
  }

  /** Write the public domain into the 3x-ui inbound so panel-generated links use it. */
  async syncClientShareAddress(hostOverride?: string, mainId?: string): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = mainId ? this.store.getServer(mainId) : this.store.getServer(cascade.mainServerId);
    if (!main || !main.hostKeyFingerprint) return false;
    if (main.role !== 'main' && main.role !== 'main-parallel') return false;
    const host = (hostOverride ?? main.publicHost ?? '').trim().toLowerCase();
    try {
      const { snapshot: stored } = await this.getMainSnapshotContext(cascade, main);
      if (!stored.deployInfo && !stored.mainStage) return false;
    } catch { return false; }
    try {
      return await this.withMainPanelApi(async (api, snapshot) => {
        const inbounds = await api.listInbounds();
        const current = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
        if (!current || !Number.isInteger(Number(current.id))) throw new Error('управляемый inbound не найден');
        const id = Number(current.id);
        const stream = recordValue(current.streamSettings);
        const reality = recordValue(stream.realitySettings);
        const linkSettings = recordValue(reality.settings);
        const expectedSettings = {
          publicKey: snapshot.clientPublicKey,
          fingerprint: 'firefox',
          serverName: '',
          spiderX: '/',
          mldsa65Verify: ''
        };
        const strategy = host ? 'custom' : 'node';
        const needsUpdate = String(current.shareAddrStrategy ?? '') !== strategy
          || String(current.shareAddr ?? '').toLowerCase() !== host
          || String(linkSettings.publicKey ?? '') !== expectedSettings.publicKey
          || String(linkSettings.fingerprint ?? '') !== expectedSettings.fingerprint
          || String(linkSettings.spiderX ?? '') !== expectedSettings.spiderX;
        if (!needsUpdate) return true;
        const streamSettings = {
          ...stream,
          realitySettings: { ...reality, settings: { ...linkSettings, ...expectedSettings } }
        };
        await api.updateInbound(id, {
          ...current,
          shareAddrStrategy: strategy,
          shareAddr: host,
          streamSettings
        });
        const verified = (await api.listInbounds()).find((item) => Number(item.id) === id);
        const verifiedStream = recordValue(verified?.streamSettings);
        const verifiedReality = recordValue(verifiedStream.realitySettings);
        const verifiedSettings = recordValue(verifiedReality.settings);
        if (!verified || String(verified.shareAddr ?? '').toLowerCase() !== host || String(verifiedSettings.publicKey ?? '') !== expectedSettings.publicKey) {
          throw new Error('3x-ui не подтвердила shareAddr/publicKey');
        }
        return true;
      }, main.id);
    } catch (error) {
      this.store.addEvent('warning', 'Домен в ссылках 3x-ui', `Не удалось обновить share address клиентского inbound: ${safeError(error)}`);
      return false;
    }
  }

  /** Manually switch to the first reachable configured candidate (for testing). */
  async testCoverTargetSwitch(): Promise<{ previousTarget: string; target: string }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    const current = (cascade.settings.clientCoverTarget ?? cascade.settings.clientSni).trim().toLowerCase();
    const candidates = resolveCoverTargetCandidates(cascade.settings).filter((item) => item !== current && item !== cascade.settings.clientSni);
    if (!candidates.length) throw new Error('Нет доступных кандидатов для тестовой замены.');
    let lastError: unknown;
    for (const candidate of candidates) {
      try {
        const result = await this.applyClientCoverTarget(candidate);
        return { previousTarget: result.previousTarget, target: result.target };
      } catch (error) {
        lastError = error;
      }
    }
    throw new Error(`Тестовая замена не выполнена: ${safeError(lastError)}`);
  }

  /** Return the client inbound to the original clientSni target. */
  async rollbackCoverTarget(): Promise<{ previousTarget: string; target: string }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
    const result = await this.applyClientCoverTarget(cascade.settings.clientSni);
    return { previousTarget: result.previousTarget, target: result.target };
  }

  async appendCoverAutoEvent(event: CoverAutoEvent): Promise<void> {
    const cascade = this.store.getCascade();
    if (!cascade) return;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main) return;
    await this.ssh.exec(main.id, buildCoverAutoEventScript(event), 10000).catch(() => undefined);
  }

  /** Pause the systemd watchdog while a manual test or deployment operation is running. */
  async pauseCoverAutoAgent(): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main) return false;
    const mains = [main, ...(await this.activeParallelMains(cascade).catch(() => [] as ServerRecord[]))];
    const paused: ServerRecord[] = [];
    try {
      for (const item of mains) {
        await this.acquireCoverAutoPause(item.id);
        paused.push(item);
      }
      return true;
    } catch {
      for (const item of paused.reverse()) await this.releaseCoverAutoPause(item.id).catch(() => undefined);
      return false;
    }
  }

  async resumeCoverAutoAgent(): Promise<void> {
    const cascade = this.store.getCascade();
    if (!cascade) return;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main) return;
    const mains = [main, ...(await this.activeParallelMains(cascade).catch(() => [] as ServerRecord[]))];
    for (const item of mains) await this.releaseCoverAutoPause(item.id);
  }

  /**
   * Stop cascade-cover-auto.service before mutating MAIN. Nested callers share
   * one stop/resume pair through a ref-counted map so concurrent operations
   * (for example replaceAuxServer → deployStage3) cannot restart the agent in
   * the middle of a mutation.
   */
  private async acquireCoverAutoPause(mainId: string): Promise<void> {
    const existing = this.coverAutoPause.get(mainId);
    if (existing) {
      existing.depth += 1;
      return;
    }
    const script = `set +e
if [[ -f /etc/systemd/system/cascade-cover-auto.service ]]; then
  if systemctl stop cascade-cover-auto.service; then
    echo CASCADE_AGENT_PAUSED=1
  else
    echo CASCADE_AGENT_STOP_FAILED=1
  fi
else
  echo CASCADE_AGENT_ABSENT=1
fi`;
    const result = await this.ssh.execScript(mainId, script, 15000, { allowNonZeroExit: true });
    if (result.stdout.includes('CASCADE_AGENT_PAUSED=1')) {
      this.coverAutoPause.set(mainId, { depth: 1, servicePresent: true });
      return;
    }
    if (result.stdout.includes('CASCADE_AGENT_ABSENT=1')) {
      this.coverAutoPause.set(mainId, { depth: 1, servicePresent: false });
      return;
    }
    throw new Error(`Не удалось приостановить серверный агент cover target на MAIN перед изменениями: ${safeError(result.stderr || result.stdout || 'systemctl stop не подтверждён')}`);
  }

  private async releaseCoverAutoPause(mainId: string): Promise<void> {
    const existing = this.coverAutoPause.get(mainId);
    if (existing) {
      existing.depth -= 1;
      if (existing.depth > 0) return;
      this.coverAutoPause.delete(mainId);
      if (!existing.servicePresent) return;
    }
    await this.ssh.exec(mainId, 'systemctl start cascade-cover-auto.service 2>/dev/null || true', 15000).catch(() => undefined);
  }
  private async applyClientInboundSni(
    main: ServerRecord,
    panelPort: number,
    snapshot: DeploymentSecrets,
    previousSni: string,
    nextSni: string,
    coverTarget?: string
  ): Promise<void> {
    if (!Number.isInteger(panelPort) || panelPort < 1 || !snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) {
      throw new Error('Не удалось определить сохранённые параметры приватной панели MAIN. Клиентский SNI не изменён.');
    }
    await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const inbounds = await api.listInbounds();
      const current = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!current || !Number.isInteger(Number(current.id)) || Number(current.id) < 1) {
        throw new Error('В 3x-ui не найден управляемый клиентский inbound с ID. SNI MAIN не изменён.');
      }
      const inboundId = Number(current.id);
      if (typeof current.enable !== 'boolean') {
        throw new Error('3x-ui не вернула состояние enable управляемого inbound. SNI MAIN не изменён, чтобы не изменить доступность порта.');
      }
      let original: PanelInbound | undefined;
      let changed = false;
      try {
        const currentSni = readManagedInboundSni(current);
        if (currentSni !== nextSni && currentSni !== previousSni) {
          throwError(`В клиентском inbound MAIN обнаружен неожиданный SNI (${currentSni || 'не определён'}). Он не будет перезаписан автоматически.`);
        }
        assertManagedInboundCompatible(current as Record<string, unknown>, {
          port: snapshot.mainStage?.clientPort ?? current.port ?? 443,
          uuid: snapshot.clientUuid,
          privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId,
          sni: currentSni,
          targetHost: coverTarget ?? currentSni
        });
        if (currentSni !== nextSni) {
          original = structuredClone(current);
          let updated = replaceManagedClientInboundSni(current as Record<string, unknown>, nextSni);
          if (coverTarget) updated = replaceManagedClientInboundTarget(updated, coverTarget);
          await api.updateInbound(inboundId, updated);
          await api.restartXray();
          changed = true;
        } else {
          original = structuredClone(current);
        }

        const verifiedList = await api.listInbounds();
        const verified = verifiedList.find((item) => Number(item.id) === inboundId);
        if (!verified) throwError('После изменения SNI клиентский inbound MAIN пропал из списка 3x-ui.');
        assertManagedInboundCompatible(verified as Record<string, unknown>, {
          port: snapshot.mainStage?.clientPort ?? verified.port ?? 443,
          uuid: snapshot.clientUuid,
          privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId,
          sni: nextSni,
          targetHost: coverTarget ?? nextSni
        });
      } catch (error) {
        if (original && changed) {
          try {
            await api.updateInbound(inboundId, original as Record<string, unknown>);
            await api.restartXray();
            const rollbackList = await api.listInbounds();
            const rolledBack = rollbackList.find((item) => Number(item.id) === inboundId);
            if (!rolledBack) throwError('inbound не найден после отката');
            assertManagedInboundCompatible(rolledBack as Record<string, unknown>, {
              port: snapshot.mainStage?.clientPort ?? rolledBack.port ?? 443,
              uuid: snapshot.clientUuid,
              privateKey: snapshot.clientPrivateKey,
              shortId: snapshot.clientShortId,
              sni: previousSni,
              targetHost: coverTarget ?? previousSni
            });
          } catch (rollbackError) {
            throw new Error(`Изменение SNI клиентского inbound MAIN не подтверждено (${safeError(error)}); автоматический откат также не подтверждён (${safeError(rollbackError)}).`);
          }
        }
        throw error;
      }
    });
  }
  private async applyAuxInboundSni(aux: ServerRecord, port: number, previousSni: string, nextSni: string): Promise<Record<string, unknown>> {
    const currentText = (await this.ssh.exec(aux.id, 'cat /usr/local/etc/xray/config.json', 15000)).stdout;
    let originalConfig: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(currentText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throwError('Конфиг не является JSON-объектом.');
      originalConfig = parsed as Record<string, unknown>;
    } catch (error) {
      throw new Error(`Не удалось прочитать текущий Xray-конфиг AUX; SNI не изменён. ${safeError(error)}`);
    }

    const currentSni = readAuxInboundSni(originalConfig);
    if (currentSni !== nextSni && currentSni !== previousSni) {
      throw new Error(`В конфигурации AUX обнаружен неожиданный SNI (${currentSni || 'не определён'}). Он не будет перезаписан автоматически.`);
    }
    if (currentSni === nextSni) return originalConfig;

    const nextConfig = replaceAuxInboundSni(originalConfig, nextSni);
    try {
      const nextJson = serializeXrayConfig(nextConfig);
      await this.ssh.execScript(aux.id, buildAuxConfigApplyScript(nextJson, port), 60000);
      await this.verifyAux(aux, port);
      const verifiedText = (await this.ssh.exec(aux.id, 'cat /usr/local/etc/xray/config.json', 15000)).stdout;
      const verifiedConfig = JSON.parse(verifiedText) as Record<string, unknown>;
      if (readAuxInboundSni(verifiedConfig) !== nextSni) throwError('Xray AUX не сохранил новое значение SNI.');
      return originalConfig;
    } catch (error) {
      try {
        await this.ssh.execScript(aux.id, buildAuxConfigApplyScript(serializeXrayConfig(originalConfig), port), 60000);
        await this.verifyAux(aux, port);
        const rolledBackText = (await this.ssh.exec(aux.id, 'cat /usr/local/etc/xray/config.json', 15000)).stdout;
        if (readAuxInboundSni(JSON.parse(rolledBackText) as Record<string, unknown>) !== previousSni) {
          throwError('после отката в конфиге остался другой SNI');
        }
      } catch (rollbackError) {
        throw new Error(`Изменение SNI AUX не подтверждено (${safeError(error)}); автоматический откат тоже не подтверждён (${safeError(rollbackError)}).`);
      }
      throw error;
    }
  }

  private async restoreAuxInboundConfig(
    aux: ServerRecord,
    port: number,
    originalConfig: Record<string, unknown>,
    expectedSni: string
  ): Promise<void> {
    await this.ssh.execScript(aux.id, buildAuxConfigApplyScript(serializeXrayConfig(originalConfig), port), 60000);
    await this.verifyAux(aux, port);
    const restoredText = (await this.ssh.exec(aux.id, 'cat /usr/local/etc/xray/config.json', 15000)).stdout;
    const restored = JSON.parse(restoredText) as Record<string, unknown>;
    if (readAuxInboundSni(restored) !== expectedSni) throw new Error('после отката в конфиге AUX осталось другое значение SNI');
  }
  private async applyMainAuxOutboundSni(
    main: ServerRecord,
    aux: ServerRecord,
    panelPort: number,
    snapshot: DeploymentSecrets,
    previousSni: string,
    nextSni: string
  ): Promise<void> {
    if (!Number.isInteger(panelPort) || panelPort < 1 || !snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) {
      throw new Error('Не удалось определить сохранённые параметры панели MAIN. Outbound AUX не изменён.');
    }
    const expectedOld = {
      host: aux.host, port: snapshot.auxStage?.port ?? snapshot.deployInfo?.auxPort ?? 443,
      uuid: snapshot.auxUuid, publicKey: snapshot.auxPublicKey, shortId: snapshot.auxShortId, sni: previousSni
    };
    const expectedNext = { ...expectedOld, sni: nextSni };

    await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const templateResponse = await api.getXrayTemplate();
      const originalTemplate = structuredClone(templateResponse.template);
      let changed = false;
      try {
        const currentSni = readAuxOutboundSni(templateResponse.template);
        if (currentSni !== nextSni) {
          if (currentSni !== previousSni) {
            throwError(`В шаблоне MAIN обнаружен неожиданный SNI outbound aux (${currentSni || 'не определён'}). Он не будет перезаписан автоматически.`);
          }
          const updated = replaceAuxOutboundSni(templateResponse.template, nextSni);
          await api.updateXrayTemplate(updated, templateResponse.outboundTestUrl);
          await api.restartXray();
          changed = true;
        }
        const assembled = await api.getAssembledConfig();
        verifyMainAuxOutbound(assembled, expectedNext);
        // This is a TLS cover/certificate reachability check to the configured AUX
        // port; it is not a REALITY-authenticated client handshake or full E2E test.
        await this.verifyMainToAux(main, aux, expectedNext.port, nextSni);
      } catch (error) {
        if (changed) {
          try {
            await api.updateXrayTemplate(originalTemplate, templateResponse.outboundTestUrl);
            await api.restartXray();
            const restored = await api.getAssembledConfig();
            verifyMainAuxOutbound(restored, expectedOld);
          } catch (rollbackError) {
            throw new Error(`Изменение outbound aux MAIN не подтверждено (${safeError(error)}); автоматический откат шаблона не подтверждён (${safeError(rollbackError)}).`);
          }
        }
        throw error;
      }
    });
  }

  /**
   * Switch only the managed AUX outbound on MAIN to another AUX address,
   * preserving keys, SNI and all unrelated template sections. The change is
   * rolled back in 3x-ui when the assembled config or MAIN → AUX TLS probe fails.
   */
  private async applyMainAuxOutboundHost(
    main: ServerRecord,
    oldAux: ServerRecord,
    newAux: ServerRecord,
    panelPort: number,
    snapshot: DeploymentSecrets,
    settings: CascadeRecord['settings']
  ): Promise<void> {
    if (!Number.isInteger(panelPort) || panelPort < 1 || panelPort > 65535) {
      throw new MainOutboundSwitchError('Не удалось определить порт панели MAIN для переключения outbound aux.', true);
    }
    const expectedOld = {
      host: oldAux.host,
      port: settings.auxPort,
      uuid: snapshot.auxUuid,
      publicKey: snapshot.auxPublicKey,
      shortId: snapshot.auxShortId,
      sni: settings.auxSni
    };
    const expectedNew = { ...expectedOld, host: newAux.host };
    await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const templateResponse = await api.getXrayTemplate();
      const originalTemplate = structuredClone(templateResponse.template);
      let updateAttempted = false;
      try {
        verifyMainAuxOutbound(originalTemplate, expectedOld);
        const updated = mergeMainAuxOutbound(originalTemplate, buildAuxOutbound(expectedNew));
        verifyMainAuxOutbound(updated, expectedNew);
        updateAttempted = true;
        await api.updateXrayTemplate(updated, templateResponse.outboundTestUrl);
        await api.restartXray();
        const assembled = await api.getAssembledConfig();
        verifyMainAuxOutbound(assembled, expectedNew);
        await this.verifyMainToAux(main, newAux, settings.auxPort, settings.auxSni);
      } catch (error) {
        if (!updateAttempted) throw new MainOutboundSwitchError(safeError(error), true);
        try {
          await api.updateXrayTemplate(originalTemplate, templateResponse.outboundTestUrl);
          await api.restartXray();
          const restored = await api.getAssembledConfig();
          verifyMainAuxOutbound(restored, expectedOld);
        } catch (rollbackError) {
          throw new MainOutboundSwitchError(
            `Переключение outbound aux MAIN не подтверждено (${safeError(error)}); автоматический откат шаблона не подтверждён (${safeError(rollbackError)}).`,
            false
          );
        }
        throw new MainOutboundSwitchError(safeError(error), true);
      }
    });
  }

  private async verifyMainToAux(main: ServerRecord, aux: ServerRecord, port: number, sni: string): Promise<void> {
    const host = aux.host.includes(':') && isIP(aux.host) === 6 ? `[${aux.host}]` : aux.host;
    const { stdout, stderr } = await this.ssh.exec(main.id, `timeout 15 openssl s_client -connect ${shellQuote(`${host}:${port}`)} -servername ${shellQuote(sni)} -tls1_3 -alpn h2 </dev/null 2>&1 || true`, 20000);
    assertTls13H2(stdout + stderr, sni);
  }

  /**
   * Read-only data-path verification MAIN → AUX. A temporary Xray client on
   * MAIN connects directly to the candidate AUX Reality inbound using the AUX
   * UUID, public key, shortId and SNI from the secure snapshot, then fetches
   * the observed egress IP and requires it to equal AUX's own external IPv4.
   */
  private async verifyAuxDirectDataPath(
    main: ServerRecord,
    aux: ServerRecord,
    settings: CascadeRecord['settings'],
    snapshot: DeploymentSecrets,
    options: { expectedEgressIp?: string; verifyTls?: boolean } = {}
  ): Promise<{ auxEgressIp: string; clientChainIp: string }> {
    if (options.verifyTls !== false) {
      await this.verifyMainToAux(main, aux, settings.auxPort, settings.auxSni);
    }
    let auxEgressIp = options.expectedEgressIp;
    if (!auxEgressIp) {
      const auxIpResult = await this.ssh.exec(aux.id, 'curl -4 -fsS --max-time 20 https://api.ipify.org', 25000);
      auxEgressIp = auxIpResult.stdout.trim();
      if (!isIpv4Address(auxEgressIp)) {
        throw new Error(`AUX не вернул корректный внешний IPv4 через api.ipify.org: ${auxEgressIp.slice(0, 120) || 'пусто'}`);
      }
    }
    const e2eResult = await this.ssh.execScript(
      main.id,
      buildAuxDirectE2eScript({
        auxHost: aux.host,
        auxPort: settings.auxPort,
        auxUuid: snapshot.auxUuid,
        auxPublicKey: snapshot.auxPublicKey,
        auxShortId: snapshot.auxShortId,
        auxSni: settings.auxSni
      }),
      60000,
      { allowNonZeroExit: true }
    );
    if (e2eResult.code !== 0 || !e2eResult.stdout.includes('CASCADE_AUX_E2E_OK=1')) {
      throw new Error(formatAuxScriptFailure('Проверка реального прохода данных MAIN → AUX не пройдена.', e2eResult));
    }
    const clientChainIp = e2eResult.stdout.match(/^CASCADE_AUX_E2E_CLIENT_IP=([0-9.]+)$/m)?.[1] ?? '';
    if (!isIpv4Address(clientChainIp)) {
      throw new Error('Проверка реального прохода данных MAIN → AUX не вернула корректный IPv4.');
    }
    if (clientChainIp !== auxEgressIp) {
      throw new Error(`Данные MAIN → AUX идут не через новый AUX: Reality-клиент получил ${clientChainIp}, прямой выход AUX — ${auxEgressIp}.`);
    }
    return { auxEgressIp, clientChainIp };
  }

  /** Read-only detection of the currently installed Xray version on AUX. */
  private async readInstalledAuxXrayVersion(server: ServerRecord): Promise<string | null> {
    const { stdout } = await this.ssh.exec(server.id, `set +e
xray_bin="$(command -v xray 2>/dev/null || true)"
if [ -z "$xray_bin" ] && [ -x /usr/local/bin/xray ]; then xray_bin=/usr/local/bin/xray; fi
if [ -z "$xray_bin" ]; then printf 'INSTALLED_XRAY_VERSION=none\\n'; exit 0; fi
version_output="$("$xray_bin" version 2>/dev/null || true)"
version="$(printf '%s\\n' "$version_output" | head -n 1 | grep -Eo 'v?[0-9]+\\.[0-9]+\\.[0-9]+' | head -n 1 | sed 's/^v//' || true)"
printf 'INSTALLED_XRAY_VERSION=%s\\n' "\${version:-unknown}"`, 30000);
    const value = stdout.match(/^INSTALLED_XRAY_VERSION=([^\r\n]+)/m)?.[1]?.trim();
    if (!value || value === 'none') return null;
    if (value === 'unknown') throw new Error('Не удалось определить версию установленного Xray.');
    return value;
  }

  /** Read-only TCP/ICMP reachability probe from MAIN to the candidate AUX. */
  private async probeMainToAuxNetwork(
    main: ServerRecord,
    aux: ServerRecord,
    port: number
  ): Promise<{ tcp: boolean; icmp: boolean }> {
    const host = aux.host.trim().replace(/[^a-zA-Z0-9.:-]/g, '');
    if (!host) throw new Error('Некорректный адрес нового AUX для сетевой проверки.');
    const script = `set +e
host=${shellQuote(host)}
port=${port}
tcp_ok=0
if timeout 8 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then tcp_ok=1; fi
icmp_ok=0
if ping -c 2 -W 3 "$host" >/dev/null 2>&1; then icmp_ok=1; fi
printf 'AUX_NET_TCP=%s\\nAUX_NET_ICMP=%s\\n' "$tcp_ok" "$icmp_ok"`;
    const { stdout } = await this.ssh.exec(main.id, script, 20000);
    return {
      tcp: /^AUX_NET_TCP=1$/m.test(stdout),
      icmp: /^AUX_NET_ICMP=1$/m.test(stdout)
    };
  }

  private async assertMainStagePortsClosed(main: ServerRecord, clientPort: number, panelPort: number, panelPublic = false): Promise<void> {
    const checkedPorts = panelPublic ? `${clientPort}` : `${clientPort} ${panelPort}`;
    const { stdout } = await this.ssh.exec(main.id, `set -Eeuo pipefail
active_rules="$(ufw status verbose 2>/dev/null || true)"
saved_rules="$(ufw show added 2>/dev/null || true)"
for port in ${checkedPorts}; do
  if grep -Eiq "(^|[[:space:]])${'${port}'}(/(tcp|udp))?([[:space:]]|$).*ALLOW IN|ALLOW IN.*(^|[[:space:]])${'${port}'}(/(tcp|udp))?([[:space:]]|$)" <<< "$active_rules"; then
    echo "PORT_ALREADY_ALLOWED=$port"
  elif grep -Eiq "allow.*[[:space:]]${'${port}'}(/(tcp|udp))?([[:space:]]|$)" <<< "$saved_rules"; then
    echo "PORT_ALREADY_ALLOWED=$port"
  fi
done`, 30000);
    if (/PORT_ALREADY_ALLOWED=/.test(stdout)) {
      throw new Error(`На MAIN уже существуют входящие UFW-разрешения для ${panelPublic ? 'клиентского' : 'клиентского или панельного'} порта. Stage 2 не будет удалять чужие правила автоматически. Проверьте firewall вручную.`);
    }
  }

  private async verifyMainStageIsolation(main: ServerRecord, clientPort: number, panelPort: number, panelPublic = false): Promise<void> {
    const checkedPorts = panelPublic ? `${clientPort}` : `${clientPort} ${panelPort}`;
    const { stdout } = await this.ssh.exec(main.id, `set -Eeuo pipefail
status="$(ufw status verbose)"
grep -q '^Status: active' <<< "$status"
grep -Eq '^Default: deny \\(incoming\\)' <<< "$status"

if ss -ltnH | awk '{print $4}' | grep -Eq '(:|\\])${clientPort}$'; then
  echo 'Client port is listening before Stage 3' >&2
  exit 61
fi

for port in ${checkedPorts}; do
  if awk -v p="$port" '$1 == p || $1 == p "/tcp" || $1 == p "/udp" { if ($0 ~ /ALLOW IN/) found=1 } END { exit found ? 0 : 1 }' <<< "$status"; then
    echo "Unexpected inbound ALLOW rule for port $port before Stage 3" >&2
    exit 62
  fi
done

echo MAIN_STAGE_ISOLATION_OK`, 60000);
    if (!stdout.includes('MAIN_STAGE_ISOLATION_OK')) {
      throw new Error('Не удалось подтвердить изоляцию MAIN: клиентский порт или порт панели доступен извне.');
    }
  }

  private async verifyMainPanelPrivate(main: ServerRecord, panelPort: number, subscriptionPort: number, panelPublic = false): Promise<void> {
    const subscriptionCheck = Number.isInteger(subscriptionPort) && subscriptionPort > 0 && subscriptionPort !== panelPort
      ? `if ss -ltnH | awk '{print $4}' | grep -Eq "(:|\\])${subscriptionPort}$"; then echo SUBSCRIPTION_PORT_OPEN=yes; exit 10; fi;`
      : '';
    const script = panelPublic
      ? `systemctl is-active --quiet x-ui; ss -ltnH | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' || { echo PANEL_NOT_PUBLIC=yes; exit 9; }; ufw status verbose | grep -E '${panelPort}(/tcp)?[[:space:]]+ALLOW IN' >/dev/null || { echo PANEL_UFW_CLOSED=yes; exit 10; }; ${subscriptionCheck} echo PANEL_PUBLIC_OK`
      : `systemctl is-active --quiet x-ui; ss -ltnH | grep -E '127\\.0\\.0\\.1:${panelPort}[[:space:]]'; if ss -ltnH | grep -E '(^|[[:space:]])(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' >/dev/null; then echo PANEL_PUBLIC=yes; exit 9; fi; ${subscriptionCheck} echo PANEL_PRIVATE=yes`;
    const { stdout } = await this.ssh.exec(main.id, script, 30000);
    const marker = panelPublic ? 'PANEL_PUBLIC_OK' : 'PANEL_PRIVATE=yes';
    if (!stdout.includes(marker)) throw new Error(panelPublic
      ? 'Не удалось подтвердить публичный HTTPS-bind панели 3x-ui и разрешение порта в UFW.'
      : 'Не удалось подтвердить loopback-only bind панели 3x-ui или закрытие порта подписок.');
  }

  /**
   * Read-only check that a previously ready cascade is still in a consistent
   * working state after an unconfirmed Stage 3 rollback. Unlike the Stage 2
   * baseline it expects the client inbound/listener/firewall to be active and
   * accepts both legacy RAW and current TCP transport.
   */
  private async verifyReadyBaseline(
    main: ServerRecord,
    clientPort: number,
    clientSni: string,
    panelPort: number,
    expectedAux: { host: string; port: number; uuid: string; publicKey: string; shortId: string; sni: string },
    snapshot: DeploymentSecrets
  ): Promise<void> {
    const panelPublic = snapshot.panelPublic !== undefined;
    const firewall = await this.ssh.exec(main.id, buildMainClientFirewallVerificationScript(clientPort), 15000);
    if (!firewall.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_OK=1')) {
      throw new Error('Firewall MAIN не подтвердил публичный TCP-порт клиента.');
    }
    await this.verifyMainClientListener(main, clientPort);
    let subscriptionPort = 0;
    await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const panelSettings = await api.getPanelSettings();
      if (panelSettings.subEnable !== false) throw new Error('Сервер подписок 3x-ui включён; готовое состояние MAIN не подтверждено.');
      subscriptionPort = Number(panelSettings.subPort ?? 0);
      const inbounds = await api.listInbounds();
      const managed = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!managed) throw new Error('Управляемый inbound MAIN не найден.');
      if (managed.enable !== true) throw new Error('Управляемый inbound MAIN выключен; ранее готовое состояние не подтверждено.');
      const targetHost = readValidatedManagedInboundTarget(managed);
      assertManagedInboundIdentityCompatible(managed as Record<string, unknown>, {
        port: clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId, sni: clientSni,
        targetHost, enabled: true
      });
      verifyMainAuxOutbound(await api.getAssembledConfig(), expectedAux);
    });
    await this.verifyMainPanelPrivate(main, panelPort, subscriptionPort, panelPublic);
  }

  /**
   * Read-only check that MAIN still matches the Stage 2 baseline. Used to
   * recover from a legacy unconfirmed rollback without touching the servers.
   */
  private async verifyStage2Baseline(
    main: ServerRecord,
    clientPort: number,
    clientSni: string,
    panelPort: number,
    expectedAux: { host: string; port: number; uuid: string; publicKey: string; shortId: string; sni: string },
    snapshot: DeploymentSecrets
  ): Promise<void> {
    const panelPublic = snapshot.panelPublic !== undefined;
    await this.verifyMainStageIsolation(main, clientPort, panelPort, panelPublic);
    await this.verifyMainPanelPrivate(main, panelPort, 0, panelPublic);
    await this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      const inbounds = await api.listInbounds();
      const managed = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!managed) throw new Error('Управляемый inbound MAIN не найден.');
      const targetHost = readValidatedManagedInboundTarget(managed);
      assertManagedInboundIdentityCompatible(managed as Record<string, unknown>, {
        port: clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId, sni: clientSni,
        targetHost, enabled: false
      });
      verifyMainAuxOutbound(await api.getAssembledConfig(), expectedAux);
    });
  }

  private async verifyFirewall(main: ServerRecord, aux: ServerRecord, clientPort: number, auxPort: number, panelPort: number, mainIp: string): Promise<void> {
    const mainCheck = await this.ssh.exec(main.id, `ufw status | grep -F ${shellQuote(`${clientPort}/tcp`)} >/dev/null; ! ufw status | grep -F ${shellQuote(`${panelPort}/tcp`)} | grep -q ALLOW; ufw status | grep -q 'Status: active'`, 15000);
    if (mainCheck.code !== 0) throw new Error('Firewall MAIN не подтверждает разрешённый клиентский порт и закрытую панель.');
    const auxCheck = await this.ssh.exec(aux.id, `ufw status | grep -F ${shellQuote(`${mainIp}`)} | grep -F ${shellQuote(`${auxPort}/tcp`)} >/dev/null; ufw status | grep -q 'Status: active'`, 15000);
    if (auxCheck.code !== 0) throw new Error('Firewall AUX не подтверждает ограничение VPN-порта адресом MAIN.');
  }

  private async rebootIfRequired(server: ServerRecord, pollMs = 5000, timeoutMs = 5 * 60 * 1000): Promise<void> {
    const check = await this.ssh.exec(server.id, 'test -f /var/run/reboot-required && echo REBOOT=yes || echo REBOOT=no', 12000);
    if (!check.stdout.includes('REBOOT=yes')) return;
    const before = await this.ssh.exec(server.id, 'cat /proc/sys/kernel/random/boot_id', 12000);
    const previousBootId = before.stdout.trim().split(/\s+/)[0] ?? '';
    if (!previousBootId) {
      throw new Error(`Не удалось определить boot_id ${server.role.toUpperCase()} перед перезагрузкой; перезагрузка не запущена.`);
    }
    this.emit(`reboot-${server.role}`, 'warning', `Перезагружаю ${server.role.toUpperCase()} после обновлений. Второй сервер пока не трогаю.`);
    await this.ssh.exec(server.id, `nohup bash -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &`, 10000);
    const deadline = Date.now() + timeoutMs;
    // An SSH connection attempt can still succeed while shutdown is in
    // progress. Do not continue deployment until the kernel boot_id changes,
    // otherwise the next long-running script may be cut off by the reboot.
    while (Date.now() < deadline) {
      await delay(pollMs);
      try {
        const current = await this.ssh.exec(server.id, 'cat /proc/sys/kernel/random/boot_id', 10000);
        const currentBootId = current.stdout.trim().split(/\s+/)[0] ?? '';
        if (currentBootId && currentBootId !== previousBootId) {
          this.store.updateServerStatus(server.id, 'ready');
          this.emit(`reboot-${server.role}`, 'success', `${server.role.toUpperCase()} снова доступен по SSH после перезагрузки.`);
          return;
        }
      } catch {
        // The server is shutting down or booting; keep waiting for a new boot_id.
      }
    }
    throw new Error(`${server.role.toUpperCase()} не вернулся по SSH с новым boot_id в течение ${Math.round(timeoutMs / 1000)} с после перезагрузки. Проверьте консоль провайдера.`);
  }

  private async resolvePeerIp(main: ServerRecord, aux: ServerRecord): Promise<string> {
    if (isIP(main.host)) return main.host;
    const host = main.host.replace(/[^a-zA-Z0-9.:-]/g, '');
    const { stdout } = await this.ssh.exec(aux.id, `getent ahostsv4 ${shellQuote(host)} | awk 'NR==1 {print $1}'`, 30000);
    const ip = stdout.trim().split(/\s+/)[0] ?? '';
    if (!isIP(ip)) throw new Error(`Не удалось определить IP-адрес MAIN (${main.host}) с AUX. Firewall AUX не будет открыт без точного адреса.`);
    return ip;
  }

  private assertPreflight(server: ServerRecord, report: Awaited<ReturnType<SshService['preflight']>>): void {
    if (!report.ok) {
      const details = report.checks.filter((item) => item.ok === false).map((item) => `${item.label}: ${item.value}`).join('; ');
      throw new Error(`Preflight ${server.label} не пройден. ${details || 'Проверьте Ubuntu 24.04, архитектуру и ресурсы.'}`);
    }
    if (report.osId !== 'ubuntu' || report.osVersion !== '24.04') throw new Error(`${server.label}: для автоматического деплоя требуется Ubuntu Server 24.04 LTS.`);
  }

  private async assertPortAvailable(serverId: string, report: Awaited<ReturnType<SshService['preflight']>>, port: number, label: string, allowedOwners: string[]): Promise<void> {
    if (!report.listeningPorts?.includes(String(port))) return;
    const { stdout } = await this.ssh.exec(serverId, `ss -ltnp 'sport = :${port}' 2>/dev/null || true`, 30000);
    const owners = allowedOwners.some((owner) => stdout.toLowerCase().includes(owner));
    if (!owners) throw new Error(`${label} ${port} уже слушается неизвестным процессом. Автоматически останавливать стороннюю службу небезопасно.`);
  }

  private requireServer(id: string): ServerRecord {
    const server = this.store.getServer(id);
    if (!server) throw new Error(`Сервер ${id} не найден.`);
    return server;
  }

  private emit(step: string, status: DeployProgress['status'], message: string): void {
    this.onProgress({ step, status, message, at: Date.now() });
  }
}

function createRealityKeys(): { privateKey: string; publicKey: string } {
  const pair = crypto.generateKeyPairSync('x25519');
  const privateDer = pair.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
  const publicDer = pair.publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  return {
    privateKey: privateDer.subarray(-32).toString('base64url'),
    publicKey: publicDer.subarray(-32).toString('base64url')
  };
}

function assertTls13H2(output: string, sni: string): void {
  if (!/Protocol\s*:\s*TLSv1\.3|New, TLSv1\.3|TLSv1\.3/i.test(output)) throw new Error(`TLS 1.3 handshake с SNI ${sni} не подтверждён. Проверьте доступность dest:443 и выбранный SNI.`);
  if (!/ALPN protocol:\s*h2|ALPN:\s*h2/i.test(output)) throw new Error(`SNI ${sni} не подтвердил ALPN h2. Выберите другой SNI в настройках каскада.`);
}

function recordValue(value: unknown): Record<string, any> {
  if (typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, any> : {};
    } catch { return {}; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {};
}

function readManagedInboundSni(inbound: PanelInbound): string {
  const stream = recordValue(inbound.streamSettings);
  const reality = recordValue(stream.realitySettings);
  const target = String(reality.target ?? reality.dest ?? '').replace(/:443$/, '');
  const names = Array.isArray(reality.serverNames) ? reality.serverNames.map(String) : [];
  // The cover target may legitimately differ from the accepted client SNI.
  return names[0] ?? target;
}

function readManagedInboundTarget(inbound: PanelInbound | Record<string, unknown>): string {
  const stream = recordValue(inbound.streamSettings);
  const reality = recordValue(stream.realitySettings);
  return String(reality.target ?? reality.dest ?? '').replace(/:443$/, '');
}

function readValidatedManagedInboundTarget(inbound: PanelInbound | Record<string, unknown>): string {
  const raw = readManagedInboundTarget(inbound).trim().toLowerCase();
  const parsed = sniHostnameSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`Управляемый inbound MAIN содержит некорректный Reality cover target (${raw.slice(0, 120) || 'не задан'}). Автоматическое изменение остановлено.`);
  }
  return parsed.data;
}

function readAuxInboundSni(config: Record<string, unknown>): string {
  const inbounds = Array.isArray(config.inbounds) ? config.inbounds as Array<Record<string, unknown>> : [];
  const matches = inbounds.filter((item) => item.tag === 'in-reality' && item.protocol === 'vless');
  if (matches.length !== 1) return '';
  const stream = recordValue(matches[0]!.streamSettings);
  const reality = recordValue(stream.realitySettings);
  const target = String(reality.target ?? reality.dest ?? '');
  const fromTarget = target.replace(/:443$/, '');
  const names = Array.isArray(reality.serverNames) ? reality.serverNames.map(String) : [];
  return fromTarget && names.includes(fromTarget) ? fromTarget : '';
}

function readAuxOutboundSni(config: Record<string, unknown>): string {
  const outbounds = Array.isArray(config.outbounds) ? config.outbounds as Array<Record<string, unknown>> : [];
  const matches = outbounds.filter((item) => item.tag === 'aux' && item.protocol === 'vless');
  if (matches.length !== 1) return '';
  const stream = recordValue(matches[0]!.streamSettings);
  const reality = recordValue(stream.realitySettings);
  return typeof reality.serverName === 'string' ? reality.serverName : '';
}

function compareVersions(left: string, right: string): number {
  const parse = (value: string) => value.replace(/^v/, '').split('.').map((part) => Number(part));
  const a = parse(left);
  const b = parse(right);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const difference = (a[i] ?? 0) - (b[i] ?? 0);
    if (difference !== 0) return difference > 0 ? 1 : -1;
  }
  return 0;
}

function formatAuxScriptFailure(
  title: string,
  result: { stdout: string; stderr: string; code: number | null }
): string {
  const combined = `${result.stderr}\n${result.stdout}`;
  const failedStep = combined.match(/CASCADE_FAILED_STEP=([^\r\n]+)/)?.[1]?.trim();
  const clean = (value: string): string => {
    const normalized = safeError(value.replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '').trim());
    const limit = 6000;
    return normalized.length > limit ? `…(показан конец вывода)\n${normalized.slice(-limit)}` : normalized;
  };
  const stderr = clean(result.stderr);
  const stdout = clean(result.stdout);
  return [
    title,
    failedStep ? `Этап: ${failedStep}` : '',
    `Код завершения: ${result.code ?? 'не получен'}`,
    stderr ? `stderr:\n${stderr}` : '',
    stdout ? `stdout:\n${stdout}` : '',
    !stderr && !stdout ? 'Удалённая команда не вернула диагностический вывод.' : '',
    result.code === null ? 'SSH-соединение прервано до получения кода завершения (возможно, сервер перезагрузился).' : ''
  ].filter(Boolean).join('\n\n');
}

function formatAuxInstallFailure(result: { stdout: string; stderr: string; code: number | null }): string {
  return formatAuxScriptFailure('Не удалось установить Xray на AUX.', result);
}

function shellQuote(value: string): string { return `'${value.replace(/'/g, `'\\''`)}'`; }
function delay(ms: number): Promise<void> { return new Promise((resolve) => setTimeout(resolve, ms)); }
/** Client-facing address: the public DNS name when configured, otherwise the SSH host. */
function clientHost(main: ServerRecord): string {
  return main.publicHost?.trim() || main.host;
}

function throwError(message: string): never {
  throw new Error(message);
}

function safeError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/vless:\/\/\S+/gi, '[ссылка скрыта]').replace(/(password|privateKey|token|cookie|uuid|shortId)\s*[=:]\s*[^\s,;]+/gi, '$1=[скрыто]');
}
