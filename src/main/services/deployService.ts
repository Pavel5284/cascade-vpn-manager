import crypto, { randomBytes, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import QRCode from 'qrcode';
import type { AuxDeployState, MainDeployState, CascadeRecord, CascadeSettings, CoverAutoEvent, CoverAutoStatus, DeployInfo, DeployInspection, DeployProgress, DeployResult, ClientUsageEvent, ManagedClientDetails, ManagedClientPatch, ManagedClientStats, ManagedClientSummary, PanelAccess, Stage3DeployState, ServerRecord, SniProbeResult, SniTarget } from '@shared/types';
import { resolveCoverTargetCandidates } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { SshService } from './sshService';
import { PanelApiClient, type PanelClientIpInfo, type PanelClientTraffic, type PanelInbound } from './panelApiClient';
import { normalizeClientIp, normalizeClientIpSeenAt } from '../builders/clientIpLog';
import { buildHardeningScript } from '../builders/hardening';
import { buildAuxAllowNewMainScript, buildAuxFirewallVerificationScript, buildAuxRemoveStaleMainScript, buildMainClientFirewallApplyScript, buildMainClientFirewallRollbackScript, buildMainClientFirewallVerificationScript } from '../builders/ufw';
import { buildAuxXrayConfig, buildAuxConfigApplyScript, replaceAuxInboundSni, serializeXrayConfig } from '../builders/xrayAux';
import { assertMainTemplateReady, assertManagedInboundCompatible, assertManagedInboundIdentityCompatible, buildAuxOutbound, buildClientInbound, buildVisionCompatibleClientInboundUpdate, mergeMainAuxOutbound, mergeMainTemplate, replaceAuxOutboundSni, replaceManagedClientInboundSni, replaceManagedClientInboundTarget, resolveManagedClientBaselineFlow, restoreStage3DnsBaseline, verifyAssembledMainConfig, verifyManagedClientRuntimeFlow, verifyMainAuxOutbound } from '../builders/mainCascade';
import { buildVlessShareLink } from '../builders/shareLink';
import { buildSniProbeScript, parseSniProbeOutput } from '../builders/sniProbe';
import { buildMainCascadeE2eScript, isIpv4Address } from '../builders/mainE2e';
import { COVER_AUTO_AGENT_VERSION, buildCoverAutoAgentScript, buildCoverAutoConfig, buildCoverAutoE2eScript, buildCoverAutoEventScript, buildCoverAutoGenericProbeScript, buildCoverAutoInstallScript, buildCoverAutoStatusScript, buildCoverAutoUninstallScript, buildCoverPoolBody, buildCoverPoolSyncScript } from '../builders/coverAuto';
import { sniHostnameSchema } from '@shared/schemas';

const XRAY_VERSION = 'v26.11.9';
const XUI_VERSION = 'v3.12.0';
const XUI_INSTALL_URL = 'https://raw.githubusercontent.com/MHSanaei/3x-ui/v3.12.0/install.sh';
const XRAY_INSTALL_URL = 'https://github.com/XTLS/Xray-install/raw/main/install-release.sh';
export const DEPLOY_SECRET_PREFIX = 'cascade-deploy-';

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

export class DeployService {
  private readonly agentUpdating = new Set<string>();
  private readonly agentUpdateAttempt = new Map<string, number>();
  private ipLogSyncInFlight = false;

  constructor(
    private readonly store: Store,
    private readonly ssh: SshService,
    private readonly secrets: SecretStore,
    private readonly onProgress: (progress: DeployProgress) => void = () => undefined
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
    if (server.role !== 'main' && server.role !== 'aux') {
      throw new Error('SNI можно проверять только с активного сервера MAIN или AUX.');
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
    if (server.role !== 'main' && server.role !== 'aux') throw new Error('Проверка SNI доступна только для MAIN или AUX.');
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
          if (!isIP(mainPeerIp)) throw new Error('Не удалось подтвердить публичный IP MAIN для проверки firewall AUX.');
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
          throw new Error(`Не удалось подтвердить уже применённую конфигурацию AUX в режиме проверки без изменений сервера. Полный Stage 1 автоматически не запускался. Причина: ${safeError(resumeError)}`);
        }
      }

      const report = await this.ssh.preflight(aux.id);
      this.assertPreflight(aux, report);
      const lowMemoryAux = (report.memoryMb ?? 0) < 900;
      if (lowMemoryAux && (report.swapMb ?? 0) < 512) {
        throw new Error('Low-Memory AUX требует минимум 512 MiB активного SWAP. Hardening и установка остановлены до изменений.');
      }
      await this.assertPortAvailable(aux.id, report, cascade.settings.auxPort, 'порт Xray AUX', ['xray']);

      // Resolve MAIN from AUX's point of view so UFW allows the actual source address.
      const mainPeerIp = await this.resolvePeerIp(main, aux);
      if (!isIP(mainPeerIp)) throw new Error('Не удалось получить достоверный IP MAIN. Порт AUX останется закрытым.');

      this.emit('aux-sni', 'running', `Проверяю SNI ${cascade.settings.auxSni} с AUX: DNS, TLS 1.3, h2 и сертификат. Сервер пока не изменяется.`);
      const sniProbe = await this.probeSni(aux.id, cascade.settings.auxSni);
      if (!sniProbe.ok) throw new Error(sniProbe.message);
      this.emit('aux-sni', 'success', sniProbe.message);

      this.emit('aux-hardening', 'running', 'Применяю харденинг только на AUX: парольный SSH сохраняется, VPN-порт разрешается только с IP MAIN.');
      const hardeningOutput = await this.ssh.applyScriptAndVerify(
        aux.id,
        buildHardeningScript(mainPeerIp, 'aux', cascade.settings.auxPort, true, lowMemoryAux),
        900000
      );
      if (!hardeningOutput.includes('CASCADE_HARDENING_OK')) throw new Error('Скрипт харденинга AUX не подтвердил завершение.');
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
      const failed: AuxDeployState = { ...state, status: 'incomplete', finishedAt: Date.now(), message };
      snapshot.auxStage = failed;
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

    const probeServer = target === 'client' ? main : aux;
    const probe = await this.probeSni(probeServer.id, sni);
    if (!probe.ok) throw new Error(`SNI не применён. ${probe.message}`);

    const secretRef = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const rawSnapshot = await this.secrets.get(secretRef);
    let snapshot: DeploymentSecrets | undefined;
    if (rawSnapshot) {
      try {
        const parsed = JSON.parse(rawSnapshot) as DeploymentSecrets;
        if (parsed.schema !== 1 || parsed.cascadeId !== cascade.id || parsed.mainServerId !== main.id || parsed.auxServerId !== aux.id) {
          throw new Error('Сохранённый снапшот развёртывания не соответствует текущей паре MAIN/AUX.');
        }
        snapshot = parsed;
      } catch (error) {
        throw new Error(`Не удалось безопасно прочитать снапшот развёртывания: ${safeError(error)}`);
      }
    }

    const mainReady = snapshot?.mainStage?.status === 'ready' || snapshot?.deployInfo?.status === 'ready';
    const auxReady = snapshot?.auxStage?.status === 'ready' || snapshot?.deployInfo?.status === 'ready';
    if (target === 'aux' && mainReady && !auxReady) {
      throw new Error('MAIN отмечен готовым, но AUX не подтверждён как готовый. SNI не изменён; сначала проверьте Stage 1 AUX.');
    }
    if (target === 'client' && mainReady) {
      if (!snapshot) throw new Error('Отсутствуют защищённые ключи приложения для обновления inbound MAIN.');
      const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
      await this.applyClientInboundSni(main, panelPort, snapshot, cascade.settings.clientSni, sni, cascade.settings.clientCoverTarget);
    }

    if (target === 'aux' && auxReady) {
      if (!snapshot) throw new Error('Отсутствуют защищённые ключи приложения для обновления AUX.');
      if (mainReady && !snapshot.mainStage && !snapshot.deployInfo) {
        throw new Error('MAIN отмечен готовым, но сведения панели 3x-ui отсутствуют. SNI AUX не изменён.');
      }
      const previousSni = cascade.settings.auxSni;
      const originalAuxConfig = await this.applyAuxInboundSni(aux, cascade.settings.auxPort, previousSni, sni);
      try {
        if (mainReady) {
          const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
          await this.applyMainAuxOutboundSni(main, aux, panelPort, snapshot, previousSni, sni);
        }
      } catch (mainError) {
        // Treat the two ends of MAIN → AUX as one change: if the outbound on MAIN
        // cannot be applied, make sure AUX is restored to the previous value too.
        const originalAuxSni = readAuxInboundSni(originalAuxConfig);
        if (originalAuxSni !== previousSni) {
          try {
            const rollbackConfig = originalAuxSni === sni
              ? replaceAuxInboundSni(originalAuxConfig, previousSni)
              : originalAuxConfig;
            await this.restoreAuxInboundConfig(aux, cascade.settings.auxPort, rollbackConfig, previousSni);
          } catch (rollbackError) {
            throw new Error(`MAIN не принял новое значение SNI (${safeError(mainError)}); откат AUX тоже не подтверждён (${safeError(rollbackError)}). Проверьте оба сервера, прежде чем повторять изменение.`);
          }
        }
        throw mainError;
      }
      if (snapshot.auxStage?.status === 'ready') {
        snapshot.auxStage = { ...snapshot.auxStage, sni, message: `AUX готов; SNI изменён на ${sni} и проверен.` };
      }
    }

    const nextSettings = { ...cascade.settings, [target === 'client' ? 'clientSni' : 'auxSni']: sni };
    if (snapshot) {
      if (target === 'client' && snapshot.deployInfo) {
        snapshot.deployInfo = {
          ...snapshot.deployInfo,
          clientLink: buildVlessShareLink({
            uuid: snapshot.clientUuid, host: clientHost(main), port: cascade.settings.clientPort,
            publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
            sni, remark: 'first'
          }),
          note: `${snapshot.deployInfo.note} SNI клиентского inbound MAIN: ${sni}.`
        };
        snapshot.deployInfo.clientQr = await QRCode.toDataURL(snapshot.deployInfo.clientLink, {
          errorCorrectionLevel: 'M', margin: 1, width: 360
        });
      }
      await this.secrets.put(JSON.stringify(snapshot), secretRef);
    }

    const saved = this.store.saveCascade(main.id, aux.id, nextSettings);
    this.store.updateCascadeStatus(saved.id, cascade.status);
    const updated = this.store.getCascade();
    if (!updated) throw new Error('SNI применён, но не удалось перечитать сохранённые настройки каскада.');
    const side = target === 'client' ? 'клиентского inbound MAIN' : 'связки MAIN → AUX';
    const remoteApplied = target === 'client' ? mainReady : auxReady;
    const message = remoteApplied
      ? `SNI ${side} изменён на ${sni}; резервные копии конфигураций сохранены.`
      : `SNI ${side} сохранён: ${sni}. Серверная конфигурация будет создана с этим значением при деплое.`;
    this.store.addEvent('success', 'Изменение SNI', message);
    this.emit('sni-updated', 'success', message);
    if (target === 'client') {
      await this.appendCoverAutoEvent({
        ts: Date.now(), action: 'switch',
        from: cascade.settings.clientSni, to: sni, ok: null,
        reason: 'ручное изменение SNI клиента из мастера'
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
      // restore a flow that a RAW inbound cannot hold. Re-check the real Stage 2
      // baseline read-only: if MAIN is still isolated and the managed inbound is
      // disabled, a retry is safe and the stale block must not be permanent.
      try {
        await this.verifyStage2Baseline(main, cascade.settings.clientPort, cascade.settings.clientSni, mainStage.panelPort, expectedAux, snapshot);
      } catch (error) {
        throw new Error(`Предыдущий Stage 3 завершился без подтверждённого отката, и повторная read-only проверка не подтвердила базовое состояние Stage 2. MAIN не изменялся. Причина: ${safeError(error)}`);
      }
      const recovered: Stage3DeployState = {
        ...previousStage, rollbackConfirmed: true,
        message: `${previousStage.message} Повторная read-only проверка подтвердила базовое состояние Stage 2; повторный запуск Stage 3 разрешён.`
      };
      snapshot.stage3 = recovered;
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
      this.store.addEvent('warning', 'Stage 3: состояние MAIN проверено', recovered.message);
      this.emit('stage3-preflight', 'running', 'Подтверждено базовое состояние Stage 2. Повторно выполняю Stage 3 без переустановки этапов 1 и 2.');
    }

    if (previousStage?.status === 'ready' && previousStage.settingsHash === settingsHash) {
      this.emit('stage3-verify', 'running', 'Stage 3 уже применён. Выполняю read-only проверку маршрутизации, firewall и реального Reality-подключения через AUX.');
      try {
        const mainIp = await this.resolvePeerIp(main, aux);
        await this.verifyStage3Current(main, aux, cascade.settings, snapshot, expectedAux, mainIp);
        this.emit('stage3-complete', 'success', previousStage.message);
        return previousStage;
      } catch (error) {
        const failed: Stage3DeployState = {
          ...previousStage, status: 'incomplete', finishedAt: Date.now(), rollbackConfirmed: true,
          message: `Проверка ранее применённого Stage 3 не пройдена; серверы не изменялись. Причина: ${safeError(error)}`
        };
        snapshot.stage3 = failed;
        await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
        this.store.updateCascadeStatus(cascade.id, 'incomplete');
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
    snapshot.stage3 = state;
    await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    this.store.updateCascadeStatus(cascade.id, 'deploying');

    let stage3Backup: Stage3Backup | undefined;
    let templateApplyAttempted = false;
    let inboundUpdateAttempted = false;
    let inboundProfileUpdateAttempted = false;
    let clientFlowUpdateAttempted = false;
    let firewallApplyAttempted = false;
    const wasPreviouslyReady = previousStage?.status === 'ready' ||
      (previousStage?.status === 'incomplete' && snapshot.deployInfo?.status === 'ready');
    let mainIpAsSeenByAux = '';

    try {
      this.emit('stage3-preflight', 'running', 'Проверяю оба VPS, готовность Xray/AUX, loopback-панель MAIN и исходные ограничения Stage 2.');
      const [mainReport, auxReport] = await Promise.all([this.ssh.preflight(main.id), this.ssh.preflight(aux.id)]);
      this.assertPreflight(main, mainReport);
      this.assertPreflight(aux, auxReport);
      mainIpAsSeenByAux = await this.resolvePeerIp(main, aux);
      if (!isIP(mainIpAsSeenByAux)) throw new Error('Не удалось достоверно определить публичный IP MAIN для проверки AUX firewall.');
      await this.verifyAux(aux, cascade.settings.auxPort);
      await this.verifyAuxFirewall(aux, mainIpAsSeenByAux, cascade.settings.auxPort);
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
        if (!wasPreviouslyReady && inbound.enable !== false) {
          throw new Error('Клиентский inbound MAIN неожиданно включён до Stage 3. Автоматическое изменение остановлено.');
        }
        if (wasPreviouslyReady && inbound.enable !== true) {
          throw new Error('Stage 3 ранее был готов, но управляемый inbound неожиданно выключен. Проверьте MAIN вручную.');
        }
        const managedInbound = inbound as Record<string, unknown>;
        const managedInboundId = Number(inbound.id);
        // Stage 2 builds new inbounds as TCP, but 0.1.23/0.1.24 created RAW.
        // Allow only this known legacy transport here; Stage 3 upgrades it below.
        assertManagedInboundIdentityCompatible(managedInbound, {
          port: cascade.settings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
          shortId: snapshot.clientShortId, sni: cascade.settings.clientSni, enabled: inbound.enable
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
        await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);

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
          shortId: snapshot.clientShortId, sni: cascade.settings.clientSni, enabled: migratedInbound.enable,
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
          await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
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

        if (inbound.enable !== true) {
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
        firewallApplyAttempted = true;
        const firewallResult = await this.ssh.execScript(main.id, buildMainClientFirewallApplyScript(cascade.settings.clientPort), 20000, { allowNonZeroExit: true });
        if (firewallResult.code !== 0 || !firewallResult.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_OK=1')) {
          throw new Error(formatAuxScriptFailure('Не удалось безопасно открыть клиентский TCP-порт MAIN.', firewallResult));
        }
      }

      this.emit('stage3-e2e', 'running', 'Проверяю реальное подключение: временный Xray-клиент на MAIN подключается к loopback inbound MAIN по Reality, а запрос проходит через outbound AUX.');
      const runtime = await this.verifyStage3Current(main, aux, cascade.settings, snapshot, expectedAux, mainIpAsSeenByAux);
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
      const ready: Stage3DeployState = {
        ...state, status: 'ready', finishedAt: Date.now(), rollbackConfirmed: true,
        message: `Stage 3 завершён. Клиентский порт ${cascade.settings.clientPort}/tcp открыт; клиентский Reality inbound включён; MAIN → AUX E2E пройден (внешний IP ${runtime.clientChainIp}).`
      };
      snapshot.stage3 = ready;
      snapshot.stage3Backup = stage3Backup;
      snapshot.deployInfo = info;
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
      this.store.updateCascadeStatus(cascade.id, 'ready');
      this.store.updateServerStatus(main.id, 'ready');
      this.store.updateServerStatus(aux.id, 'ready');
      this.store.addEvent('success', 'Этап 3 завершён: каскад активирован', ready.message);
      this.emit('stage3-complete', 'success', ready.message);
      await this.syncClientShareAddress();
      return ready;
    } catch (error) {
      const originalMessage = safeError(error);
      const rollbackErrors: string[] = [];

      if (firewallApplyAttempted && !wasPreviouslyReady) {
        try {
          const result = await this.ssh.execScript(main.id, buildMainClientFirewallRollbackScript(cascade.settings.clientPort), 20000, { allowNonZeroExit: true });
          if (result.code !== 0 || !result.stdout.includes('CASCADE_MAIN_CLIENT_FIREWALL_ROLLED_BACK=1')) {
            throw new Error(formatAuxScriptFailure('Откат клиентского firewall MAIN не подтверждён.', result));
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
            assertManagedInboundIdentityCompatible(restoredInbound as Record<string, unknown>, {
              port: stage3Backup!.settings.clientPort, uuid: snapshot.clientUuid,
              privateKey: snapshot.clientPrivateKey, shortId: snapshot.clientShortId,
              sni: stage3Backup!.settings.clientSni,
              targetHost: stage3Backup!.settings.clientCoverTarget ?? stage3Backup!.settings.clientSni,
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
          if (wasPreviouslyReady) {
            await this.verifyStage3Current(main, aux, stage3Backup.settings, snapshot, {
              host: aux.host, port: stage3Backup.settings.auxPort, uuid: snapshot.auxUuid,
              publicKey: snapshot.auxPublicKey, shortId: snapshot.auxShortId, sni: stage3Backup.settings.auxSni
            }, await this.resolvePeerIp(main, aux));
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
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
      this.store.updateCascadeStatus(cascade.id, wasPreviouslyReady && rollbackConfirmed ? 'ready' : 'incomplete');
      if (!rollbackConfirmed) this.store.updateServerStatus(main.id, 'degraded', failureMessage);
      this.store.addEvent(rollbackConfirmed ? 'warning' : 'error', 'Этап 3 не завершён', failureMessage);
      this.emit('stage3-failed', rollbackConfirmed ? 'warning' : 'error', failureMessage);
      throw new Error(failureMessage);
    }
  }

  /**
   * Replace the active MAIN with another trusted server. Client Reality keys
   * and the AUX credentials are reused, so existing client links remain valid
   * whenever they already point at a public domain. The old MAIN is retired.
   */
  async replaceMainServer(newMainId: string, runHardening = true): Promise<{ main: MainDeployState; stage3: Stage3DeployState }> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию каскада.');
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
    if (panelPort !== configuredPanelPort) this.store.saveCascade(main.id, aux.id, settings);

    const startedAt = Date.now();
    const state: MainDeployState = {
      status: 'running',
      version: XUI_VERSION,
      host: main.host,
      panelPort,
      clientPort,
      startedAt,
      message: 'Выполняется Stage 2 — подготовка MAIN.'
    };
    snapshot.mainStage = state;
    await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
    this.store.updateServerStatus(main.id, 'provisioning');
    this.emit('main-preflight', 'running', 'Проверяю MAIN и повторно проверяю готовность AUX.');

    try {
      const [mainReport, auxReport] = await Promise.all([
        this.ssh.preflight(main.id),
        this.ssh.preflight(aux.id)
      ]);
      this.assertPreflight(main, mainReport);
      this.assertPreflight(aux, auxReport);
      this.emit('main-client-sni', 'running', `Проверяю SNI ${settings.clientSni} с MAIN до установки панели и изменения конфигурации.`);
      const clientSniProbe = await this.probeSni(main.id, settings.clientSni);
      if (!clientSniProbe.ok) throw new Error(clientSniProbe.message);
      this.emit('main-client-sni', 'success', clientSniProbe.message);
      await this.verifyAux(aux, settings.auxPort);

      const mainIpAsSeenByAux = await this.resolvePeerIp(main, aux);
      const auxIpAsSeenByMain = await this.resolvePeerIp(aux, main);
      if (!isIP(mainIpAsSeenByAux) || !isIP(auxIpAsSeenByMain)) {
        throw new Error('Не удалось достоверно определить публичные IP обоих узлов. Stage 2 остановлен до изменений MAIN.');
      }
      await this.verifyAuxFirewall(aux, mainIpAsSeenByAux, settings.auxPort);

      await this.assertPortAvailable(main.id, mainReport, panelPort, 'Порт панели 3x-ui', ['x-ui']);
      await this.assertPortAvailable(main.id, mainReport, clientPort, 'Клиентский порт MAIN', []);
      await this.assertMainStagePortsClosed(main, clientPort, panelPort);

      this.emit('main-hardening', 'running', 'Применяю Hardening MAIN без открытия клиентского порта.');
      const hardeningOutput = await this.ssh.applyScriptAndVerify(
        main.id,
        buildHardeningScript(auxIpAsSeenByMain, 'main', clientPort, false),
        900000
      );
      if (!hardeningOutput.includes('CASCADE_HARDENING_OK')) throw new Error('Hardening MAIN не подтвердил завершение.');
      await this.rebootIfRequired(main);

      this.emit('main-install', 'running', `Устанавливаю 3x-ui ${XUI_VERSION} на MAIN с loopback-only панелью.`);
      await this.installMain(main, panelPort, snapshot);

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
          await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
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

      await this.verifyMainPanelPrivate(main, panelPort, subscriptionPort);
      await this.verifyMainStageIsolation(main, clientPort, panelPort);

      const ready: MainDeployState = {
        ...state,
        status: 'ready',
        finishedAt: Date.now(),
        message: `MAIN подготовлен: 3x-ui ${XUI_VERSION}, Xray ${XRAY_VERSION}. Панель доступна только через SSH-туннель; клиентский inbound выключен, клиентский порт закрыт до Stage 3.`
      };
      snapshot.mainStage = ready;
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`);
      this.store.updateServerStatus(main.id, 'ready');
      this.store.updateCascadeStatus(cascade.id, 'incomplete');
      this.store.addEvent('success', 'Этап 2 завершён: MAIN', ready.message);
      this.emit('main-complete', 'success', ready.message);
      return ready;
    } catch (error) {
      const message = safeError(error);
      const failed: MainDeployState = { ...state, status: 'incomplete', finishedAt: Date.now(), message };
      snapshot.mainStage = failed;
      await this.secrets.put(JSON.stringify(snapshot), `${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
      this.store.updateServerStatus(main.id, 'degraded', message);
      this.store.updateCascadeStatus(cascade.id, 'incomplete');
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
      if (!hardened.ok) throw new Error(`Харденинг не завершён: ${hardened.results.find((r) => !r.ok)?.message ?? 'неизвестная ошибка'}`);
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
      if (!assembled) throw new Error('Не удалось получить активную конфигурацию Xray MAIN после применения шаблона.');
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

  /** Open an authenticated 3x-ui API session through the SSH tunnel. */
  private async withMainPanelApi<T>(fn: (api: PanelApiClient, snapshot: DeploymentSecrets, main: ServerRecord) => Promise<T>): Promise<T> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    if (main.role !== 'main') throw new Error('Управление клиентами доступно только на MAIN.');
    if (!main.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key MAIN.');
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const raw = await this.secrets.get(ref);
    if (!raw) throw new Error('Защищённый снапшот каскада не найден. Сначала завершите Stage 3.');
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== main.id) {
      throw new Error('Снапшот каскада не соответствует текущим серверам.');
    }
    const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
    if (!Number.isInteger(panelPort) || panelPort < 20000 || panelPort > 60000) throw new Error('В снапшоте отсутствует корректный порт панели MAIN.');
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath) throw new Error('В снапшоте отсутствуют учётные данные панели MAIN.');
    return this.ssh.withLocalForward(main.id, panelPort, async (origin) => {
      const api = new PanelApiClient(origin, snapshot.panelWebBasePath, snapshot.panelUsername, snapshot.panelPassword);
      await api.login();
      return fn(api, snapshot, main);
    });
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
    return this.withMainPanelApi(async (api) => {
      const rows = await api.listClients();
      const online = await api.getOnlineClients().catch(() => [] as string[]);
      const onlineSet = new Set(online.map((email) => email.trim().toLowerCase()));
      return rows.map((row) => this.toManagedClient(row, onlineSet.has(String(row.email ?? '').trim().toLowerCase())));
    });
  }

  async getPanelClient(email: string): Promise<ManagedClientDetails> {
    return this.withMainPanelApi(async (api, snapshot, main) => {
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
      const link = buildVlessShareLink({
        uuid: summary.uuid, host: clientHost(main), port: snapshot.mainStage?.clientPort ?? 443,
        publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
        sni: this.store.getCascade()?.settings.clientSni ?? '', remark: summary.email
      });
      return { ...summary, publicKey: snapshot.clientPublicKey, shortId: snapshot.clientShortId,
        sni: this.store.getCascade()?.settings.clientSni ?? '', host: clientHost(main),
        clientPort: snapshot.mainStage?.clientPort ?? 443, link };
    });
  }

  async getPanelClientStats(email: string): Promise<ManagedClientStats> {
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
    });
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
        let grouped: Record<string, PanelClientIpInfo[]> = {};
        try { grouped = await api.getClientIpsByGuid(); }
        catch {
          grouped = {};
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
    await this.withMainPanelApi(async (api) => {
      const inbounds = await api.listInbounds();
      const managed = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!managed || !Number.isInteger(Number(managed.id)) || Number(managed.id) < 1) {
        throw new Error('Не найден управляемый inbound MAIN.');
      }
      await api.addClient(email, uuid, Number(managed.id), flow);
    });
    return this.getPanelClient(email);
  }

  async updatePanelClient(email: string, patch: ManagedClientPatch): Promise<void> {
    await this.withMainPanelApi(async (api) => api.updateClient(email, patch));
  }

  async setPanelClientEnabled(email: string, enabled: boolean): Promise<void> {
    await this.updatePanelClient(email, { enable: enabled });
  }

  async deletePanelClient(email: string): Promise<void> {
    await this.withMainPanelApi(async (api) => api.deleteClient(email));
    const cascadeId = this.store.getCascade()?.id;
    if (cascadeId) this.store.removeClientIpSessions(cascadeId, email);
  }

  /**
   * Switch the already deployed MAIN panel from loopback-only to direct HTTPS
   * access. Deliberately self-signed: the panel is already protected by a
   * random base path, a strong password and fail2ban. The provider firewall
   * must still allow the panel port from the outside.
   */
  async exposeMainPanel(): Promise<PanelAccess> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    if (main.role !== 'main') throw new Error('Панель можно открыть только на сервере MAIN.');
    if (!main.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key MAIN.');

    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const raw = await this.secrets.get(ref);
    if (!raw) throw new Error('Защищённый снапшот каскада не найден. Откройте прямой доступ после завершения Stage 2.');
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён. Прямой доступ к панели не изменён.'); }
    if (snapshot.schema !== 1 || snapshot.cascadeId !== cascade.id || snapshot.mainServerId !== main.id) {
      throw new Error('Снапшот каскада не соответствует текущим серверам. Прямой доступ к панели не изменён.');
    }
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
      const { stdout: certResult } = await this.ssh.exec(main.id, `set -Eeuo pipefail
systemctl is-active --quiet x-ui || { echo '3x-ui is not active' >&2; exit 11; }
cert_mode=self-signed
le_dir=/root/cert/ip
if [[ -s "$le_dir/fullchain.pem" && -s "$le_dir/privkey.pem" ]]; then
  cert_mode=letsencrypt-ip
elif command -v ss >/dev/null 2>&1 && ss -ltnH | grep -Eq '(:|\\]):80[[:space:]]'; then
  echo 'Port 80 busy; IP certificate skipped' >&2
else
  ufw allow 80/tcp >/dev/null 2>&1 || true
  if [[ ! -x ~/.acme.sh/acme.sh ]]; then
    curl -s https://get.acme.sh | sh >/dev/null 2>&1 || true
  fi
  if [[ -x ~/.acme.sh/acme.sh ]]; then
    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt --force >/dev/null 2>&1 || true
    if ~/.acme.sh/acme.sh --issue -d ${shellQuote(main.host)} --standalone --server letsencrypt --certificate-profile shortlived --days 6 --httpport 80 --force >/tmp/cascade-acme-ip.log 2>&1; then
      mkdir -p "$le_dir"
      if ~/.acme.sh/acme.sh --installcert --force -d ${shellQuote(main.host)} --key-file "$le_dir/privkey.pem" --fullchain-file "$le_dir/fullchain.pem" --reloadcmd 'systemctl restart x-ui' >/dev/null 2>&1; then
        ~/.acme.sh/acme.sh --upgrade --auto-upgrade >/dev/null 2>&1 || true
        chmod 600 "$le_dir/privkey.pem"
        chmod 644 "$le_dir/fullchain.pem"
        [[ -s "$le_dir/fullchain.pem" && -s "$le_dir/privkey.pem" ]] && cert_mode=letsencrypt-ip
      fi
    fi
  fi
fi
cert_file="$le_dir/fullchain.pem"
key_file="$le_dir/privkey.pem"
if [[ "$cert_mode" != letsencrypt-ip ]]; then
  cert_file=/etc/x-ui/cascade-panel.crt
  key_file=/etc/x-ui/cascade-panel.key
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \\
    -subj ${shellQuote(`/CN=${main.host}`)} -keyout "$key_file" -out "$cert_file" >/dev/null 2>&1
  chmod 600 "$key_file"
  chmod 644 "$cert_file"
fi
/usr/local/x-ui/x-ui setting -listenIP 0.0.0.0 >/dev/null
if ! /usr/local/x-ui/x-ui setting -webCert "$cert_file" -webCertKey "$key_file" >/dev/null 2>&1; then
  /usr/local/x-ui/x-ui cert -webCert "$cert_file" -webCertKey "$key_file" >/dev/null
fi
ufw allow ${panelPort}/tcp >/dev/null 2>&1 || true
systemctl restart x-ui
for i in $(seq 1 30); do
  ss -ltnH | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' >/dev/null && break
  sleep 1
done
if ! ss -ltnH | grep -E '(0\\.0\\.0\\.0|\\*|\\[::\\]):${panelPort}[[:space:]]' >/dev/null; then
  set +o pipefail
  active_state=$(systemctl is-active x-ui 2>/dev/null || echo unknown)
  listen_state=$(ss -ltnH | grep -F ":${panelPort}" | head -n 3 | tr '\n' ' ')
  listen_setting=$(/usr/local/x-ui/x-ui setting -getListen true 2>/dev/null | grep -E 'listenIP|^0\.0\.0\.0|^127\.' | tail -n 1 || true)
  cert_setting=$(/usr/local/x-ui/x-ui setting -getCert true 2>/dev/null | grep -E '^cert:|^key:' | tail -n 2 | tr '\n' ' ' || true)
  journal_error=$(journalctl -u x-ui -n 15 --no-pager 2>/dev/null | grep -Ei 'error|fail|panic|listen|cert' | tail -n 3 | tr '\n' ' ')
  echo "Panel not public: x-ui=$active_state listen=[$listen_state] setting=[$listen_setting] cert=[$cert_setting] journal=[$journal_error]" >&2
  exit 12
fi
code=$(curl -ksS -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:${panelPort}/${basePath}/ || true)
[[ "$code" == 200 || "$code" == 302 ]] || { echo "Panel HTTPS endpoint did not respond (HTTP \${code:-none})" >&2; exit 13; }
echo "PANEL_PUBLIC_OK mode=$cert_mode"`, 180000);
      certificate = /mode=letsencrypt-ip/.test(certResult) ? 'letsencrypt-ip' : 'self-signed';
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
    const warning = `Панель 3x-ui открыта для прямого HTTPS-доступа: ${url}. ${certNote} Не забудьте открыть TCP ${panelPort} в firewall провайдера, иначе доступ извне не будет работать.`;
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
    const probe = await this.ssh.exec(main.id, `if command -v x-ui >/dev/null 2>&1 || test -x /usr/local/x-ui/x-ui; then echo XUI_PRESENT=yes; else echo XUI_PRESENT=no; fi; if ss -ltnH | grep -E '[:.]${panelPort}[[:space:]]' >/dev/null; then echo PANEL_PORT_BUSY=yes; else echo PANEL_PORT_BUSY=no; fi`, 15000);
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
    const { stdout } = await this.ssh.exec(main.id, script, 15000);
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
    expectedAux: { host: string; port: number; uuid: string; publicKey: string; shortId: string; sni: string },
    mainIp: string
  ): Promise<{ auxEgressIp: string; clientChainIp: string }> {
    await this.verifyAux(aux, settings.auxPort);
    await this.verifyAuxFirewall(aux, mainIp, settings.auxPort);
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
      assertManagedInboundCompatible(inbound as Record<string, unknown>, {
        port: settings.clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId, sni: settings.clientSni,
        targetHost: settings.clientCoverTarget ?? settings.clientSni, enabled: true, network: 'tcp'
      });
      const assembled = await api.getAssembledConfig();
      verifyAssembledMainConfig(assembled, {
        clientPort: settings.clientPort, clientUuid: snapshot.clientUuid,
        clientShortId: snapshot.clientShortId, clientSni: settings.clientSni,
        clientTargetHost: settings.clientCoverTarget ?? settings.clientSni,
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
    const { stdout, stderr } = await this.ssh.exec(aux.id, `set -Eeuo pipefail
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

  private async verifyAuxFirewall(aux: ServerRecord, mainIp: string, auxPort: number): Promise<void> {
    const script = buildAuxFirewallVerificationScript(mainIp, auxPort);
    const { stdout } = await this.ssh.exec(aux.id, script, 15000);
    if (!stdout.includes('AUX_FIREWALL_OK')) throw new Error('Firewall AUX не подтверждён.');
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
    const main = this.requireServer(cascade.mainServerId);
    if (main.role !== 'main' || !main.hostKeyFingerprint) throw new Error('Cover target можно изменить только на подтверждённом MAIN.');
    // Restoring the original client SNI needs no probe: that domain was already known to work.
    if (target !== cascade.settings.clientSni) {
      const probe = await this.probeSni(main.id, target);
      if (!probe.ok) throw new Error(`Cover target не применён: ${probe.message}`);
    }
    const aux = this.requireServer(cascade.auxServerId);
    return this.withMainPanelApi(async (api, snapshot) => {
      const inbounds = await api.listInbounds();
      const current = inbounds.find((item) => item.remark === 'Cascade VPN Manager');
      if (!current || !Number.isInteger(Number(current.id)) || Number(current.id) < 1) {
        throw new Error('В 3x-ui не найден управляемый клиентский inbound. Cover target не изменён.');
      }
      const inboundId = Number(current.id);
      const sni = readManagedInboundSni(current);
      if (!sni || sni !== cascade.settings.clientSni) {
        throw new Error(`SNI в client inbound MAIN (${sni || 'не определён'}) не совпадает с сохранённым. Cover target не изменён.`);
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
        if (!verified) throw new Error('После изменения cover target inbound MAIN пропал из 3x-ui.');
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
            if (!rolledBack) throw new Error('inbound не найден после отката');
            assertManagedInboundCompatible(rolledBack as Record<string, unknown>, expectation(previousTarget));
          } catch (rollbackError) {
            throw new Error(`Cover target не подтверждён (${safeError(error)}); автоматический откат также не подтверждён (${safeError(rollbackError)}).`);
          }
        }
        throw error;
      }
      const nextSettings = { ...cascade.settings, clientCoverTarget: target };
      const saved = this.store.saveCascade(main.id, cascade.auxServerId, nextSettings);
      this.store.updateCascadeStatus(saved.id, cascade.status);
      this.store.addEvent('success', 'Cover target MAIN', `Reality target заменён на ${target}:443. SNI клиента ${sni}, UUID, ключи и shortId не изменены — клиентам обновлять ссылку не нужно.`);
      return { previousTarget, target, sni };
    });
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
    try {
      const base = candidatesOverride?.length
        ? [...new Set([
          cascade.settings.clientSni.trim().toLowerCase(),
          'timeweb.com',
          ...candidatesOverride.map((value) => value.trim().toLowerCase()).filter(Boolean)
        ])]
        : resolveCoverTargetCandidates(cascade.settings);
      const result = await this.ssh.execScript(main.id, buildCoverPoolSyncScript(base), 20000);
      if (!result.stdout.includes('CASCADE_COVER_POOL_SAVED=1')) throw new Error('сервер не подтвердил запись pool.json');
      return true;
    } catch (error) {
      this.store.addEvent('warning', 'Пул SNI на MAIN', `Не удалось сохранить пул на сервере: ${safeError(error)}`);
      return false;
    }
  }

  /** Install the server-side watchdog on MAIN. It keeps working with the app closed. */
  async installCoverAutoAgent(intervalSec: number, currentTargetOverride?: string): Promise<CoverAutoStatus> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Сначала сохраните конфигурацию MAIN и AUX в мастере «Новый каскад».');
    const main = this.requireServer(cascade.mainServerId);
    if (main.role !== 'main' || !main.hostKeyFingerprint) throw new Error('Агент устанавливается только на подтверждённый MAIN.');
    const aux = this.requireServer(cascade.auxServerId);
    const ref = `${DEPLOY_SECRET_PREFIX}${cascade.id}`;
    const raw = await this.secrets.get(ref);
    if (!raw) throw new Error('Защищённый снапшот каскада не найден. Сначала завершите Stage 3.');
    let snapshot: DeploymentSecrets;
    try { snapshot = JSON.parse(raw) as DeploymentSecrets; }
    catch { throw new Error('Защищённый снапшот каскада повреждён.'); }
    if (!snapshot.panelUsername || !snapshot.panelPassword || !snapshot.panelWebBasePath || !snapshot.clientUuid || !snapshot.clientPublicKey || !snapshot.clientShortId) {
      throw new Error('В снапшоте отсутствуют данные, необходимые для агента авто-замены.');
    }
    const panelPort = snapshot.mainStage?.panelPort ?? snapshot.deployInfo?.panelPort ?? cascade.settings.panelPort;
    if (!Number.isInteger(panelPort)) throw new Error('Не удалось определить порт панели MAIN.');
    const candidates = resolveCoverTargetCandidates(cascade.settings);
    const currentTarget = currentTargetOverride ?? cascade.settings.clientCoverTarget ?? cascade.settings.clientSni;
    const config = {
      panelPort,
      basePath: snapshot.panelWebBasePath,
      username: snapshot.panelUsername,
      password: snapshot.panelPassword,
      clientPort: snapshot.mainStage?.clientPort ?? cascade.settings.clientPort,
      clientUuid: snapshot.clientUuid,
      clientPublicKey: snapshot.clientPublicKey,
      clientShortId: snapshot.clientShortId,
      clientSni: cascade.settings.clientSni,
      originalTarget: cascade.settings.clientSni,
      currentTarget,
      auxHost: aux.host,
      candidates,
      intervalSec
    };
    const files: Record<string, string> = {
      'config.json': buildCoverAutoConfig(config),
      'pool.json': buildCoverPoolBody(candidates),
      'state.json': JSON.stringify({ currentTarget, originalTarget: cascade.settings.clientSni }, null, 2),
      'e2e.sh': buildCoverAutoE2eScript(config),
      'probe.sh': buildCoverAutoGenericProbeScript(),
      'agent.py': buildCoverAutoAgentScript()
    };
    const result = await this.ssh.execScript(main.id, buildCoverAutoInstallScript(files), 90000);
    if (!result.stdout.includes('CASCADE_COVER_AUTO_INSTALLED=1')) {
      throw new Error(`Установка агента на MAIN не подтверждена: ${safeError(result.stderr || result.stdout || 'нет ответа')}`);
    }
    const appSettings = this.store.getSettings();
    this.store.saveSettings({ ...appSettings, autoCoverTarget: false, serverSideCoverAuto: true });
    this.store.addEvent('success', 'Авто-замена cover target', `Агент установлен на MAIN. Проверка каждые ${intervalSec} с, без участия приложения.`);
    return this.getCoverAutoStatus();
  }

  async uninstallCoverAutoAgent(): Promise<CoverAutoStatus> {
    const cascade = this.store.getCascade();
    if (!cascade) throw new Error('Каскад не настроен.');
    const main = this.requireServer(cascade.mainServerId);
    const result = await this.ssh.execScript(main.id, buildCoverAutoUninstallScript(), 30000);
    if (!result.stdout.includes('CASCADE_COVER_AUTO_REMOVED=1')) {
      throw new Error(`Удаление агента с MAIN не подтверждено: ${safeError(result.stderr || result.stdout || 'нет ответа')}`);
    }
    const appSettings = this.store.getSettings();
    this.store.saveSettings({ ...appSettings, serverSideCoverAuto: false });
    this.store.addEvent('success', 'Авто-замена cover target', 'Агент удалён с MAIN.');
    return this.getCoverAutoStatus();
  }

  async getCoverAutoStatus(): Promise<CoverAutoStatus> {
    const empty: CoverAutoStatus = { installed: false, active: false, agentVersion: 0, originalTarget: '', currentTarget: '', events: [] };
    const cascade = this.store.getCascade();
    if (!cascade) return empty;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || !main.hostKeyFingerprint) return empty;
    const result = await this.ssh.execScript(main.id, buildCoverAutoStatusScript(), 20000, { allowNonZeroExit: true });
    const active = (result.stdout.match(/^CASCADE_AGENT_ACTIVE=(\S+)$/m)?.[1] ?? 'inactive') === 'active';
    const installed = (result.stdout.match(/^CASCADE_AGENT_INSTALLED=(\d+)$/m)?.[1] ?? '0') === '1';
    const agentVersion = Number(result.stdout.match(/^CASCADE_AGENT_VERSION=(\d+)$/m)?.[1] ?? 0);
    let state: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(result.stdout.match(/^CASCADE_AGENT_STATE=(.*)$/m)?.[1] ?? '{}');
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) state = parsed as Record<string, unknown>;
    } catch { /* keep empty state */ }
    const originalTarget = typeof state.originalTarget === 'string' ? state.originalTarget : cascade.settings.clientSni;
    const currentTarget = typeof state.currentTarget === 'string' ? state.currentTarget : (cascade.settings.clientCoverTarget ?? originalTarget);
    const eventsBlock = result.stdout.match(/CASCADE_AGENT_EVENTS_BEGIN\n([\s\S]*?)CASCADE_AGENT_EVENTS_END/)?.[1] ?? '';
    const events: CoverAutoEvent[] = [];
    for (const line of eventsBlock.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const parsed: unknown = JSON.parse(line);
        if (parsed && typeof parsed === 'object') {
          const item = parsed as Record<string, unknown>;
          const rawTs = Number(item.ts) || 0;
          events.push({
            ts: rawTs > 0 && rawTs < 1_000_000_000_000 ? rawTs * 1000 : rawTs,
            action: String(item.action ?? 'skip') as CoverAutoEvent['action'],
            from: String(item.from ?? ''),
            to: String(item.to ?? ''),
            ok: typeof item.ok === 'boolean' ? item.ok : null,
            reason: String(item.reason ?? '')
          });
        }
      } catch { /* skip malformed line */ }
    }
    if (currentTarget !== (cascade.settings.clientCoverTarget ?? originalTarget)) {
      const saved = this.store.saveCascade(cascade.mainServerId, cascade.auxServerId, { ...cascade.settings, clientCoverTarget: currentTarget });
      this.store.updateCascadeStatus(saved.id, cascade.status);
    }
    const status: CoverAutoStatus = { installed, active, agentVersion, originalTarget, currentTarget, events: events.reverse() };
    const appSettings = this.store.getSettings();
    if (installed && appSettings.serverSideCoverAuto && agentVersion < COVER_AUTO_AGENT_VERSION && !this.agentUpdating.has(cascade.id)) {
      const lastAttempt = this.agentUpdateAttempt.get(cascade.id) ?? 0;
      if (Date.now() - lastAttempt > 5 * 60_000) {
        this.agentUpdateAttempt.set(cascade.id, Date.now());
        this.agentUpdating.add(cascade.id);
        try {
          this.store.addEvent('info', 'Авто-обновление агента', `Обновляю серверный агент ${agentVersion || 'без версии'} → ${COVER_AUTO_AGENT_VERSION}.`);
          return await this.installCoverAutoAgent(appSettings.monitorIntervalSec, currentTarget);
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
  async syncClientShareAddress(hostOverride?: string): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main || !main.hostKeyFingerprint) return false;
    const host = (hostOverride ?? main.publicHost ?? '').trim().toLowerCase();
    const raw = await this.secrets.get(`${DEPLOY_SECRET_PREFIX}${cascade.id}`).catch(() => undefined);
    if (!raw) return false;
    try {
      const snapshot = JSON.parse(raw) as DeploymentSecrets;
      if (!snapshot.deployInfo && !snapshot.mainStage) return false;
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
      });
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

  /** Pause the systemd watchdog while a manual test is running. */
  async pauseCoverAutoAgent(): Promise<boolean> {
    const cascade = this.store.getCascade();
    if (!cascade) return false;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main) return false;
    const script = `set +e
if [[ -f /etc/systemd/system/cascade-cover-auto.service ]]; then
  systemctl stop cascade-cover-auto.service && echo CASCADE_AGENT_PAUSED=1
else
  echo CASCADE_AGENT_ABSENT=1
fi`;
    const result = await this.ssh.execScript(main.id, script, 15000, { allowNonZeroExit: true }).catch(() => ({ stdout: '', stderr: '', code: 1 }));
    return result.stdout.includes('CASCADE_AGENT_PAUSED=1');
  }

  async resumeCoverAutoAgent(): Promise<void> {
    const cascade = this.store.getCascade();
    if (!cascade) return;
    const main = this.store.getServer(cascade.mainServerId);
    if (!main) return;
    await this.ssh.exec(main.id, 'systemctl start cascade-cover-auto.service 2>/dev/null || true', 15000).catch(() => undefined);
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
          throw new Error(`В клиентском inbound MAIN обнаружен неожиданный SNI (${currentSni || 'не определён'}). Он не будет перезаписан автоматически.`);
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
        if (!verified) throw new Error('После изменения SNI клиентский inbound MAIN пропал из списка 3x-ui.');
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
            if (!rolledBack) throw new Error('inbound не найден после отката');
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
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Конфиг не является JSON-объектом.');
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
      if (readAuxInboundSni(verifiedConfig) !== nextSni) throw new Error('Xray AUX не сохранил новое значение SNI.');
      return originalConfig;
    } catch (error) {
      try {
        await this.ssh.execScript(aux.id, buildAuxConfigApplyScript(serializeXrayConfig(originalConfig), port), 60000);
        await this.verifyAux(aux, port);
        const rolledBackText = (await this.ssh.exec(aux.id, 'cat /usr/local/etc/xray/config.json', 15000)).stdout;
        if (readAuxInboundSni(JSON.parse(rolledBackText) as Record<string, unknown>) !== previousSni) {
          throw new Error('после отката в конфиге остался другой SNI');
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
            throw new Error(`В шаблоне MAIN обнаружен неожиданный SNI outbound aux (${currentSni || 'не определён'}). Он не будет перезаписан автоматически.`);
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

  private async verifyMainToAux(main: ServerRecord, aux: ServerRecord, port: number, sni: string): Promise<void> {
    const host = aux.host.includes(':') && isIP(aux.host) === 6 ? `[${aux.host}]` : aux.host;
    const { stdout, stderr } = await this.ssh.exec(main.id, `timeout 15 openssl s_client -connect ${shellQuote(`${host}:${port}`)} -servername ${shellQuote(sni)} -tls1_3 -alpn h2 </dev/null 2>&1 || true`, 20000);
    assertTls13H2(stdout + stderr, sni);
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
done`, 15000);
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
  if ufw status verbose | awk -v p="$port" '$1 == p || $1 == p \"/tcp\" || $1 == p \"/udp\" { if ($0 ~ /ALLOW IN/) found=1 } END { exit found ? 0 : 1 }'; then
    echo "Unexpected inbound ALLOW rule for port $port before Stage 3" >&2
    exit 62
  fi
done

echo MAIN_STAGE_ISOLATION_OK`, 20000);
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
    const { stdout } = await this.ssh.exec(main.id, script, 15000);
    const marker = panelPublic ? 'PANEL_PUBLIC_OK' : 'PANEL_PRIVATE=yes';
    if (!stdout.includes(marker)) throw new Error(panelPublic
      ? 'Не удалось подтвердить публичный HTTPS-bind панели 3x-ui и разрешение порта в UFW.'
      : 'Не удалось подтвердить loopback-only bind панели 3x-ui или закрытие порта подписок.');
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
      assertManagedInboundIdentityCompatible(managed as Record<string, unknown>, {
        port: clientPort, uuid: snapshot.clientUuid, privateKey: snapshot.clientPrivateKey,
        shortId: snapshot.clientShortId, sni: clientSni, enabled: false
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

  private async rebootIfRequired(server: ServerRecord): Promise<void> {
    const check = await this.ssh.exec(server.id, 'test -f /var/run/reboot-required && echo REBOOT=yes || echo REBOOT=no', 12000);
    if (!check.stdout.includes('REBOOT=yes')) return;
    this.emit(`reboot-${server.role}`, 'warning', `Перезагружаю ${server.role.toUpperCase()} после обновлений. Второй сервер пока не трогаю.`);
    await this.ssh.exec(server.id, `nohup bash -c 'sleep 2; systemctl reboot' >/dev/null 2>&1 &`, 10000);
    const deadline = Date.now() + 5 * 60 * 1000;
    while (Date.now() < deadline) {
      await delay(5000);
      const status = await this.ssh.testConnection(server.id);
      if (status.ok) {
        this.emit(`reboot-${server.role}`, 'success', `${server.role.toUpperCase()} снова доступен по SSH после перезагрузки.`);
        return;
      }
    }
    throw new Error(`${server.role.toUpperCase()} не вернулся по SSH в течение 5 минут после перезагрузки. Проверьте консоль провайдера.`);
  }

  private async resolvePeerIp(main: ServerRecord, aux: ServerRecord): Promise<string> {
    if (isIP(main.host)) return main.host;
    const host = main.host.replace(/[^a-zA-Z0-9.:-]/g, '');
    const { stdout } = await this.ssh.exec(aux.id, `getent ahostsv4 ${shellQuote(host)} | awk 'NR==1 {print $1}'`, 12000);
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
    const { stdout } = await this.ssh.exec(serverId, `ss -ltnp 'sport = :${port}' 2>/dev/null || true`, 12000);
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

function readManagedInboundTarget(inbound: PanelInbound): string {
  const stream = recordValue(inbound.streamSettings);
  const reality = recordValue(stream.realitySettings);
  return String(reality.target ?? reality.dest ?? '').replace(/:443$/, '');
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
    !stderr && !stdout ? 'Удалённая команда не вернула диагностический вывод.' : ''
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

function safeError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/vless:\/\/\S+/gi, '[ссылка скрыта]').replace(/(password|privateKey|token|cookie|uuid|shortId)\s*[=:]\s*[^\s,;]+/gi, '$1=[скрыто]');
}
