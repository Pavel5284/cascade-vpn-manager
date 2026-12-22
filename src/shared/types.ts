export type ServerRole = 'main' | 'main-parallel' | 'aux' | 'aux-standby' | 'retired';
export type ServerStatus = 'new' | 'provisioning' | 'ready' | 'degraded' | 'down' | 'retired';
export type PageId =
  'dashboard' | 'servers' | 'wizard' | 'routing' | 'monitor' | 'clients' | 'security' | 'logs' | 'settings';

export type SniTarget = 'client' | 'aux';

export interface SniScanResult {
  ip: string;
  domain: string;
  tls: string;
  alpn: string;
  curve: string;
  certDomain: string;
  issuer: string;
  latencyMs: number;
}

export interface SniScanProgress {
  cidr: string;
  scanned: number;
  total: number;
  found: number;
}

export interface SniProbeResult {
  serverId: string;
  serverLabel: string;
  sni: string;
  ok: boolean;
  dnsAddresses: string[];
  tlsVersion: string | null;
  alpn: string | null;
  certificateVerified: boolean;
  verification: string | null;
  certificateSubject: string | null;
  certificateIssuer: string | null;
  certificateNotAfter: string | null;
  latencyMs: number | null;
  latencySamplesMs: number[];
  successCount: number;
  attemptCount: number;
  diagnostics: string | null;
  message: string;
  checkedAt: number;
}

export interface ServerRecord {
  id: string;
  label: string;
  role: ServerRole;
  host: string;
  /** Public DNS name used in client configs instead of the SSH IP. */
  publicHost?: string;
  sshPort: number;
  sshUser: string;
  hostKeyFingerprint?: string;
  osName?: string;
  osVersion?: string;
  arch?: string;
  status: ServerStatus;
  createdAt: number;
  lastSeenAt?: number;
  lastError?: string;
  hasPassword: boolean;
  /** Set by servers:list for a parallel MAIN that completed Stage 2/3 and is attached to AUX. */
  parallelConnected?: boolean;
}

export interface ServerDraft {
  id?: string;
  label: string;
  role: ServerRole;
  host: string;
  publicHost?: string;
  sshPort: number;
  sshUser: string;
  password: string;
}

export interface PreflightReport {
  serverId: string;
  ok: boolean;
  checks: Array<{ key: string; label: string; ok: boolean | 'warning'; value: string; detail?: string }>;
  osId?: string;
  osName?: string;
  osVersion?: string;
  arch?: string;
  virtualization?: string;
  sshPort?: number;
  cpuCount?: number;
  memoryMb?: number;
  swapMb?: number;
  diskFreeGb?: number;
  diskTotalGb?: number;
  diskDeviceGb?: number;
  diskFsTotalGib?: number;
  listeningPorts?: string[];
  xrayInstalled?: boolean;
  xuiInstalled?: boolean;
}

export interface AuxPrecheckCheck {
  key: string;
  label: string;
  ok: boolean | 'warning';
  value: string;
  detail?: string;
}

export interface AuxPrecheckReport {
  serverId: string;
  serverLabel: string;
  host: string;
  ok: boolean;
  checkedAt: number;
  checks: AuxPrecheckCheck[];
  /** True when the new AUX already had a live Xray listener and data flow was verified now. */
  dataPathChecked: boolean;
  egressIp?: string;
  message: string;
}

export interface PingResult {
  target: string;
  kind: 'icmp' | 'tcp' | 'ssh' | 'reality-handshake' | 'client-e2e';
  ok: boolean;
  /** Remote check was not executed because its prerequisite (usually SSH) failed. */
  skipped?: boolean;
  rttMs?: number;
  lossPct?: number;
  detail: string;
}

export interface LinkCheck {
  id: string;
  label: string;
  results: PingResult[];
  verdict: string;
  checkedAt: number;
}

export interface AppEvent {
  id: number;
  ts: number;
  level: 'info' | 'success' | 'warning' | 'error';
  title: string;
  message: string;
}

export interface VpnAvailabilityEvent extends AppEvent {
  kind: 'up' | 'down';
}

export interface CascadeSettings {
  clientPort: number;
  auxPort: number;
  panelPort: number;
  clientSni: string;
  /** Reality cover target on MAIN. Independent of clientSni so clients keep their SNI. */
  clientCoverTarget?: string;
  /** Operator-defined SNI/cover-target pool. timeweb.com is always pinned. */
  coverTargetCandidates?: string[];
  auxSni: string;
  blockBittorrent: boolean;
  useGeoTags: boolean;
  dnsRouting: boolean;
  forceDirectDomains: string[];
  forceAuxDomains: string[];
  fallbackToMain: boolean;
}

export interface ProfileRecord {
  id: string;
  name: string;
  createdAt: number;
  active: boolean;
}

export interface CascadeRecord {
  id: string;
  name: string;
  mainServerId: string;
  auxServerId: string;
  settings: CascadeSettings;
  createdAt: number;
  status: 'draft' | 'deploying' | 'ready' | 'incomplete';
}

export interface AppSettings {
  theme: 'dark' | 'light';
  language: 'ru' | 'en';
  monitorIntervalSec: number;
  monitoringEnabled: boolean;
  /** Automatically replace an unreachable Reality cover target with a working candidate. */
  autoCoverTarget?: boolean;
  /** If AUX SNI recovery fails, automatically replace the active AUX with a confirmed standby server. */
  autoFailoverAux?: boolean;
  /** The replacement is performed by a systemd agent on MAIN, not by the desktop app. */
  serverSideCoverAuto?: boolean;
  startMinimized: boolean;
  autoStart: boolean;
}

export interface HostKeyInspection {
  fingerprint: string;
  algorithm?: string;
  note: string;
}

export interface SshTestResult {
  ok: boolean;
  message: string;
  latencyMs?: number;
  remote?: string;
}

export interface DeployInspection {
  main: PreflightReport;
  aux: PreflightReport;
  existing: { mainXui: boolean; auxXray: boolean };
}

export interface AuxDeployState {
  status: 'running' | 'ready' | 'incomplete';
  version: string;
  host: string;
  port: number;
  sni: string;
  startedAt: number;
  finishedAt?: number;
  message: string;
}

export interface MainDeployState {
  status: 'running' | 'ready' | 'incomplete';
  version: string;
  host: string;
  panelPort: number;
  clientPort: number;
  startedAt: number;
  finishedAt?: number;
  message: string;
}

export interface Stage3DeployState {
  status: 'running' | 'ready' | 'incomplete';
  host: string;
  auxHost: string;
  clientPort: number;
  settingsHash: string;
  startedAt: number;
  finishedAt?: number;
  rollbackConfirmed?: boolean;
  message: string;
}

export interface DeployProgress {
  step: string;
  status: 'running' | 'success' | 'warning' | 'error';
  message: string;
  at: number;
}

export interface DeployInfo {
  status: 'ready' | 'incomplete';
  clientLink: string;
  clientQr: string;
  clientUuid: string;
  mainHost: string;
  clientPort: number;
  auxHost: string;
  auxPort: number;
  panelPort: number;
  panelBasePath: string;
  panelUsername: string;
  panelPassword: string;
  publicPanelUrl?: string;
  panelExposed?: boolean;
  panelCertificate?: 'letsencrypt-ip' | 'self-signed';
  deployedAt: number;
  note: string;
}

export interface ManagedClientSummary {
  id: number;
  email: string;
  uuid: string;
  enable: boolean;
  online: boolean;
  flow: string;
  inboundIds: number[];
  expiryTime: number;
  totalGB: number;
  up: number;
  down: number;
}

export interface ClientIpRecord {
  ip: string;
  time: string;
  node: string;
  /** First local observation of this IP session (epoch ms). */
  firstSeen?: number;
  /** Last local observation of this IP session (epoch ms). */
  lastSeen?: number;
  /** The panel currently reports this IP for an online client. */
  online?: boolean;
}

export interface ClientDeviceRecord {
  id: number;
  firstSeen: number;
  lastSeen: number;
  userAgent: string;
  deviceOs: string;
  osVersion: string;
  deviceModel: string;
}

export interface ClientUsageEvent {
  at: number;
  kind: 'ip' | 'reset' | 'renew' | 'change' | 'online';
  title: string;
  detail: string;
}

export interface ManagedClientStats {
  email: string;
  online: boolean;
  enable: boolean;
  usedTraffic: number;
  lifetimeUp: number;
  lifetimeDown: number;
  up: number;
  down: number;
  totalGB: number;
  expiryTime: number;
  lastOnline: number;
  lastSubFetch: number;
  resetInfo: string;
  ips: ClientIpRecord[];
  /** Set when the panel IP endpoint failed; local history may still be shown. */
  ipLogWarning?: string;
  devices: ClientDeviceRecord[];
  events: ClientUsageEvent[];
}

export interface ClientEndpoint {
  serverId: string;
  label: string;
  /** Host used in the VLESS link: public domain or server IP. */
  host: string;
  /** Actual SSH/server address for display. */
  sshHost: string;
  role: 'main' | 'main-parallel';
  port: number;
  link: string;
}

export interface ManagedClientDetails extends ManagedClientSummary {
  publicKey: string;
  shortId: string;
  sni: string;
  clientPort: number;
  host: string;
  link: string;
  /** One link per active MAIN (primary and connected parallel MAINs), with the same credentials. */
  endpoints?: ClientEndpoint[];
}

export interface ManagedClientPatch {
  flow?: 'xtls-rprx-vision' | '';
  enable?: boolean;
  expiryTime?: number;
  totalGB?: number;
}

export interface ServerMetrics {
  serverId: string;
  host: string;
  role: string;
  ok: boolean;
  cpuLoadPct?: number;
  cpuCores?: number;
  memUsedPct?: number;
  memTotalMb?: number;
  diskUsedPct?: number;
  diskFreeGb?: number;
  diskTotalGb?: number;
  hostname?: string;
  machineId?: string;
  uptimeHours?: number;
  loadAverage?: string;
  services?: string;
  error?: string;
  checkedAt: number;
}

export interface ServerHealthReport {
  servers: ServerMetrics[];
  flow?: PingResult;
  clientFlow?: PingResult;
  /** Per-MAIN data-path checks. Contains the primary MAIN and every connected parallel MAIN. */
  mains?: Array<{
    serverId: string;
    host: string;
    primary: boolean;
    flow?: PingResult;
    clientFlow?: PingResult;
  }>;
  recoveryNote?: string;
  ok: boolean;
  verdict: string;
  checkedAt: number;
}

export interface ParallelMainDeployResult {
  serverId: string;
  host: string;
  publicHost?: string;
  main: MainDeployState;
  stage3: Stage3DeployState;
  info: DeployInfo;
  warning?: string;
}

/** One server's interface counters sampled over a short passive window. */
export interface LinkSpeedSample {
  serverId: string;
  host: string;
  role: string;
  ok: boolean;
  iface?: string;
  /** Received bytes per second over the sampling window. */
  rxBps: number;
  /** Sent bytes per second over the sampling window. */
  txBps: number;
  error?: string;
  checkedAt: number;
}

/** Passive MAIN ↔ AUX throughput estimate derived from interface counters. */
export interface LinkThroughputReport {
  ok: boolean;
  /** Estimated MAIN → AUX rate in bytes per second. */
  mainToAuxBps: number;
  /** Estimated AUX → MAIN rate in bytes per second. */
  auxToMainBps: number;
  main?: LinkSpeedSample;
  aux?: LinkSpeedSample;
  error?: string;
  checkedAt: number;
}

/** Which part of the cascade an agent event belongs to. Older agent logs omit scope; infer from reason. */
export type CoverAutoEventScope = 'main' | 'aux' | 'vpn';

export interface CoverAutoEvent {
  ts: number;
  action: 'switch' | 'result' | 'rollback' | 'skip' | 'vpn_up' | 'vpn_down';
  from: string;
  to: string;
  ok: boolean | null;
  reason: string;
  scope: CoverAutoEventScope;
  /** Present for rows loaded from the server log when old entries had no scope. */
  inferredScope?: boolean;
}

export interface CoverAutoStatus {
  installed: boolean;
  active: boolean;
  agentVersion: number;
  originalTarget: string;
  currentTarget: string;
  /** SNI of the MAIN → AUX link as originally configured and as currently applied on the servers. */
  originalAuxSni: string;
  currentAuxSni: string;
  events: CoverAutoEvent[];
}

export interface RemoteStateInfo {
  available: boolean;
  createdAt?: number;
  servers?: number;
}

export interface PanelAccess {
  url: string;
  panelPort: number;
  panelBasePath: string;
  username: string;
  password: string;
  certificate: 'letsencrypt-ip' | 'self-signed';
}

export interface DeployResult {
  ok: boolean;
  info: DeployInfo;
}

export const DEFAULT_CASCADE_SETTINGS: CascadeSettings = {
  clientPort: 443,
  auxPort: 443,
  panelPort: 0,
  // Verified from both VPS with TLS 1.3 / HTTP2 in the working deployment.
  clientSni: 'timeweb.com',
  auxSni: 'timeweb.com',
  blockBittorrent: true,
  useGeoTags: true,
  // Working deployment keeps DNS untouched; injecting public resolvers can
  // break name resolution from Russian VPS networks.
  dnsRouting: false,
  forceDirectDomains: ['vk.com', 'userapi.com', 'yandex.com', 'yandex.net', 'yastatic.net', 'mycdn.me'],
  forceAuxDomains: [],
  fallbackToMain: false,
};

export const DEFAULT_APP_SETTINGS: AppSettings = {
  theme: 'dark',
  language: 'ru',
  monitorIntervalSec: 60,
  monitoringEnabled: false,
  autoCoverTarget: false,
  autoFailoverAux: false,
  serverSideCoverAuto: false,
  startMinimized: false,
  autoStart: false,
};

export const COVER_TARGET_CANDIDATES = ['yandex.ru', 'wildberries.ru', '2gis.ru', 'timeweb.com'];

/**
 * Custom pool wins; the current client SNI stays in the pool and timeweb.com
 * is always the very last fallback candidate after the rest of the pool.
 */
export function resolveCoverTargetCandidates(
  settings: Pick<CascadeSettings, 'coverTargetCandidates'> & { clientSni?: string },
): string[] {
  const custom = (settings.coverTargetCandidates ?? [])
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
  const base = custom.length ? custom : COVER_TARGET_CANDIDATES;
  const clientSni = settings.clientSni?.trim().toLowerCase();
  const ordered = [...new Set([...base, ...(clientSni ? [clientSni] : []), 'timeweb.com'])];
  return [...ordered.filter((value) => value !== 'timeweb.com'), 'timeweb.com'];
}
