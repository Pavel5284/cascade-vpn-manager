import type {
  AppEvent,
  AppSettings,
  CascadeRecord,
  CascadeSettings,
  CoverAutoStatus,
  HostKeyInspection,
  LinkCheck,
  SniScanProgress,
  SniScanResult,
  PreflightReport,
  ProfileRecord,
  ServerDraft,
  ServerRecord,
  ServerMetrics,
  SshTestResult,
  DeployInfo,
  DeployInspection,
  DeployProgress,
  AuxDeployState,
  AuxPrecheckReport,
  MainDeployState,
  Stage3DeployState,
  SniProbeResult,
  SniTarget,
  PanelAccess,
  ManagedClientSummary,
  ManagedClientDetails,
  ManagedClientPatch,
  ManagedClientStats,
  RemoteStateInfo,
  ServerHealthReport,
  LinkThroughputReport,
  VpnAvailabilityEvent,
  ParallelMainDeployResult,
} from './types';

export interface CascadeApi {
  app: {
    getVersion(): Promise<string>;
    getSettings(): Promise<AppSettings>;
    saveSettings(settings: AppSettings): Promise<void>;
    cryptoAvailable(): Promise<boolean>;
  };
  state: {
    saveToMain(): Promise<{ createdAt: number }>;
    inspectOnMain(): Promise<RemoteStateInfo>;
    restoreFromMain(options?: {
      mode?: 'replace' | 'merge';
      dropProfileId?: string;
    }): Promise<{ activeProfileId: string | null }>;
  };
  profiles: {
    list(): Promise<ProfileRecord[]>;
    current(): Promise<ProfileRecord | null>;
    create(name: string): Promise<ProfileRecord>;
    switch(id: string): Promise<ProfileRecord>;
    rename(id: string, name: string): Promise<void>;
    remove(id: string): Promise<void>;
  };
  servers: {
    list(): Promise<ServerRecord[]>;
    save(draft: ServerDraft): Promise<ServerRecord>;
    remove(id: string): Promise<void>;
    inspectHost(id: string): Promise<HostKeyInspection>;
    trustHostKey(id: string, fingerprint: string): Promise<void>;
    test(id: string): Promise<SshTestResult>;
    preflight(id: string): Promise<PreflightReport>;
    ensureSwap(id: string): Promise<{ ok: boolean; swapMb: number; message: string }>;
    resetCircuitBreaker(id: string): Promise<void>;
    setPublicHost(id: string, publicHost: string): Promise<ServerRecord>;
  };
  deploy: {
    harden(
      ids: string[],
    ): Promise<{ ok: boolean; results: Array<{ serverId: string; ok: boolean; message: string }> }>;
    inspect(): Promise<DeployInspection>;
    aux(): Promise<AuxDeployState>;
    auxInfo(): Promise<AuxDeployState | null>;
    main(): Promise<MainDeployState>;
    mainInfo(): Promise<MainDeployState | null>;
    stage3(): Promise<Stage3DeployState>;
    stage3Info(): Promise<Stage3DeployState | null>;
    info(): Promise<DeployInfo | null>;
    probeSni(serverId: string, sni: string): Promise<SniProbeResult>;
    probeSniBatch(serverId: string, domains: string[]): Promise<SniProbeResult[]>;
    onProbeProgress(
      listener: (progress: {
        serverId: string;
        done: number;
        total: number;
        domain: string;
        ok: boolean;
      }) => void,
    ): () => void;
    applySni(target: SniTarget, sni: string): Promise<CascadeRecord>;
    applyCoverTarget(target: string): Promise<{ previousTarget: string; target: string; sni: string }>;
    saveCoverPool(candidates: string[]): Promise<boolean>;
    coverAutoInstall(intervalSec: number, autoFailoverAux?: boolean): Promise<CoverAutoStatus>;
    coverAutoUninstall(): Promise<CoverAutoStatus>;
    coverAutoStatus(): Promise<CoverAutoStatus>;
    onCoverAutoUpdated(listener: (status: CoverAutoStatus) => void): () => void;
    coverAutoTestSwitch(): Promise<{
      previousTarget: string;
      target: string;
      e2e: { ok: boolean; detail: string } | null;
    }>;
    coverAutoRollback(): Promise<{
      previousTarget: string;
      target: string;
      e2e: { ok: boolean; detail: string } | null;
    }>;
    replaceMain(
      newMainId: string,
      runHardening: boolean,
    ): Promise<{ main: MainDeployState; stage3: Stage3DeployState }>;
    /** Deploy a second active MAIN that shares client keys and the same AUX. */
    parallelMain(serverId: string, runHardening: boolean): Promise<ParallelMainDeployResult>;
    /** Re-copy the 3x-ui client list from the primary MAIN to an attached parallel MAIN. */
    syncParallelMainClients(serverId: string): Promise<{ syncedClients: number }>;
    /** Read panel/deploy details of a connected parallel MAIN from its encrypted snapshot. */
    parallelMainInfo(serverId: string): Promise<DeployInfo | null>;
    precheckAux(newAuxId: string): Promise<AuxPrecheckReport>;
    replaceAux(newAuxId: string): Promise<{ aux: AuxDeployState; stage3: Stage3DeployState }>;
    exposePanel(mainId?: string): Promise<PanelAccess>;
    onProgress(listener: (progress: DeployProgress) => void): () => void;
    getHardeningPreview(): Promise<{ ssh: string; fail2ban: string; sysctl: string; firewall: string }>;
  };
  backup: {
    export(
      passphrase: string,
    ): Promise<{ canceled: boolean; path?: string; createdAt?: number; encrypted?: boolean }>;
    import(
      passphrase: string,
    ): Promise<{ canceled: boolean; profiles?: number; servers?: number; cascades?: number }>;
  };
  scan: {
    neighbors(cidr: string): Promise<SniScanResult[]>;
    cancel(): Promise<void>;
    onProgress(listener: (progress: SniScanProgress) => void): () => void;
  };
  monitor: {
    /** Лёгкий опрос CPU/RAM/диска/аптайма без сквозных E2E-проб. */
    serverMetrics(): Promise<ServerMetrics[]>;
    serverHealth(): Promise<ServerHealthReport>;
    /** Пассивная скорость обмена MAIN ↔ AUX по счётчикам интерфейса. */
    linkSpeed(): Promise<LinkThroughputReport>;
    /** Только события «VPN упал / поднялся» из журнала. */
    vpnAvailability(): Promise<VpnAvailabilityEvent[]>;
    onVpnAvailability(listener: () => void): () => void;
    /** Background auto-recovery or AUX failover note shown as a toast. */
    onRecoveryNote(listener: (note: string) => void): () => void;
    pingNow(): Promise<LinkCheck>;
    tcp(host: string, port: number): Promise<{ ok: boolean; rttMs?: number; message: string }>;
  };
  cascades: {
    get(): Promise<CascadeRecord | null>;
    save(settings: CascadeSettings, mainServerId: string, auxServerId: string): Promise<CascadeRecord>;
  };
  events: { list(): Promise<AppEvent[]>; clear(): Promise<void> };
  routing: {
    build(settings: CascadeSettings): Promise<{ rules: unknown[]; json: string }>;
    explain(
      domain: string,
      settings: CascadeSettings,
    ): Promise<{ route: 'direct' | 'aux' | 'blocked'; reason: string }>;
  };
  clients: {
    makeLink(input: {
      uuid: string;
      host: string;
      port: number;
      publicKey: string;
      shortId: string;
      sni: string;
      remark: string;
    }): Promise<string>;
    makeQr(value: string): Promise<string>;
    listPanel(): Promise<ManagedClientSummary[]>;
    getPanel(email: string): Promise<ManagedClientDetails>;
    getPanelStats(email: string): Promise<ManagedClientStats>;
    addPanel(email: string, flow: 'xtls-rprx-vision' | ''): Promise<ManagedClientDetails>;
    updatePanel(email: string, patch: ManagedClientPatch): Promise<void>;
    deletePanel(email: string): Promise<void>;
  };
}

declare global {
  interface Window {
    cascade: CascadeApi;
  }
}
