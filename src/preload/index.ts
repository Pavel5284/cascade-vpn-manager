import { contextBridge, ipcRenderer } from 'electron';
import type { CascadeApi } from '@shared/api';
import type { CoverAutoStatus } from '@shared/types';

const api: CascadeApi = {
  app: {
    getVersion: () => ipcRenderer.invoke('app:version'),
    getSettings: () => ipcRenderer.invoke('app:getSettings'),
    saveSettings: (settings) => ipcRenderer.invoke('app:saveSettings', settings),
    cryptoAvailable: () => ipcRenderer.invoke('app:cryptoAvailable'),
  },
  state: {
    saveToMain: () => ipcRenderer.invoke('state:saveToMain'),
    inspectOnMain: () => ipcRenderer.invoke('state:inspectOnMain'),
    restoreFromMain: (options) => ipcRenderer.invoke('state:restoreFromMain', options),
  },
  profiles: {
    list: () => ipcRenderer.invoke('profiles:list'),
    current: () => ipcRenderer.invoke('profiles:current'),
    create: (name) => ipcRenderer.invoke('profiles:create', name),
    switch: (id) => ipcRenderer.invoke('profiles:switch', { id }),
    rename: (id, name) => ipcRenderer.invoke('profiles:rename', { id, name }),
    remove: (id) => ipcRenderer.invoke('profiles:remove', { id }),
  },
  servers: {
    list: () => ipcRenderer.invoke('servers:list'),
    save: (draft) => ipcRenderer.invoke('servers:save', draft),
    remove: (id) => ipcRenderer.invoke('servers:remove', { id }),
    inspectHost: (id) => ipcRenderer.invoke('servers:inspectHost', { id }),
    trustHostKey: (id, fingerprint) => ipcRenderer.invoke('servers:trustHostKey', { id, fingerprint }),
    test: (id) => ipcRenderer.invoke('servers:test', { id }),
    preflight: (id) => ipcRenderer.invoke('servers:preflight', { id }),
    ensureSwap: (id) => ipcRenderer.invoke('servers:ensureSwap', { id }),
    resetCircuitBreaker: (id) => ipcRenderer.invoke('servers:resetCircuitBreaker', { id }),
    setPublicHost: (id, publicHost) => ipcRenderer.invoke('servers:setPublicHost', { id, publicHost }),
  },
  deploy: {
    harden: (ids) => ipcRenderer.invoke('deploy:harden', ids),
    inspect: () => ipcRenderer.invoke('deploy:inspect'),
    aux: () => ipcRenderer.invoke('deploy:aux'),
    auxInfo: () => ipcRenderer.invoke('deploy:auxInfo'),
    main: () => ipcRenderer.invoke('deploy:main'),
    mainInfo: () => ipcRenderer.invoke('deploy:mainInfo'),
    stage3: () => ipcRenderer.invoke('deploy:stage3'),
    stage3Info: () => ipcRenderer.invoke('deploy:stage3Info'),
    info: () => ipcRenderer.invoke('deploy:info'),
    probeSni: (serverId, sni) => ipcRenderer.invoke('deploy:probeSni', { serverId, sni }),
    probeSniBatch: (serverId, domains) => ipcRenderer.invoke('deploy:probeSniBatch', { serverId, domains }),
    onProbeProgress: (listener) => {
      const handler = (_event: Electron.IpcRendererEvent, progress: Parameters<typeof listener>[0]) =>
        listener(progress);
      ipcRenderer.on('probe:progress', handler);
      return () => ipcRenderer.removeListener('probe:progress', handler);
    },
    applySni: (target, sni) => ipcRenderer.invoke('deploy:applySni', { target, sni }),
    applyCoverTarget: (target) => ipcRenderer.invoke('deploy:applyCoverTarget', { target }),
    saveCoverPool: (candidates) => ipcRenderer.invoke('deploy:saveCoverPool', { candidates }),
    coverAutoInstall: (intervalSec, autoFailoverAux) =>
      ipcRenderer.invoke('deploy:coverAutoInstall', { intervalSec, autoFailoverAux }),
    coverAutoUninstall: () => ipcRenderer.invoke('deploy:coverAutoUninstall'),
    coverAutoStatus: () => ipcRenderer.invoke('deploy:coverAutoStatus'),
    onCoverAutoUpdated: (listener) => {
      const handler = (_event: Electron.IpcRendererEvent, status: CoverAutoStatus) => listener(status);
      ipcRenderer.on('cover-auto:updated', handler);
      return () => ipcRenderer.removeListener('cover-auto:updated', handler);
    },
    coverAutoTestSwitch: () => ipcRenderer.invoke('deploy:coverAutoTestSwitch'),
    coverAutoRollback: () => ipcRenderer.invoke('deploy:coverAutoRollback'),
    replaceMain: (newMainId, runHardening) =>
      ipcRenderer.invoke('deploy:replaceMain', { newMainId, runHardening }),
    parallelMain: (serverId, runHardening) =>
      ipcRenderer.invoke('deploy:parallelMain', { serverId, runHardening }),
    syncParallelMainClients: (serverId) => ipcRenderer.invoke('deploy:syncParallelMainClients', { serverId }),
    parallelMainInfo: (serverId) => ipcRenderer.invoke('deploy:parallelMainInfo', { serverId }),
    precheckAux: (newAuxId) => ipcRenderer.invoke('deploy:precheckAux', { newAuxId }),
    replaceAux: (newAuxId) => ipcRenderer.invoke('deploy:replaceAux', { newAuxId }),
    exposePanel: (mainId) => ipcRenderer.invoke('deploy:exposePanel', mainId ? { mainId } : {}),
    onProgress: (listener) => {
      const handler = (_event: Electron.IpcRendererEvent, progress: Parameters<typeof listener>[0]) =>
        listener(progress);
      ipcRenderer.on('deploy:progress', handler);
      return () => ipcRenderer.removeListener('deploy:progress', handler);
    },
    getHardeningPreview: () => ipcRenderer.invoke('deploy:preview'),
  },
  backup: {
    export: (passphrase) => ipcRenderer.invoke('backup:export', { passphrase }),
    import: (passphrase) => ipcRenderer.invoke('backup:import', { passphrase }),
  },
  scan: {
    neighbors: (cidr) => ipcRenderer.invoke('scan:neighbors', { cidr }),
    cancel: () => ipcRenderer.invoke('scan:cancel'),
    onProgress: (listener) => {
      const handler = (_event: Electron.IpcRendererEvent, progress: Parameters<typeof listener>[0]) =>
        listener(progress);
      ipcRenderer.on('scan:progress', handler);
      return () => ipcRenderer.removeListener('scan:progress', handler);
    },
  },
  monitor: {
    pingNow: () => ipcRenderer.invoke('monitor:pingNow'),
    tcp: (host, port) => ipcRenderer.invoke('monitor:tcp', host, port),
    serverMetrics: () => ipcRenderer.invoke('monitor:serverMetrics'),
    serverHealth: () => ipcRenderer.invoke('monitor:serverHealth'),
    linkSpeed: () => ipcRenderer.invoke('monitor:linkSpeed'),
    vpnAvailability: () => ipcRenderer.invoke('monitor:vpnAvailability'),
    onVpnAvailability: (listener: () => void): (() => void) => {
      const handler = () => listener();
      ipcRenderer.on('vpn:availability-changed', handler);
      return () => ipcRenderer.removeListener('vpn:availability-changed', handler);
    },
    onRecoveryNote: (listener: (note: string) => void): (() => void) => {
      const handler = (_event: Electron.IpcRendererEvent, note: string) => listener(note);
      ipcRenderer.on('auto-recovery:note', handler);
      return () => ipcRenderer.removeListener('auto-recovery:note', handler);
    },
  },
  cascades: {
    get: () => ipcRenderer.invoke('cascades:get'),
    save: (settings, mainServerId, auxServerId) =>
      ipcRenderer.invoke('cascades:save', settings, mainServerId, auxServerId),
  },
  events: { list: () => ipcRenderer.invoke('events:list'), clear: () => ipcRenderer.invoke('events:clear') },
  routing: {
    build: (settings) => ipcRenderer.invoke('routing:build', settings),
    explain: (domain, settings) => ipcRenderer.invoke('routing:explain', domain, settings),
  },
  clients: {
    makeLink: (input) => ipcRenderer.invoke('clients:makeLink', input),
    makeQr: (value) => ipcRenderer.invoke('clients:makeQr', value),
    listPanel: () => ipcRenderer.invoke('clients:listPanel'),
    getPanel: (email) => ipcRenderer.invoke('clients:getPanel', email),
    getPanelStats: (email) => ipcRenderer.invoke('clients:getPanelStats', email),
    addPanel: (email, flow) => ipcRenderer.invoke('clients:addPanel', { email, flow }),
    updatePanel: (email, patch) => ipcRenderer.invoke('clients:updatePanel', { email, patch }),
    deletePanel: (email) => ipcRenderer.invoke('clients:deletePanel', email),
  },
};

contextBridge.exposeInMainWorld('cascade', api);
