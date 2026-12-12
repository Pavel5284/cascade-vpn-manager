import { create } from 'zustand';
import type { AppEvent, AppSettings, CascadeRecord, LinkCheck, PageId, ProfileRecord, ServerRecord } from '@shared/types';
import { DEFAULT_APP_SETTINGS } from '@shared/types';

interface AppState {
  page: PageId;
  profiles: ProfileRecord[];
  profile: ProfileRecord | null;
  servers: ServerRecord[];
  cascade: CascadeRecord | null;
  settings: AppSettings;
  events: AppEvent[];
  linkCheck: LinkCheck | null;
  cryptoAvailable: boolean;
  busy: boolean;
  /** Ключ кнопки, которая сейчас выполняет асинхронную операцию. */
  pendingAction: string | null;
  toast: { id: number; type: 'success' | 'error' | 'warning' | 'info'; message: string } | null;
  setPage(page: PageId): void;
  setProfiles(profiles: ProfileRecord[]): void;
  setProfile(profile: ProfileRecord | null): void;
  setServers(servers: ServerRecord[]): void;
  setCascade(cascade: CascadeRecord | null): void;
  setSettings(settings: AppSettings): void;
  setEvents(events: AppEvent[]): void;
  setLinkCheck(linkCheck: LinkCheck | null): void;
  setCryptoAvailable(value: boolean): void;
  setBusy(value: boolean): void;
  setPendingAction(value: string | null): void;
  notify(type: 'success' | 'error' | 'warning' | 'info', message: string): void;
  clearToast(): void;
}

export const useAppStore = create<AppState>((set) => ({
  page: 'dashboard', profiles: [], profile: null, servers: [], cascade: null, settings: { ...DEFAULT_APP_SETTINGS }, events: [],
  linkCheck: null, cryptoAvailable: true, busy: false, pendingAction: null, toast: null,
  setPage: (page) => set({ page }), setProfiles: (profiles) => set({ profiles }), setProfile: (profile) => set({ profile }),
  setServers: (servers) => set({ servers }), setCascade: (cascade) => set({ cascade }),
  setSettings: (settings) => set({ settings }), setEvents: (events) => set({ events }), setLinkCheck: (linkCheck) => set({ linkCheck }),
  setCryptoAvailable: (cryptoAvailable) => set({ cryptoAvailable }), setBusy: (busy) => set({ busy }),
  setPendingAction: (pendingAction) => set({ pendingAction }),
  notify: (type, message) => set({ toast: { id: Date.now(), type, message } }), clearToast: () => set({ toast: null })
}));
