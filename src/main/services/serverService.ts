import crypto from 'node:crypto';
import type { ServerDraft, ServerRecord } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { SshService } from './sshService';

export class ServerService {
  constructor(private readonly store: Store, private readonly secrets: SecretStore, private readonly ssh: SshService) {}

  list() { return this.store.listServers(); }

  async save(draft: ServerDraft) {
    const id = draft.id ?? crypto.randomUUID();
    const oldRef = draft.id ? this.store.getAuthRef(draft.id) : undefined;
    const authRef = await this.secrets.put(draft.password, oldRef);
    const record = this.store.saveServer({
      id, label: draft.label, role: draft.role, host: draft.host,
      publicHost: draft.publicHost?.trim() || undefined,
      sshPort: draft.sshPort, sshUser: draft.sshUser, authRef, createdAt: Date.now()
    });
    this.store.addEvent('info', 'Сервер добавлен', `${record.label}: ${record.host}:${record.sshPort}`);
    return record;
  }

  setPublicHost(id: string, publicHost: string): ServerRecord {
    const server = this.store.getServer(id);
    if (!server) throw new Error('Сервер не найден.');
    const value = publicHost.trim().toLowerCase();
    this.store.setServerPublicHost(id, value || null);
    this.store.addEvent('info', 'Публичный домен сервера', `${server.label}: ${value || 'сброшен, используется IP'}`);
    return this.store.getServer(id)!;
  }

  async inspectHost(id: string) { return this.ssh.inspectHostKey(id); }

  trustHostKey(id: string, fingerprint: string) {
    this.store.trustHostKey(id, fingerprint);
    this.store.addEvent('warning', 'SSH host key сохранён', `Для сервера ${this.store.getServer(id)?.label ?? id} сохранён отпечаток ${fingerprint.slice(0, 24)}…`);
  }

  test(id: string) { return this.ssh.testConnection(id); }
  preflight(id: string) { return this.ssh.preflight(id); }
  ensureSwap(id: string) { return this.ssh.ensureSwap(id); }
  resetCircuitBreaker(id: string) { this.ssh.resetCircuitBreaker(id); }

  remove(id: string) {
    const authRef = this.store.getAuthRef(id);
    if (authRef) this.secrets.delete(authRef);
    this.store.removeServer(id);
    this.store.addEvent('warning', 'Сервер удалён', `Удалена запись сервера ${id}.`);
  }
}
