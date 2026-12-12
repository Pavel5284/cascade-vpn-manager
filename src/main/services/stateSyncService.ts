import crypto from 'node:crypto';
import type { RemoteStateInfo } from '@shared/types';
import { Store } from './store';
import { SecretStore } from './secretStore';
import { SshService } from './sshService';
import { ProfileService } from './profileService';

export interface RestoreOptions {
  mode?: 'replace' | 'merge';
  /** Empty draft profile created for this import; removed only if it has no cascade. */
  dropProfileId?: string;
}

const REMOTE_PATH = '/root/.cascade-manager/state.json.enc';
const SCHEMA = 1;

interface EncryptedEnvelope {
  schema: number;
  createdAt: number;
  salt: string;
  iv: string;
  tag: string;
  data: string;
}

/** Portable state backup stored on MAIN and protected by MAIN's root password. */
export class StateSyncService {
  constructor(
    private readonly store: Store,
    private readonly secrets: SecretStore,
    private readonly ssh: SshService,
    private readonly profiles: ProfileService
  ) {}

  private requireMain() {
    const cascade = this.store.getCascade();
    const main = cascade
      ? this.store.getServer(cascade.mainServerId)
      : this.store.listServers().find((server) => server.role === 'main');
    if (!main || main.role !== 'main') throw new Error('Сначала добавьте и подтвердите сервер MAIN.');
    if (!main.hostKeyFingerprint) throw new Error('Сначала подтвердите SSH host key MAIN.');
    return main;
  }

  private async mainPassword(): Promise<string> {
    const main = this.requireMain();
    const ref = this.store.getAuthRef(main.id);
    if (!ref) throw new Error('Пароль MAIN не сохранён в защищённом хранилище.');
    const password = await this.secrets.get(ref);
    if (!password) throw new Error('Не удалось прочитать пароль MAIN. Введите его заново в карточке сервера.');
    return password;
  }

  private deriveKey(password: string, salt: Buffer): Buffer {
    return crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  }

  private encrypt(payload: Record<string, unknown>, password: string): EncryptedEnvelope {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.deriveKey(password, salt), iv);
    const json = Buffer.from(JSON.stringify(payload), 'utf8');
    const data = Buffer.concat([cipher.update(json), cipher.final()]);
    return {
      schema: SCHEMA, createdAt: Date.now(), salt: salt.toString('hex'),
      iv: iv.toString('hex'), tag: cipher.getAuthTag().toString('hex'), data: data.toString('hex')
    };
  }

  private decrypt(envelope: EncryptedEnvelope, password: string): Record<string, unknown> {
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.deriveKey(password, Buffer.from(envelope.salt, 'hex')), Buffer.from(envelope.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'hex'));
    const json = Buffer.concat([decipher.update(Buffer.from(envelope.data, 'hex')), decipher.final()]).toString('utf8');
    const parsed: unknown = JSON.parse(json);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Файл состояния повреждён.');
    return parsed as Record<string, unknown>;
  }

  private async readRemote(): Promise<string | undefined> {
    const main = this.requireMain();
    const result = await this.ssh.exec(main.id, `test -s ${REMOTE_PATH} && cat ${REMOTE_PATH} || true`, 20000);
    if (result.code !== 0 || !result.stdout.trim()) return undefined;
    return result.stdout.trim();
  }

  async saveToMain(): Promise<{ createdAt: number }> {
    const password = await this.mainPassword();
    const payload = { rows: this.store.exportState(), secrets: await this.secrets.exportAll() };
    const envelope = this.encrypt(payload, password);
    const encoded = Buffer.from(JSON.stringify(envelope)).toString('base64');
    const delimiter = `CASCADE_STATE_${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    const main = this.requireMain();
    await this.ssh.execScript(main.id, `set -Eeuo pipefail
install -d -m 0700 /root/.cascade-manager
cat > ${REMOTE_PATH} <<'${delimiter}'
${encoded}
${delimiter}
chmod 0600 ${REMOTE_PATH}
echo CASCADE_STATE_SAVED`, 60000);
    this.store.addEvent('success', 'Состояние сохранено на MAIN', `Зашифрованная копия состояния сохранена на MAIN (${REMOTE_PATH}). Пароль шифрования — root‑пароль MAIN.`);
    return { createdAt: envelope.createdAt };
  }

  async inspectOnMain(): Promise<RemoteStateInfo> {
    let raw: string | undefined;
    try { raw = await this.readRemote(); }
    catch { return { available: false }; }
    if (!raw) return { available: false };
    try {
      const envelope = JSON.parse(Buffer.from(raw, 'base64').toString('utf8')) as EncryptedEnvelope;
      if (envelope.schema !== SCHEMA) return { available: false };
      return { available: true, createdAt: envelope.createdAt };
    } catch { return { available: false }; }
  }

  async restoreFromMain(options: RestoreOptions = {}): Promise<{ activeProfileId: string | null }> {
    const password = await this.mainPassword();
    const raw = await this.readRemote();
    if (!raw) throw new Error('На MAIN нет сохранённого состояния.');
    const envelope = JSON.parse(Buffer.from(raw, 'base64').toString('utf8')) as EncryptedEnvelope;
    if (envelope.schema !== SCHEMA) throw new Error('Неподдерживаемая версия файла состояния.');
    let payload: Record<string, unknown>;
    try { payload = this.decrypt(envelope, password); }
    catch { throw new Error('Не удалось расшифровать состояние. Вероятно, root‑пароль MAIN изменился.'); }
    const rows = payload.rows as Parameters<Store['importState']>[0] | undefined;
    const secrets = payload.secrets as Record<string, string> | undefined;
    if (!rows || !Array.isArray(rows.servers) || !Array.isArray(rows.cascades) || !secrets) {
      throw new Error('Файл состояния не содержит необходимых данных.');
    }
    const mode = options.mode ?? 'replace';
    await this.secrets.importAll(secrets);
    const result = this.store.importState(rows, mode);
    if (mode === 'merge' && options.dropProfileId && result.activeProfileId && options.dropProfileId !== result.activeProfileId) {
      const summary = this.store.getProfileSummary(options.dropProfileId);
      if (summary && summary.cascades === 0 && summary.servers <= 1) {
        try { this.profiles.remove(options.dropProfileId); }
        catch { /* An empty draft profile is optional cleanup, not a restore failure. */ }
      }
    }
    this.store.addEvent('success', mode === 'merge' ? 'Состояние объединено с MAIN' : 'Состояние восстановлено с MAIN',
      `${mode === 'merge' ? 'Каскады и секреты из копии на MAIN добавлены к локальным данным' : 'Локальные данные и секреты восстановлены'} (${new Date(envelope.createdAt).toLocaleString('ru-RU')}).`);
    return { activeProfileId: result.activeProfileId };
  }
}
