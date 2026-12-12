import crypto from 'node:crypto';
import { Store } from './store';
import { SecretStore } from './secretStore';

const FORMAT = 'cascade-vpn-manager-backup';
const PLAIN_FORMAT = 'cascade-vpn-manager-backup-plain';
const SCHEMA = 1;

interface EncryptedEnvelope {
  salt: string;
  iv: string;
  tag: string;
  data: string;
}

interface BackupFile {
  format: string;
  schema: number;
  createdAt: number;
  appVersion: string;
  envelope?: EncryptedEnvelope;
  rows?: unknown;
  secrets?: unknown;
}

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  return crypto.scryptSync(passphrase, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

/**
 * Portable, passphrase-protected backup. It contains the complete local state
 * and the secret references needed to restore client/AUX keys on a new machine
 * even when both the desktop installation and MAIN are lost.
 */
export class BackupService {
  constructor(private readonly store: Store, private readonly secrets: SecretStore) {}

  async create(passphrase: string | null, appVersion: string): Promise<{ body: string; createdAt: number; encrypted: boolean }> {
    const payload = {
      schema: SCHEMA,
      appVersion,
      rows: this.store.exportState(),
      secrets: await this.secrets.exportAll()
    };
    if (!passphrase) {
      const createdAt = Date.now();
      const file: BackupFile = { format: PLAIN_FORMAT, createdAt, ...payload };
      return { body: JSON.stringify(file, null, 2), createdAt, encrypted: false };
    }
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(passphrase, salt), iv);
    const data = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')), cipher.final()]);
    const createdAt = Date.now();
    const file: BackupFile = {
      format: FORMAT,
      schema: SCHEMA,
      createdAt,
      appVersion,
      envelope: {
        salt: salt.toString('hex'), iv: iv.toString('hex'),
        tag: cipher.getAuthTag().toString('hex'), data: data.toString('hex')
      }
    };
    return { body: JSON.stringify(file, null, 2), createdAt, encrypted: true };
  }

  async restore(body: string, passphrase: string | null): Promise<{ profiles: number; servers: number; cascades: number }> {
    let file: BackupFile;
    try {
      file = JSON.parse(body) as BackupFile;
    } catch {
      throw new Error('Файл не является корректным JSON.');
    }
    if (!file || file.schema !== SCHEMA) {
      throw new Error('Неподдерживаемый формат или версия резервной копии.');
    }
    let payload: Record<string, unknown>;
    if (file.format === PLAIN_FORMAT) {
      payload = file as unknown as Record<string, unknown>;
    } else if (file.format === FORMAT && file.envelope) {
      if (!passphrase) throw new Error('Эта копия зашифрована. Введите парольную фразу.');
      try {
        const envelope = file.envelope;
        const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey(passphrase, Buffer.from(envelope.salt, 'hex')), Buffer.from(envelope.iv, 'hex'));
        decipher.setAuthTag(Buffer.from(envelope.tag, 'hex'));
        const json = Buffer.concat([decipher.update(Buffer.from(envelope.data, 'hex')), decipher.final()]).toString('utf8');
        const parsed: unknown = JSON.parse(json);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('payload');
        payload = parsed as Record<string, unknown>;
      } catch {
        throw new Error('Не удалось расшифровать резервную копию. Проверьте парольную фразу.');
      }
    } else {
      throw new Error('Неподдерживаемый формат или версия резервной копии.');
    }
    const rows = payload.rows as Parameters<Store['importState']>[0] | undefined;
    const secrets = payload.secrets as Record<string, string> | undefined;
    if (!rows || !Array.isArray(rows.profiles) || !Array.isArray(rows.servers) || !Array.isArray(rows.cascades) || !secrets || typeof secrets !== 'object') {
      throw new Error('Резервная копия не содержит полного состояния каскада.');
    }

    // Validate and stage a rollback copy before touching the live database.
    const previousRows = this.store.exportState() as Parameters<Store['importState']>[0];
    const previousSecrets = await this.secrets.exportAll();
    try {
      this.store.importState(rows, 'replace');
      await this.secrets.replaceAll(secrets);
    } catch (error) {
      try {
        this.store.importState(previousRows, 'replace');
        await this.secrets.replaceAll(previousSecrets);
      } catch { /* The original error is more useful than a rollback failure. */ }
      throw new Error(`Импорт не завершён, локальные данные восстановлены: ${error instanceof Error ? error.message : String(error)}`);
    }
    const summary = {
      profiles: this.store.listProfiles().length,
      servers: this.store.listServers().length,
      cascades: rows.cascades.length
    };
    this.store.addEvent('success', 'Локальная резервная копия восстановлена', `Профилей: ${summary.profiles}, серверов: ${summary.servers}, каскадов: ${summary.cascades}.`);
    return summary;
  }
}
