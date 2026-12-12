import { app, safeStorage } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/** Secrets are persisted only as ciphertext protected by the OS key store.
 * When a secure backend is unavailable, credentials remain in memory for this session. */
export class SecretStore {
  private secrets = new Map<string, string>();
  private encrypted: Record<string, string> = {};
  private readonly file: string;

  constructor() {
    this.file = path.join(app.getPath('userData'), 'secrets.enc.json');
    this.load();
  }

  async isPersistentEncryptionAvailable(): Promise<boolean> {
    if (!(await safeStorage.isAsyncEncryptionAvailable())) return false;
    // The synchronous Linux backend reports basic_text when no OS secret service is present.
    // Do not persist passwords under that unprotected fallback.
    if (process.platform === 'linux') {
      const backend = safeStorage.getSelectedStorageBackend();
      if (backend === 'basic_text' || backend === 'unknown') return false;
    }
    return true;
  }

  async put(value: string, ref?: string): Promise<string> {
    const key = ref ?? crypto.randomUUID();
    this.secrets.set(key, value);
    if (await this.isPersistentEncryptionAvailable()) {
      const encrypted = await safeStorage.encryptStringAsync(value);
      this.encrypted[key] = encrypted.toString('base64');
    } else {
      // If a password is changed while the keystore is unavailable, never leave the old
      // encrypted value on disk under the same reference. The new value is session-only.
      delete this.encrypted[key];
    }
    this.persist();
    return key;
  }

  async get(ref: string): Promise<string | undefined> {
    const memory = this.secrets.get(ref);
    if (memory !== undefined) return memory;
    const blob = this.encrypted[ref];
    if (!blob || !(await this.isPersistentEncryptionAvailable())) return undefined;
    try {
      let decrypted = await safeStorage.decryptStringAsync(Buffer.from(blob, 'base64'));
      if (decrypted.shouldReEncrypt) decrypted = await safeStorage.decryptStringAsync(Buffer.from(blob, 'base64'));
      this.secrets.set(ref, decrypted.result);
      if (decrypted.shouldReEncrypt) {
        const replacement = await safeStorage.encryptStringAsync(decrypted.result);
        this.encrypted[ref] = replacement.toString('base64');
        this.persist();
      }
      return decrypted.result;
    } catch {
      return undefined;
    }
  }

  /** Decrypt every stored secret for a portable, passphrase-protected export. */
  async exportAll(): Promise<Record<string, string>> {
    const refs = new Set<string>([...this.secrets.keys(), ...Object.keys(this.encrypted)]);
    const out: Record<string, string> = {};
    for (const ref of refs) {
      const value = await this.get(ref);
      if (value !== undefined) out[ref] = value;
    }
    return out;
  }

  /** Re-encrypt imported secrets with this machine's OS key store. */
  async importAll(values: Record<string, string>): Promise<void> {
    for (const [ref, value] of Object.entries(values)) {
      if (ref && value !== undefined) await this.put(value, ref);
    }
  }

  /** Replace the complete secret set (used by local disaster-recovery import). */
  async replaceAll(values: Record<string, string>): Promise<void> {
    this.secrets.clear();
    this.encrypted = {};
    for (const [ref, value] of Object.entries(values)) {
      if (ref && value !== undefined) await this.put(value, ref);
    }
    this.persist();
  }

  delete(ref: string): void {
    this.secrets.delete(ref);
    delete this.encrypted[ref];
    this.persist();
  }

  private load(): void {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8')) as Record<string, string>;
      this.encrypted = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch { this.encrypted = {}; }
  }

  private persist(): void {
    // This file contains only encrypted blobs; rewriting it is safe even if the key store
    // is temporarily unavailable (for example, when deleting a stored credential).
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.file, JSON.stringify(this.encrypted), { mode: 0o600 });
    try { fs.chmodSync(this.file, 0o600); } catch { /* ACL handling is platform specific. */ }
  }
}
