import { DatabaseSync } from 'node:sqlite';
import { app } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  AppEvent,
  AppSettings,
  CascadeRecord,
  ProfileRecord,
  ServerRecord,
  VpnAvailabilityEvent,
} from '@shared/types';
import { DEFAULT_APP_SETTINGS } from '@shared/types';
import {
  CLIENT_IP_RETENTION_MS,
  normalizeClientIp,
  normalizeClientIpSeenAt,
  shouldMergeClientIpSession,
} from '../builders/clientIpLog';

type SqlParam = string | number | null | Uint8Array;
function sqlParams(value: Record<string, unknown>): Record<string, SqlParam> {
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, item === undefined ? null : (item as SqlParam)]),
  );
}

type ImportMode = 'replace' | 'merge';

interface ImportedProfileRow extends Record<string, unknown> {
  id: string;
  name: string;
  created_at: number;
  is_active?: number;
}

interface ImportResult {
  activeProfileId: string | null;
}

export interface ClientIpSample {
  email: string;
  ip: string;
  node?: string;
  /** Panel-reported last-seen time (epoch seconds or milliseconds). */
  seenAt: number | string;
}

export interface ClientIpSessionRecord {
  email: string;
  ip: string;
  node: string;
  firstSeen: number;
  lastSeen: number;
}

export class Store {
  private db: DatabaseSync;
  private settingsPath: string;

  constructor() {
    const root = app.getPath('userData');
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path.join(root, 'cascade.sqlite'), {
      enableForeignKeyConstraints: true,
      timeout: 5000,
    });
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS profiles (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS servers (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, role TEXT NOT NULL, host TEXT NOT NULL,
        public_host TEXT,
        ssh_port INTEGER NOT NULL, ssh_user TEXT NOT NULL, auth_ref TEXT NOT NULL,
        host_key_fingerprint TEXT, os_name TEXT, os_version TEXT, arch TEXT,
        status TEXT NOT NULL DEFAULT 'new', created_at INTEGER NOT NULL,
        last_seen_at INTEGER, last_error TEXT, profile_id TEXT
      );
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, level TEXT NOT NULL,
        title TEXT NOT NULL, message TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ping_samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, link_id TEXT NOT NULL,
        kind TEXT NOT NULL, ok INTEGER NOT NULL, rtt_ms REAL, loss_pct REAL, detail TEXT
      );
      CREATE TABLE IF NOT EXISTS cascades (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, main_server_id TEXT NOT NULL,
        aux_server_id TEXT NOT NULL, settings_json TEXT NOT NULL,
        status TEXT NOT NULL, created_at INTEGER NOT NULL, profile_id TEXT
      );
      CREATE TABLE IF NOT EXISTS client_ip_sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id TEXT NOT NULL,
        cascade_id TEXT NOT NULL,
        email TEXT NOT NULL,
        ip TEXT NOT NULL,
        node TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        last_observed_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_client_ip_sessions_lookup
        ON client_ip_sessions (profile_id, cascade_id, email, last_seen DESC);
    `);
    this.migrateProfiles();
    this.settingsPath = path.join(root, 'settings.json');
  }

  /** Add profile ownership to databases created by single-cascade versions. */
  private migrateProfiles(): void {
    const columns = (table: string) =>
      (this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map(
        (row) => row.name,
      );
    if (!columns('servers').includes('profile_id'))
      this.db.exec('ALTER TABLE servers ADD COLUMN profile_id TEXT');
    if (!columns('servers').includes('public_host'))
      this.db.exec('ALTER TABLE servers ADD COLUMN public_host TEXT');
    if (!columns('cascades').includes('profile_id'))
      this.db.exec('ALTER TABLE cascades ADD COLUMN profile_id TEXT');
    const count = Number((this.db.prepare('SELECT COUNT(*) AS n FROM profiles').get() as { n: number }).n);
    if (count > 0) {
      const active = Number(
        (this.db.prepare('SELECT COUNT(*) AS n FROM profiles WHERE is_active = 1').get() as { n: number }).n,
      );
      const first = this.db.prepare('SELECT id FROM profiles ORDER BY created_at ASC LIMIT 1').get() as
        { id: string } | undefined;
      if (active === 0 && first)
        this.db.prepare('UPDATE profiles SET is_active = 1 WHERE id = ?').run(first.id);
      if (first) {
        this.db.prepare('UPDATE servers SET profile_id = ? WHERE profile_id IS NULL').run(first.id);
        this.db.prepare('UPDATE cascades SET profile_id = ? WHERE profile_id IS NULL').run(first.id);
      }
      return;
    }
    const cascade = this.db
      .prepare('SELECT name, created_at FROM cascades ORDER BY created_at DESC LIMIT 1')
      .get() as { name?: string; created_at?: number } | undefined;
    const server = this.db.prepare('SELECT created_at FROM servers ORDER BY created_at ASC LIMIT 1').get() as
      { created_at?: number } | undefined;
    const profile: ProfileRecord = {
      id: crypto.randomUUID(),
      name: typeof cascade?.name === 'string' && cascade.name.trim() ? cascade.name : 'Основной каскад',
      createdAt: Number(cascade?.created_at ?? server?.created_at ?? Date.now()),
      active: true,
    };
    this.db
      .prepare('INSERT INTO profiles (id,name,created_at,is_active) VALUES (?,?,?,1)')
      .run(profile.id, profile.name, profile.createdAt);
    this.db.prepare('UPDATE servers SET profile_id = ? WHERE profile_id IS NULL').run(profile.id);
    this.db.prepare('UPDATE cascades SET profile_id = ? WHERE profile_id IS NULL').run(profile.id);
  }

  private activeProfileId(): string | null {
    const row = this.db.prepare('SELECT id FROM profiles WHERE is_active = 1 LIMIT 1').get() as
      { id: string } | undefined;
    return row?.id ?? null;
  }

  listProfiles(): ProfileRecord[] {
    return (
      this.db.prepare('SELECT * FROM profiles ORDER BY created_at ASC').all() as Array<
        Record<string, unknown>
      >
    ).map((row) => ({
      id: String(row.id),
      name: String(row.name),
      createdAt: Number(row.created_at),
      active: Number(row.is_active) === 1,
    }));
  }

  getActiveProfile(): ProfileRecord | null {
    const id = this.activeProfileId();
    return id ? (this.listProfiles().find((profile) => profile.id === id) ?? null) : null;
  }

  createProfile(name: string): ProfileRecord {
    const profile: ProfileRecord = { id: crypto.randomUUID(), name, createdAt: Date.now(), active: false };
    this.db
      .prepare('INSERT INTO profiles (id,name,created_at,is_active) VALUES (?,?,?,0)')
      .run(profile.id, profile.name, profile.createdAt);
    return profile;
  }

  switchProfile(id: string): ProfileRecord | null {
    const exists = this.db.prepare('SELECT id FROM profiles WHERE id = ?').get(id);
    if (!exists) return null;
    this.db.exec('UPDATE profiles SET is_active = 0');
    this.db.prepare('UPDATE profiles SET is_active = 1 WHERE id = ?').run(id);
    return this.getActiveProfile();
  }

  renameProfile(id: string, name: string): void {
    this.db.prepare('UPDATE profiles SET name = ? WHERE id = ?').run(name, id);
    this.db.prepare('UPDATE cascades SET name = ? WHERE profile_id = ?').run(name, id);
  }

  /** Remove a profile and return its secret references so the caller can clean the key store. */
  deleteProfile(id: string): { authRefs: string[]; cascadeId: string | null } {
    if (this.listProfiles().length <= 1) throw new Error('Нельзя удалить единственный профиль.');
    const authRefs = (
      this.db.prepare('SELECT auth_ref FROM servers WHERE profile_id = ?').all(id) as Array<{
        auth_ref: string;
      }>
    ).map((row) => String(row.auth_ref));
    const cascade = this.db.prepare('SELECT id FROM cascades WHERE profile_id = ?').get(id) as
      { id: string } | undefined;
    this.db.exec('BEGIN');
    try {
      this.db.prepare('DELETE FROM servers WHERE profile_id = ?').run(id);
      this.db.prepare('DELETE FROM cascades WHERE profile_id = ?').run(id);
      this.db.prepare('DELETE FROM client_ip_sessions WHERE profile_id = ?').run(id);
      this.db.prepare('DELETE FROM profiles WHERE id = ?').run(id);
      const active = this.activeProfileId();
      if (!active) {
        const next = this.db.prepare('SELECT id FROM profiles ORDER BY created_at ASC LIMIT 1').get() as
          { id: string } | undefined;
        if (next) this.db.prepare('UPDATE profiles SET is_active = 1 WHERE id = ?').run(next.id);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { authRefs, cascadeId: cascade?.id ?? null };
  }

  getProfileSummary(id: string): { servers: number; cascades: number } | null {
    if (!this.listProfiles().some((profile) => profile.id === id)) return null;
    const servers = Number(
      (this.db.prepare('SELECT COUNT(*) AS n FROM servers WHERE profile_id = ?').get(id) as { n: number }).n,
    );
    const cascades = Number(
      (this.db.prepare('SELECT COUNT(*) AS n FROM cascades WHERE profile_id = ?').get(id) as { n: number }).n,
    );
    return { servers, cascades };
  }

  listServers(): ServerRecord[] {
    const profileId = this.activeProfileId();
    if (!profileId) return [];
    const rows = this.db
      .prepare('SELECT * FROM servers WHERE profile_id = ? ORDER BY created_at DESC')
      .all(profileId) as Array<Record<string, unknown>>;
    return rows.map((row) => this.mapServer(row));
  }

  getServer(id: string): ServerRecord | undefined {
    const profileId = this.activeProfileId();
    if (!profileId) return undefined;
    const row = this.db
      .prepare('SELECT * FROM servers WHERE id = ? AND profile_id = ?')
      .get(id, profileId) as Record<string, unknown> | undefined;
    return row ? this.mapServer(row) : undefined;
  }

  getAuthRef(id: string): string | undefined {
    const profileId = this.activeProfileId();
    if (!profileId) return undefined;
    const row = this.db
      .prepare('SELECT auth_ref FROM servers WHERE id = ? AND profile_id = ?')
      .get(id, profileId) as { auth_ref?: string } | undefined;
    return row?.auth_ref;
  }

  getHostFingerprint(id: string): string | undefined {
    const profileId = this.activeProfileId();
    if (!profileId) return undefined;
    const row = this.db
      .prepare('SELECT host_key_fingerprint FROM servers WHERE id = ? AND profile_id = ?')
      .get(id, profileId) as { host_key_fingerprint?: string } | undefined;
    return row?.host_key_fingerprint ?? undefined;
  }

  saveServer(server: {
    id: string;
    label: string;
    role: ServerRecord['role'];
    host: string;
    publicHost?: string;
    sshPort: number;
    sshUser: string;
    authRef: string;
    createdAt: number;
  }): ServerRecord {
    const profile = this.getActiveProfile();
    if (!profile) throw new Error('Нет активного профиля каскада.');
    this.db
      .prepare(
        `INSERT INTO servers (id,label,role,host,public_host,ssh_port,ssh_user,auth_ref,status,created_at,profile_id)
      VALUES (@id,@label,@role,@host,@publicHost,@sshPort,@sshUser,@authRef,'new',@createdAt,@profileId)
      ON CONFLICT(id) DO UPDATE SET label=excluded.label, role=excluded.role, host=excluded.host,
      public_host=excluded.public_host,
      ssh_port=excluded.ssh_port, ssh_user=excluded.ssh_user, auth_ref=excluded.auth_ref, profile_id=excluded.profile_id`,
      )
      .run({ ...server, publicHost: server.publicHost ?? null, profileId: profile.id });
    return this.getServer(server.id)!;
  }

  setServerPublicHost(id: string, publicHost: string | null): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db
      .prepare('UPDATE servers SET public_host = ? WHERE id = ? AND profile_id = ?')
      .run(publicHost, id, profileId);
  }

  trustHostKey(id: string, fingerprint: string): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db
      .prepare('UPDATE servers SET host_key_fingerprint = ? WHERE id = ? AND profile_id = ?')
      .run(fingerprint, id, profileId);
  }

  setServerRole(id: string, role: ServerRecord['role']): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db.prepare('UPDATE servers SET role = ? WHERE id = ? AND profile_id = ?').run(role, id, profileId);
  }

  updateServerStatus(id: string, status: ServerRecord['status'], error?: string): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db
      .prepare(
        'UPDATE servers SET status = ?, last_error = ?, last_seen_at = ? WHERE id = ? AND profile_id = ?',
      )
      .run(status, error ? redact(error) : null, status === 'ready' ? Date.now() : null, id, profileId);
  }

  updateServerFacts(id: string, facts: { osName?: string; osVersion?: string; arch?: string }): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db
      .prepare(
        'UPDATE servers SET os_name = COALESCE(?, os_name), os_version = COALESCE(?, os_version), arch = COALESCE(?, arch) WHERE id = ? AND profile_id = ?',
      )
      .run(facts.osName ?? null, facts.osVersion ?? null, facts.arch ?? null, id, profileId);
  }

  removeServer(id: string): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db.prepare('DELETE FROM servers WHERE id = ? AND profile_id = ?').run(id, profileId);
  }

  addEvent(level: AppEvent['level'], title: string, message: string): void {
    this.db
      .prepare('INSERT INTO events (ts,level,title,message) VALUES (?,?,?,?)')
      .run(Date.now(), level, title, redact(message));
    this.db
      .prepare('DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY ts DESC LIMIT 1000)')
      .run();
  }

  addVpnAvailabilityEvent(kind: 'up' | 'down', message: string): void {
    this.addEvent(kind === 'up' ? 'success' : 'error', kind === 'up' ? 'VPN поднялся' : 'VPN упал', message);
  }

  listEvents(): AppEvent[] {
    return (
      this.db.prepare('SELECT * FROM events ORDER BY ts DESC LIMIT 250').all() as Array<
        Record<string, unknown>
      >
    ).map((r) => ({
      id: Number(r.id),
      ts: Number(r.ts),
      level: r.level as AppEvent['level'],
      title: String(r.title),
      message: String(r.message),
    }));
  }

  /** Only up/down transitions, read straight from the shared event journal. */
  listVpnAvailability(): VpnAvailabilityEvent[] {
    return (
      this.db
        .prepare(
          `SELECT * FROM events
      WHERE title IN ('VPN упал', 'VPN поднялся') ORDER BY ts DESC LIMIT 250`,
        )
        .all() as Array<Record<string, unknown>>
    ).map((r) => ({
      id: Number(r.id),
      ts: Number(r.ts),
      level: r.level as AppEvent['level'],
      title: String(r.title),
      message: String(r.message),
      kind: String(r.title) === 'VPN поднялся' ? 'up' : 'down',
    }));
  }

  clearEvents(): void {
    this.db.prepare('DELETE FROM events').run();
  }

  savePing(
    linkId: string,
    kind: string,
    ok: boolean,
    rttMs?: number,
    lossPct?: number,
    detail?: string,
  ): void {
    this.db
      .prepare('INSERT INTO ping_samples (ts,link_id,kind,ok,rtt_ms,loss_pct,detail) VALUES (?,?,?,?,?,?,?)')
      .run(Date.now(), linkId, kind, ok ? 1 : 0, rttMs ?? null, lossPct ?? null, redact(detail ?? ''));
    this.db.prepare('DELETE FROM ping_samples WHERE ts < ?').run(Date.now() - 7 * 24 * 60 * 60 * 1000);
  }

  /**
   * Persist IP sightings reported by 3x-ui. The panel itself keeps client IPs
   * for only ~30 minutes, so this local table is what turns them into a
   * durable connection history. Adjacent sightings of the same IP are folded
   * into one session.
   */
  recordClientIpSamples(cascadeId: string, samples: ClientIpSample[], now = Date.now()): void {
    const profileId = this.activeProfileId();
    if (!profileId || !cascadeId || samples.length === 0) return;
    const latest = this.db.prepare(`
      SELECT id, first_seen, last_seen, node FROM client_ip_sessions
      WHERE profile_id = ? AND cascade_id = ? AND email = ? AND ip = ?
      ORDER BY last_seen DESC LIMIT 1
    `);
    const insert = this.db.prepare(`
      INSERT INTO client_ip_sessions (profile_id,cascade_id,email,ip,node,first_seen,last_seen,last_observed_at)
      VALUES (?,?,?,?,?,?,?,?)
    `);
    const update = this.db.prepare(`
      UPDATE client_ip_sessions SET first_seen = ?, last_seen = ?, node = ?, last_observed_at = ?
      WHERE id = ?
    `);
    const seen = new Set<string>();
    this.db.exec('BEGIN');
    try {
      for (const sample of samples) {
        const email = sample.email.trim();
        const ip = normalizeClientIp(sample.ip);
        if (!email || !ip) continue;
        const dedupeKey = `${email}\u0000${ip}\u0000${sample.seenAt}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        const seenAt = normalizeClientIpSeenAt(sample.seenAt, now);
        const node = (sample.node ?? '').trim().slice(0, 200);
        const existing = latest.get(profileId, cascadeId, email, ip) as
          { id: number; first_seen: number; last_seen: number; node: string } | undefined;
        if (existing && shouldMergeClientIpSession(existing.last_seen, seenAt)) {
          update.run(
            Math.min(existing.first_seen, seenAt),
            Math.max(existing.last_seen, seenAt),
            node || existing.node,
            now,
            existing.id,
          );
        } else {
          insert.run(profileId, cascadeId, email, ip, node, seenAt, seenAt, now);
        }
      }
      this.db
        .prepare('DELETE FROM client_ip_sessions WHERE profile_id = ? AND last_seen < ?')
        .run(profileId, now - CLIENT_IP_RETENTION_MS);
      this.db
        .prepare(
          `
        DELETE FROM client_ip_sessions
        WHERE profile_id = ? AND id NOT IN (
          SELECT id FROM client_ip_sessions WHERE profile_id = ? ORDER BY last_seen DESC LIMIT 20000
        )
      `,
        )
        .run(profileId, profileId);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  listClientIpSessions(cascadeId: string, email: string, limit = 100): ClientIpSessionRecord[] {
    const profileId = this.activeProfileId();
    if (!profileId || !cascadeId) return [];
    const rows = this.db
      .prepare(
        `
      SELECT email, ip, node, first_seen, last_seen FROM client_ip_sessions
      WHERE profile_id = ? AND cascade_id = ? AND email = ?
      ORDER BY last_seen DESC, first_seen DESC LIMIT ?
    `,
      )
      .all(profileId, cascadeId, email, Math.max(1, Math.min(500, limit))) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      email: String(row.email),
      ip: String(row.ip),
      node: String(row.node ?? ''),
      firstSeen: Number(row.first_seen),
      lastSeen: Number(row.last_seen),
    }));
  }

  removeClientIpSessions(cascadeId: string, email: string): void {
    const profileId = this.activeProfileId();
    if (!profileId || !cascadeId) return;
    this.db
      .prepare('DELETE FROM client_ip_sessions WHERE profile_id = ? AND cascade_id = ? AND email = ?')
      .run(profileId, cascadeId, email);
  }

  getCascade(): CascadeRecord | null {
    const profileId = this.activeProfileId();
    if (!profileId) return null;
    const row = this.db
      .prepare('SELECT * FROM cascades WHERE profile_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(profileId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      name: String(row.name),
      mainServerId: String(row.main_server_id),
      auxServerId: String(row.aux_server_id),
      settings: JSON.parse(String(row.settings_json)),
      status: row.status as CascadeRecord['status'],
      createdAt: Number(row.created_at),
    };
  }

  updateCascadeStatus(id: string, status: CascadeRecord['status']): void {
    const profileId = this.activeProfileId();
    if (!profileId) return;
    this.db
      .prepare('UPDATE cascades SET status = ? WHERE id = ? AND profile_id = ?')
      .run(status, id, profileId);
  }

  /** One cascade per profile. Saving again updates the active profile's cascade. */
  saveCascade(mainServerId: string, auxServerId: string, settings: unknown): CascadeRecord {
    const profile = this.getActiveProfile();
    if (!profile) throw new Error('Нет активного профиля каскада.');
    const existing = this.getCascade();
    const record: CascadeRecord = {
      id: existing?.id ?? crypto.randomUUID(),
      name: profile.name,
      mainServerId,
      auxServerId,
      settings: settings as CascadeRecord['settings'],
      status: 'draft',
      createdAt: existing?.createdAt ?? Date.now(),
    };
    const row = {
      id: record.id,
      name: record.name,
      mainServerId: record.mainServerId,
      auxServerId: record.auxServerId,
      settingsJson: JSON.stringify(settings),
      status: record.status,
      createdAt: record.createdAt,
      profileId: profile.id,
    };
    this.db
      .prepare(
        `INSERT INTO cascades (id,name,main_server_id,aux_server_id,settings_json,status,created_at,profile_id)
      VALUES (@id,@name,@mainServerId,@auxServerId,@settingsJson,@status,@createdAt,@profileId)
      ON CONFLICT(id) DO UPDATE SET name=excluded.name, profile_id=excluded.profile_id,
      main_server_id=excluded.main_server_id, aux_server_id=excluded.aux_server_id,
      settings_json=excluded.settings_json, status='draft'`,
      )
      .run(row);
    return record;
  }

  getSettings(): AppSettings {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.settingsPath, 'utf8')) as Partial<AppSettings>;
      return { ...DEFAULT_APP_SETTINGS, ...parsed };
    } catch {
      return { ...DEFAULT_APP_SETTINGS };
    }
  }

  saveSettings(settings: AppSettings): void {
    fs.writeFileSync(this.settingsPath, JSON.stringify(settings, null, 2), { mode: 0o600 });
    try {
      fs.chmodSync(this.settingsPath, 0o600);
    } catch {
      /* Windows ACLs are managed by the OS. */
    }
  }

  /** Raw rows for portable state export (secrets are exported separately). */
  exportState(): {
    profiles: unknown[];
    servers: unknown[];
    cascades: unknown[];
    events: unknown[];
    pingSamples: unknown[];
    settings: AppSettings;
  } {
    return {
      profiles: this.db.prepare('SELECT * FROM profiles').all(),
      servers: this.db.prepare('SELECT * FROM servers').all(),
      cascades: this.db.prepare('SELECT * FROM cascades').all(),
      events: this.db.prepare('SELECT * FROM events').all(),
      pingSamples: this.db.prepare('SELECT * FROM ping_samples').all(),
      settings: this.getSettings(),
    };
  }

  /** Replace or merge local state with an imported bundle. Caller imports secrets first. */
  importState(
    state: {
      profiles?: ImportedProfileRow[];
      servers: Array<Record<string, unknown>>;
      cascades: Array<Record<string, unknown>>;
      events?: Array<Record<string, unknown>>;
      pingSamples?: Array<Record<string, unknown>>;
      settings?: AppSettings;
    },
    mode: ImportMode = 'replace',
  ): ImportResult {
    const profiles = state.profiles ?? [];
    const localActiveId = this.activeProfileId();
    const fallbackProfileId = profiles[0]?.id ?? localActiveId ?? crypto.randomUUID();
    const importedActiveId = profiles.find((row) => Number(row.is_active) === 1)?.id ?? null;
    this.db.exec('BEGIN');
    try {
      if (mode === 'replace') {
        this.db.exec(
          'DELETE FROM servers; DELETE FROM cascades; DELETE FROM events; DELETE FROM ping_samples; DELETE FROM client_ip_sessions; DELETE FROM profiles;',
        );
      }
      for (const row of profiles) {
        this.db
          .prepare(
            `INSERT INTO profiles (id,name,created_at,is_active) VALUES (@id,@name,@createdAt,@isActive)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name, created_at=excluded.created_at, is_active=excluded.is_active`,
          )
          .run(
            sqlParams({
              id: String(row.id),
              name: String(row.name),
              createdAt: Number(row.created_at),
              isActive: Number(row.is_active ?? 0),
            }),
          );
      }
      const profileCount = Number(
        (this.db.prepare('SELECT COUNT(*) AS n FROM profiles').get() as { n: number }).n,
      );
      if (profileCount === 0) {
        this.db
          .prepare('INSERT INTO profiles (id,name,created_at,is_active) VALUES (?,?,?,1)')
          .run(fallbackProfileId, 'Основной каскад', Date.now());
      }
      for (const row of state.servers) {
        this.db
          .prepare(
            `INSERT INTO servers (id,label,role,host,public_host,ssh_port,ssh_user,auth_ref,host_key_fingerprint,os_name,os_version,arch,status,created_at,last_seen_at,last_error,profile_id)
          VALUES (@id,@label,@role,@host,@publicHost,@sshPort,@sshUser,@authRef,@hostKeyFingerprint,@osName,@osVersion,@arch,@status,@createdAt,@lastSeenAt,@lastError,@profileId)
          ON CONFLICT(id) DO UPDATE SET label=excluded.label, role=excluded.role, host=excluded.host,
          public_host=excluded.public_host,
          ssh_port=excluded.ssh_port, ssh_user=excluded.ssh_user, auth_ref=excluded.auth_ref,
          host_key_fingerprint=excluded.host_key_fingerprint, os_name=excluded.os_name, os_version=excluded.os_version,
          arch=excluded.arch, status=excluded.status, created_at=excluded.created_at,
          last_seen_at=excluded.last_seen_at, last_error=excluded.last_error, profile_id=excluded.profile_id`,
          )
          .run(
            sqlParams({
              id: String(row.id),
              label: String(row.label),
              role: row.role,
              host: String(row.host),
              publicHost: row.public_host ? String(row.public_host) : null,
              sshPort: Number(row.ssh_port),
              sshUser: String(row.ssh_user),
              authRef: String(row.auth_ref),
              hostKeyFingerprint: row.host_key_fingerprint ?? null,
              osName: row.os_name ?? null,
              osVersion: row.os_version ?? null,
              arch: row.arch ?? null,
              status: row.status,
              createdAt: Number(row.created_at),
              lastSeenAt: row.last_seen_at ?? null,
              lastError: row.last_error ?? null,
              profileId: row.profile_id ?? fallbackProfileId,
            }),
          );
      }
      for (const row of state.cascades) {
        this.db
          .prepare(
            `INSERT INTO cascades (id,name,main_server_id,aux_server_id,settings_json,status,created_at,profile_id)
          VALUES (@id,@name,@mainServerId,@auxServerId,@settingsJson,@status,@createdAt,@profileId)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name, profile_id=excluded.profile_id,
          main_server_id=excluded.main_server_id, aux_server_id=excluded.aux_server_id,
          settings_json=excluded.settings_json, status=excluded.status, created_at=excluded.created_at`,
          )
          .run(
            sqlParams({
              id: String(row.id),
              name: String(row.name),
              mainServerId: String(row.main_server_id),
              auxServerId: String(row.aux_server_id),
              settingsJson: String(row.settings_json),
              status: row.status,
              createdAt: Number(row.created_at),
              profileId: row.profile_id ?? fallbackProfileId,
            }),
          );
      }
      for (const row of state.events ?? []) {
        this.db
          .prepare(
            `INSERT INTO events (id,ts,level,title,message) VALUES (@id,@ts,@level,@title,@message)
          ON CONFLICT(id) DO UPDATE SET ts=excluded.ts, level=excluded.level, title=excluded.title, message=excluded.message`,
          )
          .run(
            sqlParams({
              id: Number(row.id),
              ts: Number(row.ts),
              level: row.level,
              title: String(row.title),
              message: String(row.message),
            }),
          );
      }
      for (const row of state.pingSamples ?? []) {
        this.db
          .prepare(
            `INSERT INTO ping_samples (id,ts,link_id,kind,ok,rtt_ms,loss_pct,detail) VALUES (@id,@ts,@linkId,@kind,@ok,@rttMs,@lossPct,@detail)
          ON CONFLICT(id) DO UPDATE SET ts=excluded.ts, link_id=excluded.link_id, kind=excluded.kind, ok=excluded.ok,
          rtt_ms=excluded.rtt_ms, loss_pct=excluded.loss_pct, detail=excluded.detail`,
          )
          .run(
            sqlParams({
              id: Number(row.id),
              ts: Number(row.ts),
              linkId: String(row.link_id),
              kind: String(row.kind),
              ok: Number(row.ok),
              rttMs: row.rtt_ms ?? null,
              lossPct: row.loss_pct ?? null,
              detail: row.detail ?? '',
            }),
          );
      }
      this.normalizeActiveProfiles(importedActiveId);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    if (mode === 'replace' && state.settings) this.saveSettings(state.settings);
    return { activeProfileId: importedActiveId };
  }

  private normalizeActiveProfiles(preferredId: string | null): void {
    const rows = (this.db.prepare('SELECT id FROM profiles').all() as Array<{ id: string }>).map((row) =>
      String(row.id),
    );
    if (!rows.length) return;
    const active = preferredId && rows.includes(preferredId) ? preferredId : (rows[0] ?? null);
    if (!active) return;
    this.db.exec('UPDATE profiles SET is_active = 0');
    this.db.prepare('UPDATE profiles SET is_active = 1 WHERE id = ?').run(active);
  }

  close(): void {
    this.db.close();
  }

  private mapServer(row: Record<string, unknown>): ServerRecord {
    return {
      id: String(row.id),
      label: String(row.label),
      role: row.role as ServerRecord['role'],
      host: String(row.host),
      publicHost: row.public_host ? String(row.public_host) : undefined,
      sshPort: Number(row.ssh_port),
      sshUser: String(row.ssh_user),
      hostKeyFingerprint: row.host_key_fingerprint ? String(row.host_key_fingerprint) : undefined,
      osName: row.os_name ? String(row.os_name) : undefined,
      osVersion: row.os_version ? String(row.os_version) : undefined,
      arch: row.arch ? String(row.arch) : undefined,
      status: row.status as ServerRecord['status'],
      createdAt: Number(row.created_at),
      lastSeenAt: row.last_seen_at ? Number(row.last_seen_at) : undefined,
      lastError: row.last_error ? String(row.last_error) : undefined,
      hasPassword: Boolean(row.auth_ref),
    };
  }
}

export function redact(input: string): string {
  return input
    .replace(
      /(password|passwd|privateKey|private_key|publicKey|public_key|shortId|short_id|token|cookie|authorization|uuid)(\s*[=:]\s*)([^\s,;"']+)/gi,
      '$1$2[СКРЫТО]',
    )
    .replace(/vless:\/\/[^\s]+/gi, '[VLESS LINK СКРЫТА]')
    .replace(/\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/gi, '[UUID СКРЫТ]')
    .replace(/([A-Za-z0-9_+/-]{38,}={0,2})/g, '[ДЛИННЫЙ СЕКРЕТ СКРЫТ]');
}
