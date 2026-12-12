import { Agent, fetch as undiciFetch } from 'undici';

interface ApiEnvelope<T = unknown> {
  success?: boolean;
  msg?: string;
  obj?: T;
}

export interface PanelInbound {
  id?: number;
  remark?: string;
  port?: number;
  protocol?: string;
  listen?: string;
  enable?: boolean;
  shareAddrStrategy?: string;
  shareAddr?: string;
  expiryTime?: number;
  total?: number;
  settings?: unknown;
  streamSettings?: unknown;
  sniffing?: unknown;
  allocate?: unknown;
  [key: string]: unknown;
}

export interface XrayTemplateResponse {
  template: Record<string, unknown>;
  outboundTestUrl: string;
}

export interface PanelClientRecord extends Record<string, unknown> {
  /** Numeric database primary key in 3x-ui v3; it is NOT the VLESS UUID. */
  id?: number;
  /** Actual VLESS/VMess credential UUID in 3x-ui v3. */
  uuid?: string;
  email?: string;
  flow?: string;
}

export interface PanelClientDetails {
  client: PanelClientRecord;
  inboundIds: number[];
  usedTraffic: number;
  traffic: { up: number; down: number };
}

export interface PanelClientTraffic {
  up?: number;
  down?: number;
  total?: number;
  expiryTime?: number;
  lastOnline?: number;
  lastSubFetch?: number;
  reset?: number;
  resetDay?: number;
  resetWeekday?: number;
  resetMax?: number;
  resetCount?: number;
  subId?: string;
  enable?: boolean;
}

export interface PanelUsageHistory {
  lifetimeUp?: number;
  lifetimeDown?: number;
  currentUp?: number;
  currentDown?: number;
  windows?: Array<{ at?: number; reason?: string; up?: number; down?: number; email?: string }>;
  changes?: Array<{ at?: number; field?: string; oldValue?: string; newValue?: string; source?: string; email?: string }>;
  nodes?: Array<{ nodeId?: number; nodeName?: string; up?: number; down?: number }>;
}

export interface PanelClientIpInfo {
  ip?: string;
  time?: string;
  node?: string;
  /** Unix timestamp in seconds when the grouped API provides one. */
  timestamp?: number;
}

export interface PanelClientHwidInfo {
  id?: number;
  firstSeen?: number;
  lastSeen?: number;
  userAgent?: string;
  deviceOs?: string;
  osVersion?: string;
  deviceModel?: string;
}

export interface PanelClientListRow {
  id?: number;
  email?: string;
  uuid?: string;
  enable?: boolean;
  flow?: string;
  inboundIds?: unknown;
  expiryTime?: number;
  totalGB?: number;
  up?: number;
  down?: number;
  traffic?: { up?: number; down?: number };
}

/** 3x-ui API client. All requests are made through the private SSH local forward. */
export class PanelApiClient {
  private cookie = '';
  private csrfToken = '';
  private readonly basePath: string;
  // The panel may be reached over an SSH tunnel with a trusted or self-signed
  // IP certificate; tunnel traffic is loopback-only, so TLS verification is
  // intentionally relaxed for that local hop.
  private readonly tunnelDispatcher = new Agent({ connect: { rejectUnauthorized: false } });

  constructor(
    private readonly origin: string,
    webBasePath: string,
    private readonly username: string,
    private readonly password: string
  ) {
    this.basePath = `/${webBasePath.replace(/^\/+|\/+$/g, '')}`;
  }

  async login(): Promise<void> {
    // v3.12 requires a CSRF token before POST /login. Login rotates the session,
    // so fetch a second token afterwards for all panel/api mutations.
    this.csrfToken = extractCsrfToken(await this.request<unknown>('GET', '/csrf-token', undefined, false));
    if (!this.csrfToken) throw new Error('3x-ui не выдала первоначальный CSRF-токен. Авторизация остановлена.');

    await this.request('POST', '/login', { username: this.username, password: this.password }, true, 30000, true);

    this.csrfToken = extractCsrfToken(await this.request<unknown>('GET', '/csrf-token', undefined, false));
    if (!this.csrfToken) throw new Error('3x-ui не выдала CSRF-токен после входа. Изменяющие API-запросы остановлены.');
  }

  async getXrayTemplate(): Promise<XrayTemplateResponse> {
    const response = await this.request<unknown>('POST', '/panel/api/xray/');
    const parsed = typeof response === 'string' ? safeJsonParse(response) : response;
    if (!parsed || typeof parsed !== 'object') throw new Error('3x-ui вернула некорректный Xray-шаблон.');
    const record = parsed as Record<string, unknown>;
    const rawTemplate = record.xraySetting;
    const template = typeof rawTemplate === 'string' ? safeJsonParse(rawTemplate) : rawTemplate;
    if (!template || typeof template !== 'object' || Array.isArray(template)) throw new Error('В ответе 3x-ui отсутствует объект xraySetting.');
    return {
      template: template as Record<string, unknown>,
      outboundTestUrl: typeof record.outboundTestUrl === 'string' ? record.outboundTestUrl : 'https://www.google.com/generate_204'
    };
  }

  async updateXrayTemplate(template: Record<string, unknown>, outboundTestUrl: string): Promise<void> {
    const form = new URLSearchParams();
    form.set('xraySetting', JSON.stringify(template));
    form.set('outboundTestUrl', outboundTestUrl);
    await this.request('POST', '/panel/api/xray/update', form, true);
  }

  async listInbounds(): Promise<PanelInbound[]> {
    const obj = await this.request<unknown>('GET', '/panel/api/inbounds/list');
    if (!Array.isArray(obj)) throw new Error('3x-ui вернула некорректный список inbound.');
    return obj as PanelInbound[];
  }

  async addInbound(inbound: Record<string, unknown>): Promise<unknown> {
    // Current 3x-ui API prefers nested JSON objects; JSON-encoded strings are
    // retained only as a legacy compatibility format.
    if (typeof inbound.enable !== 'boolean') throw new Error('Для создания inbound требуется явно указать enable: true или enable: false. Операция остановлена, чтобы не включить слушатель случайно.');
    const payload: Record<string, unknown> = {
      enable: inbound.enable,
      remark: inbound.remark ?? '',
      listen: inbound.listen ?? '',
      port: inbound.port,
      protocol: inbound.protocol,
      shareAddrStrategy: typeof inbound.shareAddrStrategy === 'string' ? inbound.shareAddrStrategy : 'node',
      shareAddr: typeof inbound.shareAddr === 'string' ? inbound.shareAddr : '',
      expiryTime: 0,
      total: 0,
      settings: inbound.settings ?? {},
      streamSettings: inbound.streamSettings ?? {},
      sniffing: inbound.sniffing ?? {}
    };
    return this.request('POST', '/panel/api/inbounds/add', payload, true);
  }

  async getClientByEmail(email: string): Promise<PanelClientDetails> {
    const safeEmail = email.trim();
    if (!safeEmail || safeEmail.length > 255) throw new Error('Некорректный email управляемого клиента 3x-ui.');
    const raw = await this.request<unknown>('GET', `/panel/api/clients/get/${encodeURIComponent(safeEmail)}`);
    const payload = asRecord(raw);
    const client = asRecord(payload.client);
    const inboundIds = Array.isArray(payload.inboundIds)
      ? payload.inboundIds.map((value) => Number(value)).filter((value) => Number.isInteger(value) && value > 0)
      : [];
    if (!Object.keys(client).length || !Array.isArray(payload.inboundIds)) {
      throw new Error('3x-ui вернула неполные данные клиента или список его inbound.');
    }
    // In 3x-ui v3 `client.id` is the numeric DB row ID; `client.uuid` is the
    // VLESS credential. Keep the distinction explicit at this API boundary.
    if (typeof client.uuid !== 'string' || !client.uuid.trim()) {
      throw new Error('3x-ui вернула запись клиента без поля uuid. Поле id в 3x-ui v3 — числовой ID записи, не UUID.');
    }
    const traffic = asRecord(payload.traffic);
    const usedTraffic = typeof payload.usedTraffic === 'number' && Number.isFinite(payload.usedTraffic) ? payload.usedTraffic : 0;
    return {
      client: client as PanelClientRecord,
      inboundIds,
      usedTraffic,
      traffic: {
        up: typeof traffic.up === 'number' && Number.isFinite(traffic.up) ? traffic.up : 0,
        down: typeof traffic.down === 'number' && Number.isFinite(traffic.down) ? traffic.down : 0
      }
    };
  }

  async listClients(): Promise<PanelClientListRow[]> {
    const obj = await this.request<unknown>('GET', '/panel/api/clients/list');
    if (!Array.isArray(obj)) throw new Error('3x-ui вернула некорректный список клиентов.');
    return obj as PanelClientListRow[];
  }

  async getOnlineClients(): Promise<string[]> {
    const obj = await this.request<unknown>('POST', '/panel/api/clients/onlines', undefined, true, 30000, true);
    if (!Array.isArray(obj)) return [];
    return obj.filter((item): item is string => typeof item === 'string');
  }

  async getClientTraffic(email: string): Promise<PanelClientTraffic> {
    const safeEmail = email.trim();
    if (!safeEmail) throw new Error('Некорректный email клиента 3x-ui.');
    const obj = await this.request<unknown>('GET', `/panel/api/clients/traffic/${encodeURIComponent(safeEmail)}`);
    return asRecord(obj) as PanelClientTraffic;
  }

  async getClientUsageHistory(email: string): Promise<PanelUsageHistory> {
    const safeEmail = email.trim();
    if (!safeEmail) throw new Error('Некорректный email клиента 3x-ui.');
    const obj = await this.request<unknown>('GET', `/panel/api/clients/usageHistory/${encodeURIComponent(safeEmail)}`);
    return asRecord(obj) as PanelUsageHistory;
  }

  async getClientsLastOnline(): Promise<Record<string, number>> {
    const obj = await this.request<unknown>('POST', '/panel/api/clients/lastOnline', undefined, true, 30000, true);
    const record = asRecord(obj);
    const out: Record<string, number> = {};
    for (const [key, value] of Object.entries(record)) out[key] = Number(value) || 0;
    return out;
  }

  async getClientIps(email: string): Promise<PanelClientIpInfo[]> {
    const safeEmail = email.trim();
    if (!safeEmail) throw new Error('Некорректный email клиента 3x-ui.');
    const obj = await this.request<unknown>('POST', `/panel/api/clients/ips/${encodeURIComponent(safeEmail)}`, undefined, true, 30000, true);
    if (!Array.isArray(obj)) return [];
    return obj.map((item) => {
      if (typeof item === 'string') return { ip: item, time: '', node: '' };
      const row = asRecord(item);
      const timestamp = Number(row.timestamp);
      return {
        ip: typeof row.ip === 'string' ? row.ip : '',
        time: typeof row.time === 'string' ? row.time : '',
        node: typeof row.node === 'string' ? row.node : '',
        timestamp: Number.isFinite(timestamp) && timestamp > 0 ? timestamp : undefined
      };
    }).filter((item) => !!item.ip);
  }

  /**
   * Fetch every client's source IPs in one call. 3x-ui groups them by panel
   * GUID; for a single-MAIN cascade the local GUID holds all local clients.
   * Timestamps here are numeric Unix seconds, unlike the display strings in
   * `getClientIps`, which makes this the preferred source for durable history.
   */
  async getClientIpsByGuid(): Promise<Record<string, PanelClientIpInfo[]>> {
    const obj = await this.request<unknown>('POST', '/panel/api/clients/clientIpsByGuid', undefined, true, 30000, true);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new Error('3x-ui вернула неизвестный формат сгруппированного IP-лога.');
    }
    const root = asRecord(obj);
    const out: Record<string, PanelClientIpInfo[]> = {};
    for (const [guid, value] of Object.entries(root)) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error(`3x-ui вернула неизвестный формат IP-лога (${guid}).`);
      }
      const perEmail = asRecord(value);
      for (const [email, list] of Object.entries(perEmail)) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
          const row = asRecord(item);
          const ip = typeof row.ip === 'string' ? row.ip.trim() : '';
          if (!ip) continue;
          const timestamp = Number(row.timestamp);
          (out[email] ??= []).push({
            ip,
            time: '',
            node: '',
            timestamp: Number.isFinite(timestamp) && timestamp > 0 ? timestamp : undefined
          });
        }
      }
    }
    return out;
  }

  async getClientHwids(email: string): Promise<PanelClientHwidInfo[]> {
    const safeEmail = email.trim();
    if (!safeEmail) throw new Error('Некорректный email клиента 3x-ui.');
    const obj = await this.request<unknown>('POST', `/panel/api/clients/hwids/${encodeURIComponent(safeEmail)}`, undefined, true, 30000, true);
    if (!Array.isArray(obj)) return [];
    return obj.map((item) => {
      const row = asRecord(item);
      return {
        id: typeof row.id === 'number' ? row.id : undefined,
        firstSeen: typeof row.firstSeen === 'number' ? row.firstSeen : undefined,
        lastSeen: typeof row.lastSeen === 'number' ? row.lastSeen : undefined,
        userAgent: typeof row.userAgent === 'string' ? row.userAgent : '',
        deviceOs: typeof row.deviceOs === 'string' ? row.deviceOs : '',
        osVersion: typeof row.osVersion === 'string' ? row.osVersion : '',
        deviceModel: typeof row.deviceModel === 'string' ? row.deviceModel : ''
      };
    });
  }

  /** Update arbitrary client fields; omitted keys keep their stored values. */
  async updateClient(
    email: string,
    patch: { flow?: 'xtls-rprx-vision' | ''; enable?: boolean; expiryTime?: number; totalGB?: number },
    inboundId?: number
  ): Promise<void> {
    const safeEmail = email.trim();
    if (!safeEmail || safeEmail.length > 255) throw new Error('Некорректный email управляемого клиента 3x-ui.');
    const body: Record<string, unknown> = {};
    if (patch.flow !== undefined) body.flow = patch.flow;
    if (patch.enable !== undefined) body.enable = patch.enable;
    if (patch.expiryTime !== undefined) body.expiryTime = patch.expiryTime;
    if (patch.totalGB !== undefined) body.totalGB = patch.totalGB;
    if (!Object.keys(body).length) throw new Error('Для изменения клиента не передано ни одного поля.');
    const query = Number.isInteger(inboundId) && inboundId! > 0
      ? `?${new URLSearchParams({ inboundIds: String(inboundId) }).toString()}`
      : '';
    await this.request('POST', `/panel/api/clients/update/${encodeURIComponent(safeEmail)}${query}`, body, true);
  }

  async deleteClient(email: string): Promise<void> {
    const safeEmail = email.trim();
    if (!safeEmail || safeEmail.length > 255) throw new Error('Некорректный email управляемого клиента 3x-ui.');
    await this.request('POST', `/panel/api/clients/del/${encodeURIComponent(safeEmail)}`, undefined, true);
  }

  async addClient(email: string, uuid: string, inboundId: number, flow: 'xtls-rprx-vision' | ''): Promise<void> {
    const safeEmail = email.trim();
    if (!safeEmail || safeEmail.length > 255) throw new Error('Некорректный email клиента 3x-ui.');
    if (!uuid.trim() || uuid.length > 128) throw new Error('Некорректный UUID клиента 3x-ui.');
    if (!Number.isInteger(inboundId) || inboundId < 1) throw new Error('Некорректный ID inbound для добавления клиента.');
    await this.request('POST', '/panel/api/clients/add', {
      client: { email: safeEmail, id: uuid.trim(), flow, enable: true },
      inboundIds: [inboundId]
    }, true);
  }

  /**
   * Update a VLESS client's flow through the v3.12 client-record API.
   * The inboundIds query scopes the change to one inbound; 3x-ui applies
   * client flow updates to every attachment when that filter is omitted.
   */
  async updateClientFlow(email: string, inboundId: number, flow: 'xtls-rprx-vision' | ''): Promise<void> {
    const safeEmail = email.trim();
    if (!safeEmail || safeEmail.length > 255) throw new Error('Некорректный email управляемого клиента 3x-ui.');
    if (!Number.isInteger(inboundId) || inboundId < 1) throw new Error('Некорректный ID inbound для изменения VLESS flow.');
    if (flow !== 'xtls-rprx-vision' && flow !== '') throw new Error('Недопустимое значение VLESS flow.');
    const query = new URLSearchParams({ inboundIds: String(inboundId) });
    await this.request(
      'POST',
      `/panel/api/clients/update/${encodeURIComponent(safeEmail)}?${query.toString()}`,
      { flow },
      true
    );
  }

  async setInboundEnabled(id: number, enabled: boolean): Promise<void> {
    if (!Number.isInteger(id) || id < 1) throw new Error('3x-ui вернула некорректный ID inbound.');
    if (typeof enabled !== 'boolean') throw new Error('Для переключения inbound требуется явное булево состояние.');
    // 3x-ui keeps the enable flag out of /update/:id; use the dedicated API.
    await this.request('POST', `/panel/api/inbounds/setEnable/${id}`, { enable: enabled }, true);
  }

  async updateInbound(id: number, inbound: Record<string, unknown>): Promise<unknown> {
    if (!Number.isInteger(id) || id < 1) throw new Error('3x-ui вернула некорректный ID inbound.');
    // /update/:id replaces configuration but does not reliably change the
    // inbound enable state. Call setInboundEnabled() explicitly when needed.
    if (typeof inbound.enable !== 'boolean') throw new Error('3x-ui не вернула состояние enable inbound. Обновление SNI остановлено, чтобы случайно не включить слушатель.');
    const payload: Record<string, unknown> = {
      enable: inbound.enable,
      remark: inbound.remark ?? '',
      listen: inbound.listen ?? '',
      port: inbound.port,
      protocol: inbound.protocol,
      shareAddrStrategy: typeof inbound.shareAddrStrategy === 'string' ? inbound.shareAddrStrategy : 'node',
      shareAddr: typeof inbound.shareAddr === 'string' ? inbound.shareAddr : '',
      expiryTime: inbound.expiryTime ?? 0,
      total: inbound.total ?? 0,
      settings: parseObjectField(inbound.settings, 'settings'),
      streamSettings: parseObjectField(inbound.streamSettings, 'streamSettings'),
      sniffing: parseObjectField(inbound.sniffing, 'sniffing')
    };
    if (inbound.allocate !== undefined) payload.allocate = parseObjectField(inbound.allocate, 'allocate');
    return this.request('POST', `/panel/api/inbounds/update/${id}`, payload, true);
  }

  async getAssembledConfig(): Promise<Record<string, unknown>> {
    const obj = await this.request<unknown>('GET', '/panel/api/server/getConfigJson');
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('3x-ui не вернула собранную активную конфигурацию Xray.');
    return obj as Record<string, unknown>;
  }

  async getAvailableXrayVersions(): Promise<string[]> {
    const versions = await this.request<unknown>('GET', '/panel/api/server/getXrayVersion');
    if (!Array.isArray(versions) || versions.some((item) => typeof item !== 'string')) {
      throw new Error('3x-ui вернула некорректный список доступных версий Xray.');
    }
    return versions as string[];
  }

  async installXray(version: string): Promise<void> {
    if (!/^v\d+\.\d+\.\d+$/.test(version)) throw new Error('Неверный закреплённый тег Xray.');
    await this.request('POST', `/panel/api/server/installXray/${encodeURIComponent(version)}`, undefined, true, 300000);
  }

  async restartXray(): Promise<void> {
    await this.request('POST', '/panel/api/server/restartXrayService', undefined, true);
  }

  async disableSubscriptionServer(): Promise<void> {
    // v3.12.0 settings API persists the complete object returned by /all.
    // Preserve every other setting; only turn off the public subscription listener.
    const settings = await this.getPanelSettings();
    await this.request('POST', '/panel/api/setting/update', { ...settings, subEnable: false }, true);
  }

  async getPanelSettings(): Promise<Record<string, unknown>> {
    const settings = await this.request<unknown>('POST', '/panel/api/setting/all', {}, true);
    if (!settings || typeof settings !== 'object' || Array.isArray(settings)) throw new Error('3x-ui не вернула настройки панели.');
    return settings as Record<string, unknown>;
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown, csrf = method === 'POST', timeoutMs = 30000, retryOnNetworkError = method === 'GET'): Promise<T> {
    const headers: Record<string, string> = {};
    if (this.cookie) headers.Cookie = this.cookie;
    if (csrf && this.csrfToken) headers['X-CSRF-Token'] = this.csrfToken;
    if (body instanceof URLSearchParams) headers['content-type'] = 'application/x-www-form-urlencoded';
    else if (body !== undefined) headers['content-type'] = 'application/json';
    const url = `${this.origin}${this.basePath}${path}`;
    const send = () => this.performFetch(url, {
      method,
      headers,
      body: body instanceof URLSearchParams ? body.toString() : body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs)
    });

    let response: Response;
    try {
      response = await send();
    } catch (error) {
      if (!retryOnNetworkError || !isTransientNetworkError(error)) throw new Error(describePanelFetchError(error));
      // A single retry absorbs a stale keep-alive socket or a short SSH channel race.
      await delay(250);
      try {
        response = await send();
      } catch (retryError) {
        throw new Error(describePanelFetchError(retryError));
      }
    }
    this.captureCookies(response);
    const envelope = await this.readEnvelope<T>(response);
    if (!envelope.success) throw new Error(`Ошибка API 3x-ui (${path}): ${envelope.msg || 'операция отклонена'}`);
    return envelope.obj as T;
  }

  /** The tunnel may lead to an HTTP or HTTPS panel; retry once with the other scheme. */
  private async performFetch(url: string, init: RequestInit, retry = true): Promise<Response> {
    try {
      if (url.startsWith('https:')) {
        return await undiciFetch(url, { ...init, dispatcher: this.tunnelDispatcher } as Parameters<typeof undiciFetch>[1]) as unknown as Response;
      }
      return await globalThis.fetch(url, init);
    } catch (error) {
      if (!retry || !/fetch failed|ECONNRESET|socket hang up|other side closed|ECONNREFUSED|EPIPE|EAI_AGAIN|wrong version number|certificate|SSL|TLS/i.test(errorText(error))) throw error;
      const fallback = url.startsWith('https:') ? url.replace(/^https:/, 'http:') : url.replace(/^http:/, 'https:');
      return this.performFetch(fallback, init, false);
    }
  }

  private captureCookies(response: Response): void {
    const header = response.headers as Headers & { getSetCookie?: () => string[] };
    const values = header.getSetCookie?.() ?? [response.headers.get('set-cookie') ?? ''];
    const pairs = values.map((value) => value.split(';', 1)[0]?.trim()).filter((value): value is string => !!value && value.includes('='));
    if (pairs.length) {
      const existing = new Map(this.cookie.split(';').map((part) => part.trim()).filter(Boolean).map((part) => [part.split('=', 1)[0]!, part]));
      for (const pair of pairs) existing.set(pair.split('=', 1)[0]!, pair);
      this.cookie = [...existing.values()].join('; ');
    }
  }

  private async readEnvelope<T>(response: Response): Promise<ApiEnvelope<T>> {
    const text = await response.text();
    let data: unknown;
    try { data = text ? JSON.parse(text) : {}; }
    catch { throw new Error(`3x-ui вернула не JSON (HTTP ${response.status}). Проверьте порт панели и webBasePath.`); }
    if (!response.ok) {
      const message = data && typeof data === 'object' ? String((data as Record<string, unknown>).msg ?? '') : '';
      throw new Error(`HTTP ${response.status} от 3x-ui${message ? `: ${message}` : ''}`);
    }
    if (!data || typeof data !== 'object') throw new Error('3x-ui вернула пустой API-ответ.');
    return data as ApiEnvelope<T>;
  }
}

function errorText(error: unknown): string {
  const cause = (error as { cause?: { code?: string; message?: string } } | null)?.cause;
  return [
    error instanceof Error ? error.message : String(error),
    cause?.code ?? '',
    cause?.message ?? ''
  ].filter(Boolean).join(' ');
}

function isTransientNetworkError(error: unknown): boolean {
  return /fetch failed|ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|EAI_AGAIN|socket hang up|other side closed|UND_ERR|network error/i.test(errorText(error));
}

function describePanelFetchError(error: unknown): string {
  const cause = (error as { cause?: { code?: string; message?: string } } | null)?.cause;
  const detail = [cause?.code, cause?.message].filter(Boolean).join(': ');
  return `Не удалось подключиться к 3x-ui через SSH-туннель${detail ? ` (${detail})` : ''}. Проверьте, что панель запущена, слушает 127.0.0.1 и SSH-соединение с MAIN доступно.`;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {};
    } catch { return {}; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function parseObjectField(value: unknown, fieldName: string): Record<string, unknown> {
  if (typeof value === 'string') {
    let parsed: unknown;
    try { parsed = JSON.parse(value); }
    catch { throw new Error(`Не удалось разобрать поле inbound 3x-ui: ${fieldName}. Обновление отменено, чтобы не потерять исходную конфигурацию.`); }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(`Поле inbound 3x-ui ${fieldName} не является JSON-объектом. Обновление отменено.`);
    return parsed as Record<string, unknown>;
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
  if (value === undefined || value === null) return {};
  throw new Error(`Поле inbound 3x-ui ${fieldName} имеет неподдерживаемый формат. Обновление отменено.`);
}

function safeJsonParse(value: string): unknown {
  try { return JSON.parse(value); }
  catch { throw new Error('Не удалось разобрать JSON из ответа 3x-ui.'); }
}

function extractCsrfToken(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return String(record.token ?? record.csrfToken ?? '');
  }
  return '';
}
