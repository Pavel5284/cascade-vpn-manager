import type { CascadeSettings } from '@shared/types';
import { buildMainRouting } from './mainRouting';

export interface AuxOutboundInput {
  host: string;
  port: number;
  uuid: string;
  publicKey: string;
  shortId: string;
  sni: string;
}

export interface ClientInboundInput {
  port: number;
  uuid: string;
  privateKey: string;
  shortId: string;
  /** Reality public key derived from privateKey; required for 3x-ui generated links. */
  publicKey?: string;
  sni: string;
  /** Optional Reality cover target; client SNI stays unchanged. */
  targetHost?: string;
  /** Public domain written into 3x-ui generated share links. */
  publicHost?: string;
  remark?: string;
  enabled?: boolean;
}

export function buildAuxOutbound(input: AuxOutboundInput): Record<string, unknown> {
  return {
    tag: 'aux',
    protocol: 'vless',
    settings: {
      address: input.host,
      port: input.port,
      id: input.uuid,
      encryption: 'none',
      flow: 'xtls-rprx-vision'
    },
    streamSettings: {
      network: 'raw',
      security: 'reality',
      realitySettings: {
        serverName: input.sni,
        fingerprint: 'chrome',
        password: input.publicKey,
        shortId: input.shortId,
        spiderX: '/'
      },
      sockopt: { domainStrategy: 'UseIPv4' }
    }
  };
}

export function buildClientInbound(input: ClientInboundInput): Record<string, unknown> {
  return {
    enable: input.enabled ?? true,
    remark: input.remark ?? 'Cascade VPN Manager',
    port: input.port,
    protocol: 'vless',
    shareAddrStrategy: input.publicHost ? 'custom' : 'node',
    shareAddr: input.publicHost ?? '',
    settings: {
      clients: [{ id: input.uuid, email: 'cascade-first', flow: 'xtls-rprx-vision', enable: true }],
      decryption: 'none'
    },
    streamSettings: {
      // 3x-ui v3.12.0 only preserves VLESS Vision flow on TCP+TLS/Reality inbounds.
      // `raw` is valid Xray transport, but makes the panel classify this inbound as
      // not flow-capable and omit the stored client flow from its generated config.
      network: 'tcp',
      security: 'reality',
      realitySettings: {
        show: false,
        target: `${input.targetHost ?? input.sni}:443`,
        xver: 0,
        serverNames: [input.sni],
        privateKey: input.privateKey,
        shortIds: [input.shortId],
        // 3x-ui builds panel/subscription links from this nested block.
        settings: {
          publicKey: input.publicKey ?? '',
          fingerprint: 'firefox',
          serverName: '',
          spiderX: '/',
          mldsa65Verify: ''
        }
      }
    },
    // routeOnly keeps the sniffed domain for routing decisions without
    // rewriting the connection destination (matches the working deployment).
    sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true }
  };
}

/** Change only the managed AUX outbound's SNI, preserving all other outbound options. */
export function replaceAuxOutboundSni(current: Record<string, unknown>, sni: string): Record<string, unknown> {
  const next = structuredClone(current);
  const outbounds = records(next.outbounds);
  const matches = outbounds.filter((item) => item.tag === 'aux' && item.protocol === 'vless');
  if (matches.length !== 1) throw new Error('Не найден единственный управляемый outbound aux. SNI MAIN не изменён.');
  const outbound = matches[0]!;
  const stream = asRecord(outbound.streamSettings);
  const reality = asRecord(stream.realitySettings);
  if (stream.security !== 'reality' || stream.network !== 'raw' || !reality.password || !reality.shortId || !reality.serverName) {
    throw new Error('Outbound aux не соответствует ожидаемой структуре VLESS + Reality + RAW. SNI не изменён.');
  }
  outbound.streamSettings = { ...stream, realitySettings: { ...reality, serverName: sni } };
  next.outbounds = outbounds;
  return next;
}

/** Change only the SNI fields of the managed client inbound returned by 3x-ui. */
export function replaceManagedClientInboundSni(inbound: Record<string, unknown>, sni: string): Record<string, unknown> {
  const next = structuredClone(inbound);
  const stream = asRecord(next.streamSettings);
  const reality = asRecord(stream.realitySettings);
  if (!['tcp', 'raw'].includes(String(stream.network)) || stream.security !== 'reality' || !reality.privateKey || !Array.isArray(reality.shortIds)) {
    throw new Error('Managed inbound не соответствует ожидаемой структуре VLESS + Reality + TCP/RAW. SNI не изменён.');
  }
  next.streamSettings = {
    ...stream,
    realitySettings: { ...reality, target: `${sni}:443`, serverNames: [sni] }
  };
  return next;
}

/** Change ONLY the Reality cover target, keeping the client SNI, keys and short IDs intact. */
export function replaceManagedClientInboundTarget(inbound: Record<string, unknown>, targetHost: string): Record<string, unknown> {
  const next = structuredClone(inbound);
  const stream = asRecord(next.streamSettings);
  const reality = asRecord(stream.realitySettings);
  const names = Array.isArray(reality.serverNames) ? reality.serverNames : [];
  if (!['tcp', 'raw'].includes(String(stream.network)) || stream.security !== 'reality' || !reality.privateKey || !Array.isArray(reality.shortIds) || names.length === 0) {
    throw new Error('Managed inbound не соответствует ожидаемой структуре VLESS + Reality + TCP/RAW. Cover target не изменён.');
  }
  next.streamSettings = {
    ...stream,
    realitySettings: { ...reality, target: `${targetHost}:443` }
  };
  return next;
}

/**
 * Preserve the panel-owned inbound and change only its transport to TCP.
 * 3x-ui v3.12.0 marks VLESS+Reality as Vision-flow-capable only when network=tcp.
 */
export function buildVisionCompatibleClientInboundUpdate(inbound: Record<string, unknown>): Record<string, unknown> {
  const next = structuredClone(inbound);
  const stream = asRecord(next.streamSettings);
  const reality = asRecord(stream.realitySettings);
  if (!['tcp', 'raw'].includes(String(stream.network)) || stream.security !== 'reality' || !reality.privateKey || !Array.isArray(reality.shortIds)) {
    throw new Error('Нельзя безопасно перевести управляемый inbound на TCP: его параметры Reality отличаются от ожидаемых.');
  }
  next.streamSettings = { ...stream, network: 'tcp' };
  const sniffing = asRecord(next.sniffing);
  next.sniffing = { ...sniffing, enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };
  return next;
}

/**
 * Stage 2 helper: merge only the app-managed AUX outbound.
 * All other Xray template sections (including routing and DNS) are preserved.
 */
export function mergeMainAuxOutbound(
  current: Record<string, unknown>,
  auxOutbound: Record<string, unknown>
): Record<string, unknown> {
  const next = structuredClone(current);
  const outbounds = Array.isArray(next.outbounds)
    ? [...(next.outbounds as Array<Record<string, unknown>>)]
    : [];
  const auxIndexes = outbounds.reduce<number[]>((indexes, item, index) => {
    if (item.tag === 'aux') indexes.push(index);
    return indexes;
  }, []);

  if (auxIndexes.length > 1) {
    throw new Error('В Xray template MAIN обнаружено несколько outbound с тегом aux. Автоматическое объединение остановлено.');
  }

  if (auxIndexes.length === 1) {
    outbounds[auxIndexes[0]!] = structuredClone(auxOutbound);
  } else {
    outbounds.push(structuredClone(auxOutbound));
  }

  next.outbounds = outbounds;
  return next;
}

/** Restore the DNS block captured before the first Stage 3 application. */
export function restoreStage3DnsBaseline(
  template: Record<string, unknown>,
  baselinePresent: boolean,
  baselineDns: unknown
): Record<string, unknown> {
  const next = structuredClone(template);
  if (baselinePresent) next.dns = structuredClone(baselineDns);
  else delete next.dns;
  return next;
}

/** Merge the full Stage 3 routing policy while retaining unrelated panel-owned settings. */
export function mergeMainTemplate(
  current: Record<string, unknown>,
  auxOutbound: Record<string, unknown>,
  settings: CascadeSettings
): Record<string, unknown> {
  const next = structuredClone(current);
  const outbounds = Array.isArray(next.outbounds) ? next.outbounds as Array<Record<string, unknown>> : [];
  const inbounds = Array.isArray(next.inbounds) ? next.inbounds as Array<Record<string, unknown>> : [];

  const hasOutbound = (tag: string) => outbounds.some((item) => item.tag === tag);
  const apiInbound = inbounds.some((item) => item.tag === 'api');
  const apiOutbound = hasOutbound('api');
  const directTag = hasOutbound('direct') ? 'direct' : (hasOutbound('freedom') ? 'freedom' : 'direct');
  const blockTag = hasOutbound('blocked') ? 'blocked' : (hasOutbound('block') ? 'block' : 'blocked');
  const existingDirect = outbounds.find((item) => item.tag === directTag);
  const existingBlock = outbounds.find((item) => item.tag === blockTag);
  if (existingDirect && existingDirect.protocol !== 'freedom') {
    throw new Error(`Outbound tag ${directTag} уже занят протоколом ${String(existingDirect.protocol)}; безопасный DIRECT outbound не будет подменён.`);
  }
  if (existingBlock && existingBlock.protocol !== 'blackhole') {
    throw new Error(`Outbound tag ${blockTag} уже занят протоколом ${String(existingBlock.protocol)}; блокирующий blackhole outbound не будет подменён.`);
  }

  if (!existingDirect) outbounds.push({ tag: directTag, protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' } });
  if (!existingBlock) outbounds.push({ tag: blockTag, protocol: 'blackhole' });

  const auxIndex = outbounds.findIndex((item) => item.tag === 'aux');
  if (auxIndex >= 0) outbounds[auxIndex] = auxOutbound;
  else outbounds.push(auxOutbound);

  const routing = typeof next.routing === 'object' && next.routing !== null
    ? next.routing as Record<string, unknown>
    : {};
  const built = buildMainRouting(settings, { direct: directTag, blocked: blockTag, api: 'api', aux: 'aux' });
  const generatedRules = built.rules as Array<Record<string, unknown>>;
  const rules = generatedRules.filter((rule) => !(rule.inboundTag && !apiInbound) && !(rule.outboundTag === 'api' && !apiOutbound));

  next.outbounds = outbounds;
  next.routing = { ...routing, domainStrategy: 'IPIfNonMatch', rules };
  if (settings.dnsRouting) {
    const russianDomains = [
      'domain:ru', 'domain:su', 'domain:xn--p1ai',
      ...settings.forceDirectDomains.map((domain) => `domain:${domain.trim().toLowerCase().replace(/^\.+|\.+$/g, '')}`).filter((domain) => domain !== 'domain:')
    ];
    const dns = typeof next.dns === 'object' && next.dns !== null ? next.dns as Record<string, unknown> : {};
    const existingServers = Array.isArray(dns.servers) ? dns.servers.filter((server) => {
      if (typeof server === 'string') return !['77.88.8.8', '1.1.1.1', '8.8.8.8'].includes(server);
      if (server && typeof server === 'object') return !['77.88.8.8', '1.1.1.1', '8.8.8.8'].includes(String((server as Record<string, unknown>).address ?? ''));
      return true;
    }) : [];
    next.dns = {
      ...dns,
      servers: [{ address: '77.88.8.8', domains: russianDomains }, ...existingServers, '1.1.1.1', '8.8.8.8'],
      queryStrategy: 'UseIPv4'
    };
  }
  return next;
}

export function assertMainTemplateReady(config: Record<string, unknown>, _clientPort: number): void {
  const outbounds = records(config.outbounds);
  const routing = asRecord(config.routing);
  const rules = records(routing.rules);
  const aux = outbounds.find((outbound) => outbound.tag === 'aux' && outbound.protocol === 'vless');
  if (!aux) throw new Error('Шаблон MAIN не содержит VLESS outbound aux.');
  const auxSettings = asRecord(aux.settings);
  const auxStream = asRecord(aux.streamSettings);
  const auxReality = asRecord(auxStream.realitySettings);
  if (!auxSettings.address || !Number(auxSettings.port) || !auxSettings.id) throw new Error('VLESS outbound aux не содержит адрес, порт и UUID.');
  if (auxStream.security !== 'reality' || !auxReality.serverName || !auxReality.password || !auxReality.shortId) throw new Error('VLESS outbound aux не содержит полные параметры REALITY.');
  if (routing.domainStrategy !== 'IPIfNonMatch') throw new Error('В MAIN не установлена domainStrategy IPIfNonMatch.');
  const privateRule = rules.find((rule) => Array.isArray(rule.ip) && rule.ip.includes('geoip:private'));
  if (!privateRule || typeof privateRule.outboundTag !== 'string') {
    throw new Error('В MAIN отсутствует правило блокировки приватных IP.');
  }
  const blockOutbound = outbounds.find((item) => item.tag === privateRule.outboundTag);
  if (!blockOutbound || blockOutbound.protocol !== 'blackhole') {
    throw new Error('Приватные IP должны направляться в blackhole outbound.');
  }
  const russianRule = rules.find((rule) => Array.isArray(rule.domain) && ['domain:ru', 'domain:su', 'domain:xn--p1ai'].every((domain) => rule.domain?.includes(domain)));
  if (!russianRule || typeof russianRule.outboundTag !== 'string') {
    throw new Error('В MAIN отсутствует правило отправки доменов RU/SU/РФ напрямую.');
  }
  const directOutbound = outbounds.find((item) => item.tag === russianRule.outboundTag);
  if (!directOutbound || directOutbound.protocol !== 'freedom') {
    throw new Error('Российские домены должны направляться в freedom/direct outbound.');
  }
  const finalRule = rules.at(-1);
  if (!finalRule || finalRule.network !== 'tcp,udp' || finalRule.outboundTag !== 'aux') {
    throw new Error('В MAIN отсутствует последнее fail-closed правило tcp,udp → aux.');
  }
}

export interface ManagedInboundExpectation {
  port: number;
  uuid: string;
  privateKey: string;
  shortId: string;
  sni: string;
  /** Expected Reality target when it differs from the client SNI (cover target mode). */
  targetHost?: string;
  enabled?: boolean;
  network?: 'tcp' | 'raw';
}

/** Validate identity and secrets without requiring Vision flow; used for legacy Stage 2 migration. */
export function assertManagedInboundIdentityCompatible(inbound: Record<string, unknown>, expected: ManagedInboundExpectation): void {
  if (Number(inbound.port) !== expected.port || inbound.protocol !== 'vless') {
    throw new Error('Inbound с меткой Cascade VPN Manager существует, но его порт или протокол отличаются. Он не будет перезаписан.');
  }
  if (expected.enabled !== undefined && inbound.enable !== expected.enabled) {
    throw new Error(`Managed inbound должен иметь состояние enable=${expected.enabled}. Автоматическое изменение остановлено.`);
  }
  const settings = asRecord(inbound.settings);
  const clients = vlessClientRecords(settings);
  if (settings.decryption !== 'none' || !clients.some((client) => client.id === expected.uuid)) {
    throw new Error('Существующий Cascade inbound содержит другой UUID клиента. Автоматическое изменение остановлено.');
  }
  const stream = asRecord(inbound.streamSettings);
  const reality = asRecord(stream.realitySettings);
  const shortIds = Array.isArray(reality.shortIds) ? reality.shortIds : [];
  const names = Array.isArray(reality.serverNames) ? reality.serverNames : [];
  const expectedNetwork = expected.network;
  const networkValid = expectedNetwork ? stream.network === expectedNetwork : ['tcp', 'raw'].includes(String(stream.network));
  if (!networkValid || stream.security !== 'reality' || reality.privateKey !== expected.privateKey || reality.target !== `${expected.targetHost ?? expected.sni}:443` || !shortIds.includes(expected.shortId) || !names.includes(expected.sni)) {
    throw new Error('Существующий Cascade inbound имеет другие параметры REALITY/transport. Он не будет перезаписан.');
  }
  const sniffing = asRecord(inbound.sniffing);
  const overrides = Array.isArray(sniffing.destOverride) ? sniffing.destOverride : [];
  if (sniffing.enabled !== true || !['http', 'tls', 'quic'].every((value) => overrides.includes(value))) {
    throw new Error('Существующий Cascade inbound не использует обязательный sniffing http/tls/quic.');
  }
}

/** Strict managed-inbound check including the flow required by VLESS Vision. */
export function assertManagedInboundCompatible(inbound: Record<string, unknown>, expected: ManagedInboundExpectation): void {
  assertManagedInboundIdentityCompatible(inbound, expected);
  const settings = asRecord(inbound.settings);
  const clients = vlessClientRecords(settings);
  if (!clients.some((client) => client.id === expected.uuid && effectiveVlessFlow(client, settings) === 'xtls-rprx-vision')) {
    throw new Error('Существующий Cascade inbound содержит UUID, но не содержит xtls-rprx-vision flow.');
  }
}

/**
 * 3x-ui only keeps VLESS Vision flow on TCP + TLS/Reality inbounds. A legacy RAW
 * inbound may still report a flow through the client API while its own settings
 * (and the running Xray config) carry none. A rollback has to restore the flow
 * the inbound can actually hold, otherwise a backup can never be verified.
 */
export function resolveManagedClientBaselineFlow(inbound: Record<string, unknown>, reportedFlow: string): string {
  const stream = asRecord(inbound.streamSettings);
  const flowCapable = stream.network === 'tcp' && (stream.security === 'reality' || stream.security === 'tls');
  if (!flowCapable) return '';
  return reportedFlow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : '';
}

export interface MainConfigExpectation {
  clientPort: number;
  clientUuid: string;
  clientShortId: string;
  clientSni: string;
  clientTargetHost?: string;
  auxHost: string;
  auxPort: number;
  auxUuid: string;
  auxPublicKey: string;
  auxShortId: string;
  auxSni: string;
  dnsRouting?: boolean;
  settings?: Pick<CascadeSettings, 'blockBittorrent' | 'useGeoTags' | 'forceDirectDomains' | 'forceAuxDomains'>;
}

/** Validate the Stage 2 outbound without requiring Stage 3 routing to be active. */
export function verifyMainAuxOutbound(config: Record<string, unknown>, expected: AuxOutboundInput): void {
  const aux = records(config.outbounds).find((item) => item.tag === 'aux' && item.protocol === 'vless');
  if (!aux) throw new Error('В активной конфигурации MAIN отсутствует VLESS outbound aux.');

  const settings = asRecord(aux.settings);
  const stream = asRecord(aux.streamSettings);
  const reality = asRecord(stream.realitySettings);
  const sockopt = asRecord(stream.sockopt);

  if (settings.address !== expected.host || Number(settings.port) !== expected.port || settings.id !== expected.uuid ||
      settings.encryption !== 'none' || settings.flow !== 'xtls-rprx-vision') {
    throw new Error('Параметры VLESS AUX outbound не совпадают с сохранёнными значениями.');
  }
  if (stream.network !== 'raw' || stream.security !== 'reality' || reality.serverName !== expected.sni ||
      reality.password !== expected.publicKey || reality.shortId !== expected.shortId || sockopt.domainStrategy !== 'UseIPv4') {
    throw new Error('Параметры REALITY AUX outbound не прошли проверку.');
  }
}

/** Check that the running Xray config contains the managed Vision client before routing is committed. */
export function verifyManagedClientRuntimeFlow(config: Record<string, unknown>, clientPort: number, clientUuid: string): void {
  const inbound = records(config.inbounds).find((item) => Number(item.port) === clientPort && item.protocol === 'vless');
  if (!inbound) throw new Error(`В активной конфигурации Xray MAIN не найден управляемый VLESS inbound на порту ${clientPort}.`);
  const settings = asRecord(inbound.settings);
  const clients = vlessClientRecords(settings);
  if (!clients.some((client) => client.id === clientUuid && effectiveVlessFlow(client, settings) === 'xtls-rprx-vision')) {
    throw new Error('3x-ui сохранила inbound, но активный Xray всё ещё не содержит xtls-rprx-vision для клиента Cascade.');
  }
  const stream = asRecord(inbound.streamSettings);
  if (stream.network !== 'tcp' || stream.security !== 'reality') {
    throw new Error('Активный клиентский inbound MAIN должен использовать TCP + Reality для VLESS Vision.');
  }
}

export function verifyAssembledMainConfig(config: Record<string, unknown>, expected: MainConfigExpectation): void {
  const inbounds = records(config.inbounds);
  const outbounds = records(config.outbounds);
  const routing = asRecord(config.routing);
  const rules = records(routing.rules);
  const inbound = inbounds.find((item) => Number(item.port) === expected.clientPort && item.protocol === 'vless');
  if (!inbound) throw new Error(`В активной конфигурации MAIN не найден VLESS inbound на порту ${expected.clientPort}.`);
  const inboundSettings = asRecord(inbound.settings);
  const clients = vlessClientRecords(inboundSettings);
  const clientMatches = clients.some((client) => client.id === expected.clientUuid);
  if (!clients.some((client) =>
    client.id === expected.clientUuid && effectiveVlessFlow(client, inboundSettings) === 'xtls-rprx-vision'
  )) {
    const effectiveFlows = [...new Set([
      typeof inboundSettings.flow === 'string' ? inboundSettings.flow : '',
      ...clients.map((client) => typeof client.flow === 'string' ? client.flow : '')
    ].filter(Boolean))];
    const clientFields = [...new Set(clients.flatMap((client) => Object.keys(client)))].sort();
    throw new Error(`Клиентский VLESS inbound MAIN не содержит сохранённый UUID/flow (clients/users: ${clients.length}; UUID совпал: ${clientMatches ? 'да' : 'нет'}; flow: ${effectiveFlows.join(', ') || 'не задан'}; поля клиента: ${clientFields.join(', ') || 'не обнаружены'}).`);
  }
  const inboundStream = asRecord(inbound.streamSettings);
  const inboundReality = asRecord(inboundStream.realitySettings);
  if (inboundStream.network !== 'tcp' || inboundStream.security !== 'reality' || !inboundReality.privateKey || inboundReality.target !== `${expected.clientTargetHost ?? expected.clientSni}:443` || !(Array.isArray(inboundReality.shortIds) && inboundReality.shortIds.includes(expected.clientShortId))) {
    throw new Error('Клиентский inbound MAIN не содержит ожидаемые параметры REALITY/TCP, необходимые для VLESS Vision.');
  }
  const sniffing = asRecord(inbound.sniffing);
  const overrides = Array.isArray(sniffing.destOverride) ? sniffing.destOverride : [];
  if (sniffing.enabled !== true || !['http', 'tls', 'quic'].every((value) => overrides.includes(value))) {
    throw new Error('В клиентском inbound MAIN не включён sniffing http/tls/quic.');
  }

  const aux = outbounds.find((item) => item.tag === 'aux' && item.protocol === 'vless');
  if (!aux) throw new Error('В активной конфигурации MAIN отсутствует outbound aux.');
  const auxSettings = asRecord(aux.settings);
  const auxStream = asRecord(aux.streamSettings);
  const auxReality = asRecord(auxStream.realitySettings);
  if (auxSettings.address !== expected.auxHost || Number(auxSettings.port) !== expected.auxPort || auxSettings.id !== expected.auxUuid || auxSettings.flow !== 'xtls-rprx-vision' || auxSettings.encryption !== 'none') {
    throw new Error('VLESS outbound aux содержит неправильные адрес, порт, UUID или flow.');
  }
  if (auxStream.network !== 'raw' || auxStream.security !== 'reality' || auxReality.serverName !== expected.auxSni || auxReality.password !== expected.auxPublicKey || auxReality.shortId !== expected.auxShortId) {
    throw new Error('VLESS outbound aux содержит неправильные параметры REALITY.');
  }
  if (routing.domainStrategy !== 'IPIfNonMatch') throw new Error('Активный Xray MAIN не использует IPIfNonMatch.');
  const privateRule = rules.find((rule) => Array.isArray(rule.ip) && rule.ip.includes('geoip:private'));
  if (!privateRule) throw new Error('В активной маршрутизации MAIN не блокируются приватные IP.');
  const blockOutbound = outbounds.find((item) => item.tag === privateRule.outboundTag);
  if (!blockOutbound || blockOutbound.protocol !== 'blackhole') throw new Error('Приватные IP должны направляться в blackhole, а не в обычный outbound.');

  const russianRuleIndex = rules.findIndex((rule) => Array.isArray(rule.domain) &&
    ['domain:ru', 'domain:su', 'domain:xn--p1ai'].every((domain) => rule.domain?.includes(domain)));
  if (russianRuleIndex < 0) throw new Error('В активной маршрутизации MAIN нет правила для RU/SU/РФ.');
  const russianRule = rules[russianRuleIndex]!;
  const directOutbound = outbounds.find((item) => item.tag === russianRule.outboundTag && item.protocol === 'freedom');
  if (!directOutbound) throw new Error('Российские домены должны направляться в freedom/direct outbound.');

  const settings = expected.settings;
  if (settings) {
    const normalize = (value: string) => `domain:${value.trim().toLowerCase().replace(/^\.+|\.+$/g, '')}`;
    const forceAux = [...new Set(settings.forceAuxDomains.map(normalize).filter((item) => item !== 'domain:'))];
    if (forceAux.length) {
      const forceAuxIndex = rules.findIndex((rule) => Array.isArray(rule.domain) &&
        forceAux.every((domain) => rule.domain?.includes(domain)) && rule.outboundTag === 'aux');
      if (forceAuxIndex < 0 || forceAuxIndex >= russianRuleIndex) {
        throw new Error('Правило «Всегда через AUX» отсутствует или стоит после правила российских доменов.');
      }
    }
    if (settings.blockBittorrent && !rules.some((rule) => Array.isArray(rule.protocol) && rule.protocol.includes('bittorrent') && rule.outboundTag === privateRule.outboundTag)) {
      throw new Error('В активной маршрутизации MAIN не подтверждена блокировка BitTorrent.');
    }
    if (settings.useGeoTags && !rules.some((rule) => Array.isArray(rule.ip) && rule.ip.includes('geoip:ru') && rule.outboundTag === directOutbound.tag)) {
      throw new Error('В активной маршрутизации MAIN не подтверждён geoip:ru → direct.');
    }
    const forceDirect = [...new Set(settings.forceDirectDomains.map(normalize).filter((item) => item !== 'domain:'))];
    if (forceDirect.length && !forceDirect.every((domain) => russianRule.domain?.includes(domain))) {
      throw new Error('Не все домены из списка «Всегда напрямую» присутствуют в direct-правиле.');
    }
  }

  const finalRule = rules.at(-1);
  if (!finalRule || finalRule.network !== 'tcp,udp' || finalRule.outboundTag !== 'aux') {
    throw new Error('Активная маршрутизация MAIN не завершена последним правилом tcp,udp → aux.');
  }

  if (expected.dnsRouting) {
    const dns = asRecord(config.dns);
    const dnsServers = Array.isArray(dns.servers) ? dns.servers : [];
    const ruDns = dnsServers.find((item) => asRecord(item).address === '77.88.8.8');
    const ruDomains = Array.isArray(asRecord(ruDns).domains) ? asRecord(ruDns).domains as string[] : [];
    if (!['domain:ru', 'domain:su', 'domain:xn--p1ai'].every((domain) => ruDomains.includes(domain))) {
      throw new Error('DNS routing включён, но российские домены не привязаны к 77.88.8.8.');
    }
    const hasResolver = (address: string) => dnsServers.some((item) => item === address || asRecord(item).address === address);
    if (!hasResolver('1.1.1.1') || !hasResolver('8.8.8.8') || dns.queryStrategy !== 'UseIPv4') {
      throw new Error('DNS routing не содержит IPv4 fallback-резолверы 1.1.1.1/8.8.8.8 или UseIPv4.');
    }
  }
}

/**
 * Xray accepts both settings.clients and settings.users. When `clients` is
 * present and non-null, Xray uses it in preference to `users` (even if it is
 * an empty array). Keep this precedence identical to Xray's config loader.
 * Xray also inherits settings.flow when a client has no explicit flow.
 */
function vlessClientRecords(settings: Record<string, any>): Array<Record<string, any>> {
  const selected = settings.clients !== undefined && settings.clients !== null
    ? settings.clients
    : settings.users;
  return records(parseArrayField(selected));
}

function parseArrayField(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  try { return JSON.parse(value) as unknown; }
  catch { return undefined; }
}

function effectiveVlessFlow(client: Record<string, any>, settings: Record<string, any>): string {
  const clientFlow = typeof client.flow === 'string' ? client.flow.trim() : '';
  if (clientFlow) return clientFlow;
  return typeof settings.flow === 'string' ? settings.flow.trim() : '';
}

function records(value: unknown): Array<Record<string, any>> {
  return Array.isArray(value) ? value.filter((item): item is Record<string, any> => !!item && typeof item === 'object' && !Array.isArray(item)) : [];
}

function asRecord(value: unknown): Record<string, any> {
  if (typeof value === 'string') {
    try { const parsed: unknown = JSON.parse(value); return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, any> : {}; }
    catch { return {}; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {};
}
