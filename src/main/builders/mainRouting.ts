import type { CascadeSettings } from '@shared/types';

export interface RoutingTags { direct: string; blocked: string; api: string; aux: string; }
export const DEFAULT_ROUTING_TAGS: RoutingTags = { direct: 'direct', blocked: 'blocked', api: 'api', aux: 'aux' };

function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
}

export function buildMainRouting(settings: CascadeSettings, tags: RoutingTags = DEFAULT_ROUTING_TAGS): Record<string, unknown> {
  const forceAux = [...new Set(settings.forceAuxDomains.map(normalizeDomain).filter(Boolean))];
  const forceDirect = [...new Set(settings.forceDirectDomains.map(normalizeDomain).filter(Boolean))];
  const rules: Array<Record<string, unknown>> = [
    { type: 'field', inboundTag: [tags.api], outboundTag: tags.api },
    { type: 'field', ip: ['geoip:private'], outboundTag: tags.blocked }
  ];
  if (settings.blockBittorrent) rules.push({ type: 'field', protocol: ['bittorrent'], outboundTag: tags.blocked });
  // DNS stays on the Russian node; otherwise the client cannot resolve names
  // before the fail-closed AUX rule takes over.
  rules.push({ type: 'field', network: 'udp', port: '53', outboundTag: tags.direct });
  rules.push({ type: 'field', network: 'tcp', port: '53', outboundTag: tags.direct });
  if (forceAux.length) rules.push({ type: 'field', domain: forceAux.map((domain) => `domain:${domain}`), outboundTag: tags.aux });
  const directDomains = ['domain:ru', 'domain:su', 'domain:xn--p1ai', ...forceDirect.map((domain) => `domain:${domain}`)];
  rules.push({ type: 'field', domain: directDomains, outboundTag: tags.direct });
  if (settings.useGeoTags) {
    rules.push({ type: 'field', domain: ['geosite:located-in-ru'], outboundTag: tags.direct });
    rules.push({ type: 'field', ip: ['geoip:ru'], outboundTag: tags.direct });
  }
  rules.push({ type: 'field', network: 'tcp,udp', outboundTag: tags.aux });
  return { domainStrategy: 'IPIfNonMatch', rules };
}

export function explainDomain(domain: string, settings: CascadeSettings): { route: 'direct' | 'aux' | 'blocked'; reason: string } {
  const normalized = normalizeDomain(domain);
  if (!normalized || !/^[a-z0-9.-]+$/.test(normalized)) throw new Error('Введите корректный домен без протокола и пути.');
  if (normalized === 'localhost' || normalized.endsWith('.localhost') || normalized.endsWith('.local')) return { route: 'blocked', reason: 'Локальный домен относится к приватной зоне.' };
  if (settings.blockBittorrent && normalized === 'bittorrent') return { route: 'blocked', reason: 'Протокол BitTorrent блокируется настройкой.' };
  if (settings.forceAuxDomains.some((d) => normalizeDomain(d) === normalized || normalized.endsWith(`.${normalizeDomain(d)}`))) return { route: 'aux', reason: 'Домен включён в список «Всегда через AUX» (он имеет приоритет над РФ-правилом).' };
  if (settings.forceDirectDomains.some((d) => normalizeDomain(d) === normalized || normalized.endsWith(`.${normalizeDomain(d)}`))) return { route: 'direct', reason: 'Домен включён в список «Всегда напрямую».' };
  if (/\.(ru|su|xn--p1ai)$/.test(normalized)) return { route: 'direct', reason: 'Доменная зона .ru, .su или .рф направляется напрямую.' };
  return { route: 'aux', reason: settings.fallbackToMain ? 'По умолчанию AUX; fallback на MAIN разрешён в расширенных настройках.' : 'Не совпало с прямыми правилами: внешний трафик идёт через AUX (fail-closed).' };
}
