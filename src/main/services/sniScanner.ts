import tls from 'node:tls';
import type { SniScanProgress, SniScanResult } from '@shared/types';

const MAX_HOSTS = 256;
const DEFAULT_CONCURRENCY = 32;
const DEFAULT_TIMEOUT_MS = 2500;
const HOSTNAME_PATTERN = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export interface ScanRange {
  first: string;
  last: string;
  hosts: string[];
}

function ipv4ToInt(value: string): number {
  const parts = value.trim().split('.');
  if (parts.length !== 4) throw new Error('Ожидается IPv4-адрес.');
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) throw new Error('Ожидается IPv4-адрес.');
    const octet = Number(part);
    if (octet < 0 || octet > 255) throw new Error('Октет IPv4 должен быть от 0 до 255.');
    result = (result * 256) + octet;
  }
  return result >>> 0;
}

function intToIpv4(value: number): string {
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

/** Expand an IPv4 CIDR or single address, capped at a /24 to avoid abusive scans. */
export function expandIpv4Range(input: string): ScanRange {
  const value = input.trim();
  const [address, bitsRaw] = value.split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 24 || bits > 32) {
    throw new Error('Допустимый диапазон — от /24 до /32 (не более 256 адресов).');
  }
  const ip = ipv4ToInt(address ?? '');
  const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  const first = (ip & mask) >>> 0;
  const last = (first | (~mask >>> 0)) >>> 0;
  const count = last - first + 1;
  if (count > MAX_HOSTS) throw new Error('Диапазон больше /24 не поддерживается.');
  const hosts: string[] = [];
  for (let current = first; current <= last; current += 1) hosts.push(intToIpv4(current));
  return { first: intToIpv4(first), last: intToIpv4(last), hosts };
}

function certDomains(cert: tls.PeerCertificate): string[] {
  const domains = new Set<string>();
  const commonName = typeof cert.subject?.CN === 'string' ? cert.subject.CN : '';
  if (commonName && !commonName.startsWith('*.')) domains.add(commonName.toLowerCase());
  if (typeof cert.subjectaltname === 'string') {
    for (const entry of cert.subjectaltname.split(',')) {
      const value = entry.trim();
      if (!value.toLowerCase().startsWith('dns:')) continue;
      const domain = value.slice(4).trim().toLowerCase();
      if (domain && !domain.startsWith('*.')) domains.add(domain);
    }
  }
  return [...domains].filter((domain) => HOSTNAME_PATTERN.test(domain));
}

function issuerName(cert: tls.PeerCertificate): string {
  const organization = cert.issuer?.O;
  if (Array.isArray(organization)) return organization.join(' | ');
  if (typeof organization === 'string') return organization;
  return typeof cert.issuer?.CN === 'string' ? cert.issuer.CN : '';
}

function certificateValid(cert: tls.PeerCertificate): boolean {
  const now = Date.now();
  const from = Date.parse(cert.valid_from ?? '');
  const to = Date.parse(cert.valid_to ?? '');
  return Number.isFinite(from) && Number.isFinite(to) && now >= from && now <= to;
}

function probeIp(ip: string, timeoutMs: number): Promise<SniScanResult[]> {
  return new Promise((resolve) => {
    let settled = false;
    const started = Date.now();
    const socket = tls.connect({
      host: ip,
      port: 443,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      timeout: timeoutMs
    });
    const finish = (results: SniScanResult[]) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(results);
    };
    socket.once('secureConnect', () => {
      const tlsVersion = socket.getProtocol() ?? '';
      const alpn = socket.alpnProtocol ?? '';
      const cert = socket.getPeerCertificate(false);
      const issuer = issuerName(cert);
      const domains = certDomains(cert);
      if (tlsVersion !== 'TLSv1.3' || alpn !== 'h2' || !issuer || !domains.length || !certificateValid(cert)) {
        finish([]);
        return;
      }
      const key = socket.getEphemeralKeyInfo();
      const curve = key && typeof key === 'object' && 'name' in key && typeof (key as { name?: unknown }).name === 'string'
        ? String((key as { name: string }).name)
        : '';
      const latencyMs = Date.now() - started;
      finish(domains.map((domain) => ({
        ip, domain, tls: tlsVersion, alpn, curve,
        certDomain: typeof cert.subject?.CN === 'string' ? cert.subject.CN : domain,
        issuer, latencyMs
      })));
    });
    socket.once('timeout', () => finish([]));
    socket.once('error', () => finish([]));
    socket.once('close', () => finish([]));
  });
}

export class SniScannerService {
  private cancelled = false;
  private running = false;

  cancel(): void { this.cancelled = true; }

  async scan(cidr: string, onProgress: (progress: SniScanProgress) => void): Promise<SniScanResult[]> {
    if (this.running) throw new Error('Сканирование уже выполняется.');
    const range = expandIpv4Range(cidr);
    this.running = true;
    this.cancelled = false;
    const byDomain = new Map<string, SniScanResult>();
    let scanned = 0;
    let cursor = 0;
    const total = range.hosts.length;
    try {
      const worker = async () => {
        while (!this.cancelled) {
          const index = cursor++;
          if (index >= range.hosts.length) return;
          const ip = range.hosts[index]!;
          const results = await probeIp(ip, DEFAULT_TIMEOUT_MS);
          scanned += 1;
          for (const result of results) {
            const previous = byDomain.get(result.domain);
            if (!previous || result.latencyMs < previous.latencyMs) byDomain.set(result.domain, result);
          }
          onProgress({ cidr, scanned, total, found: byDomain.size });
        }
      };
      await Promise.all(Array.from({ length: Math.min(DEFAULT_CONCURRENCY, total) }, worker));
      return [...byDomain.values()].sort((a, b) => a.latencyMs - b.latencyMs);
    } finally {
      this.running = false;
      this.cancelled = false;
    }
  }
}
