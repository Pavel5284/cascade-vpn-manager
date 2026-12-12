import { describe, expect, it } from 'vitest';
import {
  CLIENT_IP_SESSION_GAP_MS,
  normalizeClientIp,
  normalizeClientIpSeenAt,
  shouldMergeClientIpSession
} from '../../src/main/builders/clientIpLog';

describe('client IP history helpers', () => {
  it('normalizes Unix seconds and milliseconds', () => {
    const now = 1_800_000_000_000;
    expect(normalizeClientIpSeenAt(1_700_000_000, now)).toBe(1_700_000_000_000);
    expect(normalizeClientIpSeenAt(1_700_000_000_000, now)).toBe(1_700_000_000_000);
  });

  it('parses the panel local-time string and clamps future timestamps', () => {
    const now = 1_800_000_000_000;
    const parsed = new Date('2026-12-10T15:04:05').getTime();
    expect(normalizeClientIpSeenAt('2026-12-10 15:04:05', now)).toBe(parsed);
    expect(normalizeClientIpSeenAt(now + 60 * 60 * 1000, now)).toBe(now);
    expect(normalizeClientIpSeenAt('', now)).toBe(now);
  });

  it('merges only sightings that belong to the same session window', () => {
    expect(shouldMergeClientIpSession(1_000, 1_000 + CLIENT_IP_SESSION_GAP_MS)).toBe(true);
    expect(shouldMergeClientIpSession(1_000, 1_000 + CLIENT_IP_SESSION_GAP_MS + 1)).toBe(false);
    expect(shouldMergeClientIpSession(1_000, 1_000 - CLIENT_IP_SESSION_GAP_MS)).toBe(true);
  });

  it('accepts IPv4/IPv6 only', () => {
    expect(normalizeClientIp(' 203.0.113.7 ')).toBe('203.0.113.7');
    expect(normalizeClientIp('[2001:db8::1]')).toBe('2001:db8::1');
    expect(normalizeClientIp('vpn.example.com')).toBe('');
    expect(normalizeClientIp('')).toBe('');
  });
});
