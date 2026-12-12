import { isIP } from 'node:net';

/** Two sightings of the same (client, IP) closer than this belong to one session. */
export const CLIENT_IP_SESSION_GAP_MS = 15 * 60 * 1000;
/** Local IP history is kept for half a year, then pruned. */
export const CLIENT_IP_RETENTION_MS = 180 * 24 * 60 * 60 * 1000;

/**
 * 3x-ui reports IP timestamps either as Unix seconds (the grouped
 * `clientIpsByGuid` endpoint) or as a local-time string (the per-client
 * `ips/:email` endpoint). Normalize both to epoch milliseconds and never
 * accept a future timestamp.
 */
export function normalizeClientIpSeenAt(value: unknown, now = Date.now()): number {
  let parsed = Number.NaN;
  if (typeof value === 'number') {
    parsed = value;
  } else if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return now;
    const numeric = Number(trimmed);
    if (Number.isFinite(numeric) && numeric > 0) parsed = numeric;
    else parsed = Date.parse(trimmed.includes('T') ? trimmed : trimmed.replace(' ', 'T'));
  }
  if (!Number.isFinite(parsed) || parsed <= 0) return now;
  // Unix seconds are ~1.8e9; milliseconds are ~1.8e12.
  const milliseconds = parsed < 1e12 ? parsed * 1000 : parsed;
  return Math.min(milliseconds, now);
}

/** Keep an IP session open when the panel still reports the same sighting. */
export function shouldMergeClientIpSession(lastSeen: number, seenAt: number, gapMs = CLIENT_IP_SESSION_GAP_MS): boolean {
  return Math.abs(seenAt - lastSeen) <= gapMs;
}

/** Store only real IPv4/IPv6 addresses returned by the panel. */
export function normalizeClientIp(value: unknown): string {
  if (typeof value !== 'string') return '';
  const ip = value.trim().replace(/^\[|\]$/g, '');
  return isIP(ip) ? ip : '';
}
