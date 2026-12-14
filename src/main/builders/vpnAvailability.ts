import type { ServerHealthReport } from '@shared/types';

/** How long a DOWN state must persist before it is recorded as an outage. */
export const VPN_DOWN_GRACE_MS = 3 * 60_000;

export interface VpnAvailabilityState {
  status: 'up' | 'down' | 'unknown';
  since: number;
  /** When the current failure sequence began; distinct from `since` for a
   * confirmed DOWN so the grace period does not restart after confirmation. */
  downSince?: number;
  /** False while DOWN is still inside the grace window (not yet journaled). */
  downConfirmed?: boolean;
  lastCheckedAt?: number;
  lastVerdict?: string;
  downReason?: string;
}

export interface VpnAvailabilityTransition {
  state: VpnAvailabilityState;
  event?: 'up' | 'down';
  message?: string;
}

export function initialVpnAvailability(now = Date.now()): VpnAvailabilityState {
  return { status: 'unknown', since: now };
}

/**
 * Turn successive health reports into up/down transitions. Transient failures
 * are ignored via a two-minute grace period; a known DOWN is cleared as soon
 * as one report is healthy, so recovery is never delayed.
 */
export function updateVpnAvailability(
  previous: VpnAvailabilityState,
  health: Pick<ServerHealthReport, 'ok' | 'verdict' | 'checkedAt'>,
  now = Date.now(),
): VpnAvailabilityTransition {
  const checkedAt = health.checkedAt || now;
  if (health.ok) {
    if (previous.status === 'up') {
      return {
        state: { ...previous, lastCheckedAt: checkedAt, lastVerdict: health.verdict, downReason: undefined },
      };
    }
    const isRecovery = previous.status === 'down';
    const message = isRecovery
      ? `VPN снова работает. Простой длился ${formatDuration(Math.max(0, now - previous.since))}. ${health.verdict}`
      : undefined;
    return {
      state: {
        status: 'up',
        since: checkedAt,
        downSince: undefined,
        downConfirmed: undefined,
        lastCheckedAt: checkedAt,
        lastVerdict: health.verdict,
        downReason: undefined,
      },
      // A first successful check is a baseline, not a recovery: no event.
      event: isRecovery ? 'up' : undefined,
      message,
    };
  }

  const reason = health.verdict || 'причина не указана';
  if (previous.status === 'down') {
    if (previous.downConfirmed) {
      return {
        state: { ...previous, lastCheckedAt: checkedAt, lastVerdict: health.verdict, downReason: reason },
      };
    }
    const downSince = previous.downSince ?? now;
    if (now - downSince < VPN_DOWN_GRACE_MS) {
      return {
        state: {
          ...previous,
          downSince,
          lastCheckedAt: checkedAt,
          lastVerdict: health.verdict,
          downReason: reason,
        },
      };
    }
    return {
      state: {
        ...previous,
        since: downSince,
        downSince: undefined,
        downConfirmed: true,
        lastCheckedAt: checkedAt,
        lastVerdict: health.verdict,
        downReason: reason,
      },
      event: 'down',
      message: `VPN недоступен: ${reason}`,
    };
  }
  if (previous.status === 'unknown') {
    return {
      state: {
        ...previous,
        status: 'down',
        since: now,
        downSince: now,
        lastCheckedAt: checkedAt,
        lastVerdict: health.verdict,
        downReason: reason,
      },
    };
  }
  const downSince = previous.downSince ?? now;
  if (now - downSince < VPN_DOWN_GRACE_MS) {
    return {
      state: {
        ...previous,
        status: 'down',
        downSince,
        lastCheckedAt: checkedAt,
        lastVerdict: health.verdict,
        downReason: reason,
      },
    };
  }
  return {
    state: {
      status: 'down',
      since: downSince,
      downSince: undefined,
      downConfirmed: true,
      lastCheckedAt: checkedAt,
      lastVerdict: health.verdict,
      downReason: reason,
    },
    event: 'down',
    message: `VPN недоступен: ${reason}`,
  };
}

function formatDuration(ms: number): string {
  const totalSeconds = Math.floor(ms / 1000);
  if (totalSeconds < 60) return `${totalSeconds} с`;
  const minutes = Math.floor(totalSeconds / 60);
  if (minutes < 60) return `${minutes} мин`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} ч ${minutes % 60} мин`;
  return `${Math.floor(hours / 24)} д ${hours % 24} ч`;
}
