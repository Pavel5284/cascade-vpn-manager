import { describe, expect, it } from 'vitest';
import {
  initialVpnAvailability,
  updateVpnAvailability,
  VPN_DOWN_GRACE_MS,
} from '@main/builders/vpnAvailability';

describe('VPN up/down journal', () => {
  const up = { ok: true, verdict: 'Канал работает', checkedAt: 1_000 };
  const down = { ok: false, verdict: 'MAIN недоступен', checkedAt: 2_000 };

  it('treats the first UP as a baseline without writing an event', () => {
    const result = updateVpnAvailability(initialVpnAvailability(1_000), up, 1_000);
    expect(result.event).toBeUndefined();
    expect(result.state.status).toBe('up');
  });

  it('ignores repeated UP reports', () => {
    const first = updateVpnAvailability(initialVpnAvailability(1_000), up, 1_000);
    const second = updateVpnAvailability(first.state, { ...up, checkedAt: 3_000 }, 3_000);
    expect(second.event).toBeUndefined();
  });

  it('enters probation on the first failure and waits before recording an outage', () => {
    const seen = updateVpnAvailability({ status: 'up', since: 1_000 }, down, 2_000);
    expect(seen.event).toBeUndefined();
    expect(seen.state.status).toBe('down');
    expect(seen.state.downSince).toBe(2_000);
    const persisted = updateVpnAvailability(seen.state, down, 2_000 + VPN_DOWN_GRACE_MS - 1);
    expect(persisted.event).toBeUndefined();
    expect(persisted.state.status).toBe('down');
  });

  it('records DOWN after the grace period and does not repeat it', () => {
    const at = 2_000 + VPN_DOWN_GRACE_MS;
    const probation = updateVpnAvailability({ status: 'up', since: 1_000 }, down, 2_000).state;
    const outage = updateVpnAvailability(probation, { ...down, checkedAt: at }, at);
    expect(outage.event).toBe('down');
    expect(outage.state.since).toBe(2_000);
    expect(outage.message).toContain('MAIN недоступен');
    const repeated = updateVpnAvailability(outage.state, down, at + 60_000);
    expect(repeated.event).toBeUndefined();
  });

  it('records recovery immediately and includes the outage duration', () => {
    const downAt = 2_000;
    const probation = updateVpnAvailability({ status: 'up', since: 1_000 }, down, downAt).state;
    const confirmedAt = downAt + VPN_DOWN_GRACE_MS;
    const outage = updateVpnAvailability(probation, { ...down, checkedAt: confirmedAt }, confirmedAt).state;
    const backAt = confirmedAt + 5 * 60_000;
    const recovered = updateVpnAvailability(outage, { ...up, checkedAt: backAt }, backAt);
    expect(recovered.event).toBe('up');
    expect(recovered.state.status).toBe('up');
    expect(recovered.message).toContain(`${(VPN_DOWN_GRACE_MS + 5 * 60_000) / 60_000} мин`);
  });
});
