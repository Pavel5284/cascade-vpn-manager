import { describe, expect, it } from 'vitest';
import {
  buildInterfaceCountersScript,
  computeInterfaceSpeed,
  estimateLinkRates,
  parseInterfaceCounters,
} from '@main/builders/linkSpeed';

describe('passive MAIN-AUX link speed', () => {
  it('parses two counter samples and derives bytes per second', () => {
    const output = [
      'CASCADE_IFACE=eth0',
      'CASCADE_SAMPLE_IFACE=eth0',
      'CASCADE_SAMPLE_RX=1000',
      'CASCADE_SAMPLE_TX=2000',
      'CASCADE_SAMPLE_TS=1700000000000',
      'CASCADE_SAMPLE_IFACE=eth0',
      'CASCADE_SAMPLE_RX=31000',
      'CASCADE_SAMPLE_TX=62000',
      'CASCADE_SAMPLE_TS=1700000001000',
    ].join('\n');
    const parsed = parseInterfaceCounters(output);
    expect(parsed?.iface).toBe('eth0');
    expect(parsed?.samples).toHaveLength(2);
    expect(computeInterfaceSpeed(parsed!.samples)).toMatchObject({
      iface: 'eth0',
      rxBps: 30000,
      txBps: 60000,
      windowMs: 1000,
    });
  });

  it('rejects incomplete output and a zero-length window', () => {
    expect(parseInterfaceCounters('CASCADE_IFACE=eth0')).toBeNull();
    expect(
      computeInterfaceSpeed([
        { iface: 'eth0', rxBytes: 10, txBytes: 10, sampledAt: 2000 },
        { iface: 'eth0', rxBytes: 20, txBytes: 20, sampledAt: 2000 },
      ]),
    ).toBeNull();
  });

  it('treats a counter reset as zero instead of a negative rate', () => {
    expect(
      computeInterfaceSpeed([
        { iface: 'eth0', rxBytes: 1_000_000, txBytes: 1_000_000, sampledAt: 1000 },
        { iface: 'eth0', rxBytes: 10, txBytes: 10, sampledAt: 2000 },
      ]),
    ).toMatchObject({ rxBps: 0, txBps: 0 });
  });

  it('estimates each direction from sender tx and receiver rx', () => {
    expect(estimateLinkRates({ rxBps: 900, txBps: 5000 }, { rxBps: 4800, txBps: 300 })).toEqual({
      mainToAuxBps: 4800,
      auxToMainBps: 300,
    });
  });

  it('builds a read-only script that does not touch the network stack', () => {
    const script = buildInterfaceCountersScript();
    expect(script).toContain('/proc/net/dev');
    expect(script).not.toMatch(/ip link set|tc qdisc|iptables|nft add/);
  });
});
