import { describe, expect, it } from 'vitest';
import { buildHardeningScript } from '../../src/main/builders/hardening';

describe('low-memory AUX hardening order', () => {
  it('prepares and verifies SWAP before APT package operations', () => {
    const script = buildHardeningScript('198.51.100.10', 'aux', 443, true, true);
    const swapIndex = script.indexOf("SWAP_PATH='/swapfile-cascade'");
    const aptIndex = script.indexOf('apt-get update -y');
    const guardIndex = script.indexOf('Low-memory AUX requires at least 512 MiB active SWAP');

    expect(swapIndex).toBeGreaterThan(-1);
    expect(guardIndex).toBeGreaterThan(swapIndex);
    expect(aptIndex).toBeGreaterThan(guardIndex);
    expect(script).toContain('vm.swappiness=20');
  });

  it('does not add the low-memory-only abort guard to standard profiles', () => {
    const script = buildHardeningScript('198.51.100.10', 'aux', 443, true, false);
    expect(script).not.toContain('Low-memory AUX requires at least 512 MiB active SWAP');
  });
});
