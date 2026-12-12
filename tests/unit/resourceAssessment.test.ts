import { describe, expect, it } from 'vitest';
import { assessVpsResources } from '../../src/main/builders/resourceAssessment';

describe('assessVpsResources low-memory AUX profile', () => {
  const base = {
    cpuCount: 1,
    diskDeviceGb: 10.7,
    rootFilesystemGiB: 8.6
  };

  it('accepts AUX with 543 MiB RAM and 1023 MiB active SWAP as a warning', () => {
    const result = assessVpsResources({
      ...base,
      role: 'aux',
      memoryMiB: 543,
      swapMiB: 1023
    });

    expect(result.ok).toBe(true);
    expect(result.warning).toBe(true);
    expect(result.memoryOk).toBe(false);
    expect(result.lowMemoryAuxAccepted).toBe(true);
  });

  it('does not allow low-memory AUX without at least 512 MiB SWAP', () => {
    const result = assessVpsResources({
      ...base,
      role: 'aux',
      memoryMiB: 543,
      swapMiB: 511
    });

    expect(result.ok).toBe(false);
    expect(result.lowMemoryAuxAccepted).toBe(false);
  });

  it('does not allow fewer than 512 MiB physical RAM, even with large SWAP', () => {
    const result = assessVpsResources({
      ...base,
      role: 'aux',
      memoryMiB: 511,
      swapMiB: 2048
    });

    expect(result.ok).toBe(false);
  });

  it('does not relax the MAIN physical-memory threshold', () => {
    const result = assessVpsResources({
      ...base,
      role: 'main',
      memoryMiB: 543,
      swapMiB: 2048
    });

    expect(result.ok).toBe(false);
    expect(result.lowMemoryAuxAccepted).toBe(false);
  });

  it('keeps the standard 900 MiB profile working without SWAP', () => {
    const result = assessVpsResources({
      ...base,
      role: 'aux',
      memoryMiB: 900,
      swapMiB: 0
    });

    expect(result.ok).toBe(true);
    expect(result.memoryOk).toBe(true);
    expect(result.lowMemoryAuxAccepted).toBe(false);
  });

  it('rejects a disk that is below the existing minimum', () => {
    const result = assessVpsResources({
      cpuCount: 1,
      role: 'aux',
      memoryMiB: 543,
      swapMiB: 1023,
      diskDeviceGb: 9.4,
      rootFilesystemGiB: 8.6
    });

    expect(result.ok).toBe(false);
    expect(result.diskOk).toBe(false);
  });
});
