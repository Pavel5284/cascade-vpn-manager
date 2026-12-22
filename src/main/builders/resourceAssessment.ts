export interface ResourceAssessmentInput {
  cpuCount: number;
  memoryMiB: number;
  diskDeviceGb: number;
  rootFilesystemGiB: number;
  /** Low-memory exception is deliberately restricted to the active AUX node. */
  role?: 'main' | 'main-parallel' | 'aux' | 'aux-standby' | 'retired';
  swapMiB?: number;
}

export interface ResourceAssessment {
  ok: boolean;
  warning: boolean;
  memoryOk: boolean;
  diskOk: boolean;
  lowMemoryAuxAccepted: boolean;
}

/**
 * Compare provider-class resources with what Linux exposes to userspace.
 * Standard nodes require at least 900 MiB of physical RAM. An active AUX may
 * use the experimental low-memory profile from 512 MiB RAM, but only when at
 * least 512 MiB SWAP is already active. SWAP is never counted as physical RAM.
 */
export function assessVpsResources(input: ResourceAssessmentInput): ResourceAssessment {
  const memoryOk = input.memoryMiB >= 900;
  const lowMemoryAuxAccepted =
    input.role === 'aux' &&
    input.memoryMiB >= 512 &&
    (input.swapMiB ?? 0) >= 512;

  const diskKnown = input.diskDeviceGb > 0;
  const diskOk = diskKnown
    ? input.diskDeviceGb >= 9.5
    : input.rootFilesystemGiB >= 8;

  const warning = (diskOk && !diskKnown) || lowMemoryAuxAccepted;
  const memoryEligible = memoryOk || lowMemoryAuxAccepted;

  return {
    ok: input.cpuCount >= 1 && memoryEligible && diskOk,
    warning,
    memoryOk,
    diskOk,
    lowMemoryAuxAccepted
  };
}
