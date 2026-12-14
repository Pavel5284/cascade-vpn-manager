export interface InterfaceCounterSample {
  iface: string;
  rxBytes: number;
  txBytes: number;
  sampledAt: number;
}

export interface InterfaceSpeed {
  iface: string;
  rxBps: number;
  txBps: number;
  windowMs: number;
}

/**
 * Read the default-route interface counters twice, one second apart. Only
 * /proc/net/dev is read: the sample is passive and creates no traffic, so it
 * cannot compete with clients for bandwidth.
 */
export function buildInterfaceCountersScript(): string {
  return `set -Eeuo pipefail
iface=$(ip -o -4 route show default 2>/dev/null | awk '{print $5; exit}')
[[ -n "$iface" ]] || iface=$(ip -o route show default 2>/dev/null | awk '{print $5; exit}')
[[ -n "$iface" ]] || { echo "CASCADE_IFACE_ERROR=no default route"; exit 0; }
read_sample() {
  awk -v want="$iface:" -v now="$(date +%s%3N)" '$1 == want { printf "CASCADE_SAMPLE_IFACE=%s\\nCASCADE_SAMPLE_RX=%s\\nCASCADE_SAMPLE_TX=%s\\nCASCADE_SAMPLE_TS=%s\\n", want, $2, $10, now; found = 1 } END { exit found ? 0 : 3 }' /proc/net/dev
}
echo "CASCADE_IFACE=$iface"
read_sample
sleep 1
read_sample
`;
}

export function parseInterfaceCounters(
  output: string,
): { iface: string; samples: InterfaceCounterSample[] } | null {
  const iface = (output.match(/^CASCADE_IFACE=(.*)$/m)?.[1] ?? '').trim();
  const samples: InterfaceCounterSample[] = [];
  let pending: Partial<InterfaceCounterSample> = {};
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/^CASCADE_SAMPLE_(IFACE|RX|TX|TS)=(.*)$/);
    if (!match) continue;
    const key = match[1];
    const value = (match[2] ?? '').trim();
    if (key === 'IFACE') pending = { iface: value };
    else if (key === 'RX') pending.rxBytes = Number(value);
    else if (key === 'TX') pending.txBytes = Number(value);
    else if (key === 'TS') {
      pending.sampledAt = Number(value);
      if (
        pending.iface &&
        Number.isFinite(pending.rxBytes) &&
        Number.isFinite(pending.txBytes) &&
        Number.isFinite(pending.sampledAt)
      ) {
        samples.push({
          iface: pending.iface,
          rxBytes: pending.rxBytes!,
          txBytes: pending.txBytes!,
          sampledAt: pending.sampledAt,
        });
      }
      pending = {};
    }
  }
  return iface && samples.length >= 2 ? { iface, samples } : null;
}

export function computeInterfaceSpeed(samples: InterfaceCounterSample[]): InterfaceSpeed | null {
  if (samples.length < 2) return null;
  const previous = samples[samples.length - 2]!;
  const current = samples[samples.length - 1]!;
  const windowMs = current.sampledAt - previous.sampledAt;
  if (!(windowMs > 0)) return null;
  const rx = current.rxBytes - previous.rxBytes;
  const tx = current.txBytes - previous.txBytes;
  return {
    iface: current.iface || previous.iface,
    // A reboot resets the counters: a negative delta is zero, not a spike.
    rxBps: rx > 0 ? Math.round((rx * 1000) / windowMs) : 0,
    txBps: tx > 0 ? Math.round((tx * 1000) / windowMs) : 0,
    windowMs,
  };
}

/**
 * The sender's tx and the receiver's rx describe the same packets, so the
 * smaller value is the best estimate of what actually crossed the link.
 */
export function estimateLinkRates(
  main: Pick<InterfaceSpeed, 'rxBps' | 'txBps'>,
  aux: Pick<InterfaceSpeed, 'rxBps' | 'txBps'>,
): { mainToAuxBps: number; auxToMainBps: number } {
  return {
    mainToAuxBps: Math.min(main.txBps, aux.rxBps),
    auxToMainBps: Math.min(aux.txBps, main.rxBps),
  };
}
