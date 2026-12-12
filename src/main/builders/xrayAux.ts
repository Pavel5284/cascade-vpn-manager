export interface AuxXrayConfigInput {
  uuid: string;
  port: number;
  sni: string;
  privateKey: string;
  shortId: string;
  listen?: string;
}

export function buildAuxXrayConfig(input: AuxXrayConfigInput): Record<string, unknown> {
  return {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'in-reality', listen: input.listen ?? '0.0.0.0', port: input.port, protocol: 'vless',
      settings: { users: [{ id: input.uuid, flow: 'xtls-rprx-vision' }], decryption: 'none' },
      streamSettings: {
        method: 'raw', rawSettings: {}, security: 'reality',
        realitySettings: { show: false, target: `${input.sni}:443`, xver: 0, serverNames: [input.sni], privateKey: input.privateKey, shortIds: [input.shortId] }
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'] }
    }],
    outbounds: [
      { tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4' } },
      { tag: 'blocked', protocol: 'blackhole' }
    ]
  };
}

/** Update only the managed AUX REALITY inbound's target and accepted server names. */
export function replaceAuxInboundSni(current: Record<string, unknown>, sni: string): Record<string, unknown> {
  const next = structuredClone(current);
  const inbounds = Array.isArray(next.inbounds)
    ? (next.inbounds as Array<Record<string, unknown>>)
    : [];
  const matches = inbounds.filter((item) => item.tag === 'in-reality' && item.protocol === 'vless');
  if (matches.length !== 1) throw new Error('В конфигурации AUX не найден единственный управляемый REALITY inbound.');
  const inbound = matches[0]!;
  const stream = asRecord(inbound.streamSettings);
  const reality = asRecord(stream.realitySettings);
  if (stream.security !== 'reality' || stream.network !== 'raw' && stream.method !== 'raw' || !reality.privateKey || !Array.isArray(reality.shortIds)) {
    throw new Error('Inbound AUX не соответствует ожидаемой структуре REALITY/RAW. SNI не изменён.');
  }
  inbound.streamSettings = {
    ...stream,
    realitySettings: { ...reality, target: `${sni}:443`, serverNames: [sni] }
  };
  next.inbounds = inbounds;
  return next;
}

function asRecord(value: unknown): Record<string, any> {
  if (typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, any> : {};
    } catch { return {}; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {};
}

export function serializeXrayConfig(config: Record<string, unknown>): string {
  return JSON.stringify(config, null, 2) + '\n';
}

/**
 * Writes an AUX config through the SSH channel stdin using a quoted heredoc.
 * Secret material is never placed in remote command arguments or process lists.
 */
export function buildAuxConfigApplyScript(configJson: string, port: number): string {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Некорректный порт Xray AUX.');
  const marker = 'CASCADE_AUX_XRAY_CONFIG_EOF_8F31C7';
  if (configJson.split(/\r?\n/).includes(marker)) throw new Error('Конфигурация содержит зарезервированный маркер передачи.');
  return [
    'set -Eeuo pipefail',
    "CURRENT_STEP='initialize-config-apply'",
    'tmp_config_dir=""',
    'tmp_config=""',
    'cleanup_config_tmp() { if [ -n "${tmp_config_dir:-}" ] && [ -d "$tmp_config_dir" ]; then rm -rf -- "$tmp_config_dir" || true; fi; }',
    'on_exit() { local rc=$?; cleanup_config_tmp; if [ "$rc" -ne 0 ]; then printf "CASCADE_FAILED_STEP=%s\\nCASCADE_EXIT_CODE=%s\\n" "$CURRENT_STEP" "$rc" >&2; fi; }',
    'trap on_exit EXIT',
    'umask 077',
    "CURRENT_STEP='prepare-config-directory'",
    'install -d -m 0750 -o root -g xray /usr/local/etc/xray',
    "CURRENT_STEP='backup-existing-config'",
    'if [ -f /usr/local/etc/xray/config.json ]; then install -d -m 0700 /var/backups/cascade; cp -a /usr/local/etc/xray/config.json "/var/backups/cascade/aux-config.$(date +%Y%m%d%H%M%S).json"; fi',
    "CURRENT_STEP='create-temporary-config'",
    'tmp_config_dir=$(mktemp -d /usr/local/etc/xray/.cascade-config.XXXXXX)',
    'tmp_config="$tmp_config_dir/config.json"',
    "CURRENT_STEP='write-temporary-config'",
    `cat > "$tmp_config" <<'${marker}'`,
    configJson.trimEnd(),
    marker,
    "CURRENT_STEP='set-config-owner'",
    'chown root:xray "$tmp_config"',
    "CURRENT_STEP='set-config-permissions'",
    'chmod 0640 "$tmp_config"',
    "CURRENT_STEP='validate-xray-config'",
    'xray run -test -format=json -config "$tmp_config"',
    "CURRENT_STEP='activate-config-file'",
    'mv -f "$tmp_config" /usr/local/etc/xray/config.json',
    'rmdir "$tmp_config_dir"',
    'tmp_config_dir=""',
    'tmp_config=""',
    "CURRENT_STEP='enable-xray-service'",
    'systemctl enable --now xray',
    "CURRENT_STEP='restart-xray-service'",
    'systemctl restart xray',
    "CURRENT_STEP='verify-xray-service'",
    'systemctl is-active --quiet xray',
    "CURRENT_STEP='verify-xray-listener'",
    'listener_ready=0',
    `for attempt in $(seq 1 30); do if ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then listener_ready=1; break; fi; if ! systemctl is-active --quiet xray; then sleep 0.5; continue; fi; sleep 0.5; done`,
    'if [ "$listener_ready" -ne 1 ]; then echo "Xray AUX did not open TCP port after 15 seconds" >&2; systemctl status xray --no-pager -l >&2 || true; journalctl -u xray -n 40 --no-pager >&2 || true; ss -ltnp >&2 || true; exit 52; fi',
    "CURRENT_STEP='complete'",
    "echo 'CASCADE_AUX_CONFIG_APPLY_OK=1'",
    ''
  ].join('\n');
}
