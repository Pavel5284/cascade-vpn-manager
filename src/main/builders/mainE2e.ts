import { isIP } from 'node:net';

export interface MainCascadeE2eInput {
  clientPort: number;
  clientUuid: string;
  clientPublicKey: string;
  clientShortId: string;
  clientSni: string;
  /** Empty value is used by monitoring to detect a disabled Vision flow on MAIN. */
  flow?: 'xtls-rprx-vision' | '';
}

/**
 * Run a short-lived local Xray client on MAIN, connect it to MAIN's own
 * loopback-bound client listener, and fetch the observed egress IP through the
 * configured MAIN -> AUX route. The generated config is sent only over SSH
 * stdin and is stored in a private /run temporary directory that is removed
 * on every exit path.
 */
export function buildMainCascadeE2eScript(input: MainCascadeE2eInput): string {
  if (!Number.isInteger(input.clientPort) || input.clientPort < 1 || input.clientPort > 65535) {
    throw new Error('Некорректный клиентский порт MAIN для E2E-проверки.');
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.clientUuid)) {
    throw new Error('Некорректный UUID тестового клиента MAIN.');
  }
  if (!/^[A-Za-z0-9_+/=-]{16,256}$/.test(input.clientPublicKey)) {
    throw new Error('Некорректный публичный Reality key тестового клиента MAIN.');
  }
  if (!/^[a-fA-F0-9]{8,16}$/.test(input.clientShortId)) {
    throw new Error('Некорректный Reality shortId тестового клиента MAIN.');
  }
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/i.test(input.clientSni)) {
    throw new Error('Некорректный CLIENT SNI для E2E-проверки.');
  }
  if (input.flow !== undefined && input.flow !== '' && input.flow !== 'xtls-rprx-vision') {
    throw new Error('Некорректный flow для E2E-проверки.');
  }

  const clientConfig = {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'cascade-stage3-e2e-socks', listen: '127.0.0.1', port: 0,
      protocol: 'socks', settings: { auth: 'noauth', udp: false }
    }],
    outbounds: [{
      tag: 'to-main', protocol: 'vless',
      settings: {
        address: '127.0.0.1', port: input.clientPort, id: input.clientUuid,
        encryption: 'none', ...(input.flow === '' ? {} : { flow: 'xtls-rprx-vision' })
      },
      streamSettings: {
        network: 'tcp', security: 'reality',
        realitySettings: {
          serverName: input.clientSni, fingerprint: 'chrome', password: input.clientPublicKey,
          shortId: input.clientShortId, spiderX: '/'
        },
        sockopt: { domainStrategy: 'UseIPv4' }
      }
    }],
    routing: { domainStrategy: 'AsIs', rules: [{ type: 'field', network: 'tcp,udp', outboundTag: 'to-main' }] }
  };
  // Let the kernel select an available loopback port via port=0. The actual
  // bound port is read from the process socket table after Xray starts.
  const json = JSON.stringify(clientConfig, null, 2);
  const marker = 'CASCADE_STAGE3_E2E_CONFIG_EOF_4A9D7C';
  if (json.split(/\r?\n/).includes(marker)) throw new Error('Конфигурация тестового Xray содержит зарезервированный маркер.');

  return [
    'set -Eeuo pipefail',
    'umask 077',
    'workdir="$(mktemp -d /run/cascade-stage3-e2e.XXXXXX)"',
    'xray_pid=""',
    'cleanup() { if [[ -n "${xray_pid:-}" ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" 2>/dev/null || true; fi; rm -rf -- "$workdir"; }',
    'trap cleanup EXIT',
    'trap \'rc=$?; echo "CASCADE_E2E_EXIT=$rc" >&2; if [[ -s "$workdir/xray.log" ]]; then tail -n 35 "$workdir/xray.log" >&2; fi; exit "$rc"\' ERR',
    'case "$(uname -m)" in x86_64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-amd64";; aarch64|arm64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-arm64";; *) echo "Unsupported MAIN architecture: $(uname -m)" >&2; exit 80;; esac',
    '[[ -x "$XRAY_BIN" ]] || { echo "3x-ui Xray binary was not found at $XRAY_BIN" >&2; exit 81; }',
    `cat > "$workdir/client.json" <<'${marker}'`,
    json,
    marker,
    'chmod 0600 "$workdir/client.json"',
    'SOCKS_PORT="$(python3 - <<\'PY\'\nimport socket\ns = socket.socket()\ns.bind(("127.0.0.1", 0))\nprint(s.getsockname()[1])\ns.close()\nPY\n)"',
    'sed -i "s/\\\"port\\\": 0/\\\"port\\\": ${SOCKS_PORT}/" "$workdir/client.json"',
    '"$XRAY_BIN" run -test -config "$workdir/client.json"',
    '"$XRAY_BIN" run -config "$workdir/client.json" >"$workdir/xray.log" 2>&1 &',
    'xray_pid=$!',
    'listener_ready=0',
    'for attempt in $(seq 1 40); do',
    '  if ! kill -0 "$xray_pid" 2>/dev/null; then echo "Temporary Xray client exited before opening SOCKS" >&2; exit 82; fi',
    '  if ss -H -ltn "sport = :$SOCKS_PORT" 2>/dev/null | grep -q .; then listener_ready=1; break; fi',
    '  sleep 0.25',
    'done',
    '[[ "$listener_ready" == 1 ]] || { echo "Temporary Xray SOCKS listener did not become ready" >&2; exit 83; }',
    'egress_ip="$(curl -4 -fsS --max-time 20 --socks5-hostname "127.0.0.1:$SOCKS_PORT" https://api.ipify.org | tr -d "\\r\\n")"',
    'python3 - "$egress_ip" <<\'PY\'\nimport ipaddress, sys\nip = ipaddress.ip_address(sys.argv[1])\nif ip.version != 4:\n    raise SystemExit("E2E endpoint did not return an IPv4 address")\nPY',
    'printf "CASCADE_E2E_CLIENT_IP=%s\\n" "$egress_ip"',
    'printf "CASCADE_E2E_OK=1\\n"'
  ].join('\n') + '\n';
}

export function isIpv4Address(value: string): boolean {
  return isIP(value.trim()) === 4;
}
