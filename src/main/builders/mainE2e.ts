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
  if (!/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(input.clientSni)) {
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

export interface AuxDirectE2eInput {
  auxHost: string;
  auxPort: number;
  auxUuid: string;
  auxPublicKey: string;
  auxShortId: string;
  auxSni: string;
}

/**
 * Run a short-lived local Xray client on MAIN that connects directly to the
 * candidate AUX Reality inbound with the stored AUX credentials and fetches the
 * observed egress IP through that AUX. Used before switching MAIN's outbound to
 * prove that reality authentication and real data flow through the new AUX
 * work. The generated config is sent only over SSH stdin and is stored in a
 * private temporary directory removed on every exit path.
 */
export function buildAuxDirectE2eScript(input: AuxDirectE2eInput): string {
  if (!Number.isInteger(input.auxPort) || input.auxPort < 1 || input.auxPort > 65535) {
    throw new Error('Некорректный порт AUX для E2E-проверки.');
  }
  const hostValid = isIP(input.auxHost) !== 0 ||
    /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(input.auxHost);
  if (!hostValid) {
    throw new Error('Некорректный адрес AUX для E2E-проверки.');
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.auxUuid)) {
    throw new Error('Некорректный UUID AUX для E2E-проверки.');
  }
  if (!/^[A-Za-z0-9_+/=-]{16,256}$/.test(input.auxPublicKey)) {
    throw new Error('Некорректный публичный Reality key AUX для E2E-проверки.');
  }
  if (!/^[a-fA-F0-9]{8,16}$/.test(input.auxShortId)) {
    throw new Error('Некорректный Reality shortId AUX для E2E-проверки.');
  }
  if (!/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(input.auxSni)) {
    throw new Error('Некорректный AUX SNI для E2E-проверки.');
  }

  const clientConfig = {
    log: { loglevel: 'warning' },
    inbounds: [{
      tag: 'cascade-aux-e2e-socks', listen: '127.0.0.1', port: 0,
      protocol: 'socks', settings: { auth: 'noauth', udp: false }
    }],
    outbounds: [{
      tag: 'to-aux', protocol: 'vless',
      settings: {
        address: input.auxHost, port: input.auxPort, id: input.auxUuid,
        encryption: 'none', flow: 'xtls-rprx-vision'
      },
      streamSettings: {
        network: 'raw', security: 'reality',
        realitySettings: {
          serverName: input.auxSni, fingerprint: 'chrome', password: input.auxPublicKey,
          shortId: input.auxShortId, spiderX: '/'
        },
        sockopt: { domainStrategy: 'UseIPv4' }
      }
    }],
    routing: { domainStrategy: 'AsIs', rules: [{ type: 'field', network: 'tcp,udp', outboundTag: 'to-aux' }] }
  };
  const json = JSON.stringify(clientConfig, null, 2);
  const marker = 'CASCADE_AUX_E2E_CONFIG_EOF_7B2E4D';
  if (json.split(/\r?\n/).includes(marker)) throw new Error('Конфигурация тестового Xray содержит зарезервированный маркер.');

  return [
    'set -Eeuo pipefail',
    'umask 077',
    'workdir="$(mktemp -d /run/cascade-aux-e2e.XXXXXX)"',
    'xray_pid=""',
    'cleanup() { if [[ -n "${xray_pid:-}" ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" 2>/dev/null || true; fi; rm -rf -- "$workdir"; }',
    'trap cleanup EXIT',
    'trap \'rc=$?; echo "CASCADE_AUX_E2E_EXIT=$rc" >&2; if [[ -s "$workdir/xray.log" ]]; then tail -n 35 "$workdir/xray.log" >&2; fi; exit "$rc"\' ERR',
    'case "$(uname -m)" in x86_64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-amd64";; aarch64|arm64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-arm64";; *) echo "Unsupported MAIN architecture: $(uname -m)" >&2; exit 80;; esac',
    'if [[ ! -x "$XRAY_BIN" ]]; then XRAY_BIN="$(command -v xray || true)"; fi',
    '[[ -n "$XRAY_BIN" && -x "$XRAY_BIN" ]] || { echo "MAIN Xray binary was not found" >&2; exit 81; }',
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
    'python3 - "$egress_ip" <<\'PY\'\nimport ipaddress, sys\nip = ipaddress.ip_address(sys.argv[1])\nif ip.version != 4:\n    raise SystemExit("AUX E2E endpoint did not return an IPv4 address")\nPY',
    'printf "CASCADE_AUX_E2E_CLIENT_IP=%s\\n" "$egress_ip"',
    'printf "CASCADE_AUX_E2E_OK=1\\n"'
  ].join('\n') + '\n';
}

export interface AuxDirectE2eArgsInput {
  auxUuid: string;
  auxPublicKey: string;
  auxShortId: string;
}

/**
 * Dynamic variant of {@link buildAuxDirectE2eScript} for the server-side
 * watchdog. AUX credentials are fixed from the encrypted snapshot, while the
 * candidate host, port and SNI are passed as arguments at failover time.
 */
export function buildAuxDirectE2eArgsScript(input: AuxDirectE2eArgsInput): string {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.auxUuid)) {
    throw new Error('Некорректный UUID AUX для E2E-проверки.');
  }
  if (!/^[A-Za-z0-9_+/=-]{16,256}$/.test(input.auxPublicKey)) {
    throw new Error('Некорректный публичный Reality key AUX для E2E-проверки.');
  }
  if (!/^[a-fA-F0-9]{8,16}$/.test(input.auxShortId)) {
    throw new Error('Некорректный Reality shortId AUX для E2E-проверки.');
  }
  const pythonMarker = 'CASCADE_AUX_E2E_PY_EOF_9D4C2A';
  const pythonScript = [
    'import ipaddress',
    'import json',
    'import re',
    'import socket',
    'import sys',
    'from pathlib import Path',
    '',
    'output_path, host, raw_port, sni = sys.argv[1:5]',
    `AUX_UUID = ${JSON.stringify(input.auxUuid)}`,
    `AUX_PUBLIC_KEY = ${JSON.stringify(input.auxPublicKey)}`,
    `AUX_SHORT_ID = ${JSON.stringify(input.auxShortId)}`,
    '',
    'host = host.strip().lower()',
    'sni = sni.strip().lower()',
    'try:',
    '    port = int(raw_port)',
    'except Exception:',
    '    raise SystemExit("invalid AUX port")',
    'if port < 1 or port > 65535:',
    '    raise SystemExit("invalid AUX port")',
    'HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", re.I)',
    'SNI_RE = re.compile(r"^(?=.{3,253}$)(?=.*\\.)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)',
    'try:',
    '    ipaddress.ip_address(host)',
    '    host_ok = True',
    'except ValueError:',
    '    host_ok = bool(HOST_RE.match(host))',
    'if not host_ok:',
    '    raise SystemExit("invalid AUX host")',
    'sni_ip = False',
    'try:',
    '    ipaddress.ip_address(sni)',
    '    sni_ip = True',
    'except ValueError:',
    '    pass',
    'if sni_ip or not SNI_RE.match(sni):',
    '    raise SystemExit("invalid AUX SNI")',
    'sock = socket.socket()',
    'sock.bind(("127.0.0.1", 0))',
    'socks_port = sock.getsockname()[1]',
    'sock.close()',
    'config = {',
    '    "log": {"loglevel": "warning"},',
    '    "inbounds": [{',
    '        "tag": "cascade-aux-e2e-socks", "listen": "127.0.0.1", "port": socks_port,',
    '        "protocol": "socks", "settings": {"auth": "noauth", "udp": False}',
    '    }],',
    '    "outbounds": [{',
    '        "tag": "to-aux", "protocol": "vless",',
    '        "settings": {',
    '            "address": host, "port": port, "id": AUX_UUID,',
    '            "encryption": "none", "flow": "xtls-rprx-vision"',
    '        },',
    '        "streamSettings": {',
    '            "network": "raw", "security": "reality",',
    '            "realitySettings": {',
    '                "serverName": sni, "fingerprint": "chrome", "password": AUX_PUBLIC_KEY,',
    '                "shortId": AUX_SHORT_ID, "spiderX": "/"',
    '            },',
    '            "sockopt": {"domainStrategy": "UseIPv4"}',
    '        }',
    '    }],',
    '    "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "to-aux"}]}',
    '}',
    'Path(output_path).write_text(json.dumps(config, indent=2), encoding="utf-8")',
  ].join('\n');
  return [
    '#!/usr/bin/env bash',
    'set -Eeuo pipefail',
    'umask 077',
    'host="${1:-}"',
    'port="${2:-}"',
    'sni="${3:-}"',
    'if [[ -z "$host" || -z "$port" || -z "$sni" ]]; then',
    '  echo "usage: e2e_aux.sh <aux-host> <aux-port> <aux-sni>" >&2',
    '  exit 2',
    'fi',
    'workdir="$(mktemp -d /run/cascade-aux-e2e.XXXXXX)"',
    'xray_pid=""',
    'cleanup() { if [[ -n "${xray_pid:-}" ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" 2>/dev/null || true; fi; rm -rf -- "$workdir"; }',
    'trap cleanup EXIT',
    'trap \'rc=$?; echo "CASCADE_AUX_E2E_EXIT=$rc" >&2; if [[ -s "$workdir/xray.log" ]]; then tail -n 35 "$workdir/xray.log" >&2; fi; exit "$rc"\' ERR',
    'case "$(uname -m)" in x86_64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-amd64";; aarch64|arm64) XRAY_BIN="/usr/local/x-ui/bin/xray-linux-arm64";; *) echo "Unsupported MAIN architecture: $(uname -m)" >&2; exit 80;; esac',
    'if [[ ! -x "$XRAY_BIN" ]]; then XRAY_BIN="$(command -v xray || true)"; fi',
    '[[ -n "$XRAY_BIN" && -x "$XRAY_BIN" ]] || { echo "MAIN Xray binary was not found" >&2; exit 81; }',
    `python3 - "$workdir/client.json" "$host" "$port" "$sni" <<'${pythonMarker}'`,
    pythonScript,
    pythonMarker,
    'chmod 0600 "$workdir/client.json"',
    'SOCKS_PORT="$(python3 - "$workdir/client.json" <<\'PY\'',
    'import json, sys',
    'print(json.load(open(sys.argv[1], encoding="utf-8"))["inbounds"][0]["port"])',
    'PY',
    ')"',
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
    'python3 - "$egress_ip" <<\'PY\'',
    'import ipaddress, sys',
    'ip = ipaddress.ip_address(sys.argv[1])',
    'if ip.version != 4:',
    '    raise SystemExit("AUX E2E endpoint did not return an IPv4 address")',
    'PY',
    'printf "CASCADE_AUX_E2E_CLIENT_IP=%s\\n" "$egress_ip"',
    'printf "CASCADE_AUX_E2E_OK=1\\n"'
  ].join('\n') + '\n';
}

/** Backwards-friendly aliases used by the cover-auto install/tests. */
export const buildAuxDirectE2eDynamicScript = buildAuxDirectE2eArgsScript;
export const buildCoverAutoAuxE2eScript = buildAuxDirectE2eArgsScript;

export function isIpv4Address(value: string): boolean {
  return isIP(value.trim()) === 4;
}
