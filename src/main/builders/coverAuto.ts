import { buildAuxDirectE2eArgsScript, buildMainCascadeE2eScript } from './mainE2e';
import { buildSniProbeScript } from './sniProbe';

export interface CoverAutoStandby {
  id: string;
  host: string;
  sshPort: number;
  sshUser: string;
}

export interface CoverAutoConfigInput {
  panelPort: number;
  basePath: string;
  username: string;
  password: string;
  clientPort: number;
  clientUuid: string;
  clientPublicKey: string;
  clientShortId: string;
  clientSni: string;
  originalTarget: string;
  currentTarget: string;
  auxServerId?: string;
  auxHost: string;
  auxPort: number;
  auxSshPort: number;
  auxSshUser: string;
  auxUuid?: string;
  auxPublicKey?: string;
  auxShortId?: string;
  originalAuxSni: string;
  currentAuxSni: string;
  autoFailoverAux?: boolean;
  standbys?: CoverAutoStandby[];
  candidates: string[];
  intervalSec: number;
}

export const COVER_AUTO_DIR = '/root/.cascade-manager/cover-auto';
export const COVER_AUTO_SERVICE = 'cascade-cover-auto.service';
export const COVER_AUTO_AUX_HELPER_PATH = `${COVER_AUTO_DIR}/aux-control.py`;
/** Bump when agent.py/probe.sh/config contract changes; the app auto-updates installed agents. */
export const COVER_AUTO_AGENT_VERSION = 14;

/** Server-side copy of the operator's SNI pool. The agent re-reads it every cycle. */
export function buildCoverPoolBody(candidates: string[]): string {
  return JSON.stringify({ updatedAt: Date.now(), candidates }, null, 2);
}

export function buildCoverPoolSyncScript(candidates: string[]): string {
  const encoded = Buffer.from(buildCoverPoolBody(candidates), 'utf8').toString('base64');
  return `set -Eeuo pipefail
install -d -m 0700 ${COVER_AUTO_DIR}
base64 -d > ${COVER_AUTO_DIR}/pool.json <<'CASCADE_POOL_EOF'
${encoded}
CASCADE_POOL_EOF
chmod 0600 ${COVER_AUTO_DIR}/pool.json
echo CASCADE_COVER_POOL_SAVED=1
`;
}

export function buildCoverAutoConfig(input: CoverAutoConfigInput): string {
  return JSON.stringify(
    {
      agentVersion: COVER_AUTO_AGENT_VERSION,
      panelPort: input.panelPort,
      basePath: input.basePath,
      username: input.username,
      password: input.password,
      clientPort: input.clientPort,
      clientUuid: input.clientUuid,
      clientPublicKey: input.clientPublicKey,
      clientShortId: input.clientShortId,
      clientSni: input.clientSni,
      originalTarget: input.originalTarget,
      currentTarget: input.currentTarget,
      auxServerId: input.auxServerId ?? '',
      auxHost: input.auxHost,
      auxPort: input.auxPort,
      auxSshPort: input.auxSshPort,
      auxSshUser: input.auxSshUser,
      auxUuid: input.auxUuid ?? '',
      auxPublicKey: input.auxPublicKey ?? '',
      auxShortId: input.auxShortId ?? '',
      originalAuxSni: input.originalAuxSni,
      currentAuxSni: input.currentAuxSni,
      autoFailoverAux: Boolean(input.autoFailoverAux),
      standbys: Array.isArray(input.standbys) ? input.standbys : [],
      candidates: input.candidates,
      intervalSec: Math.max(15, input.intervalSec),
    },
    null,
    2,
  );
}

export function buildCoverAutoE2eScript(cfg: CoverAutoConfigInput): string {
  return buildMainCascadeE2eScript({
    clientPort: cfg.clientPort,
    clientUuid: cfg.clientUuid,
    clientPublicKey: cfg.clientPublicKey,
    clientShortId: cfg.clientShortId,
    clientSni: cfg.clientSni,
  });
}

/** Direct MAIN → AUX E2E script with dynamic host/port/SNI and fixed AUX credentials. */
export function buildCoverAutoAuxE2eScript(
  input: Pick<CoverAutoConfigInput, 'auxUuid' | 'auxPublicKey' | 'auxShortId'>
): string {
  if (!input.auxUuid || !input.auxPublicKey || !input.auxShortId) {
    throw new Error('В снапшоте отсутствуют ключи AUX для динамической E2E-проверки.');
  }
  return buildAuxDirectE2eArgsScript({
    auxUuid: input.auxUuid,
    auxPublicKey: input.auxPublicKey,
    auxShortId: input.auxShortId,
  });
}

/**
 * Probe the restricted AUX helper from MAIN using the agent's dedicated SSH key.
 * The known_hosts file is created inside a temporary directory and never
 * replaces the live one while the old agent may still be running.
 */
export function buildCoverAutoAuxAccessProbeScript(input: {
  host: string;
  sshPort: number;
  sshUser: string;
  knownHostsLine: string;
}): string {
  if (!input.host.trim()) throw new Error('Не указан адрес AUX для проверки helper-доступа.');
  if (!Number.isInteger(input.sshPort) || input.sshPort < 1 || input.sshPort > 65535) {
    throw new Error('Некорректный SSH-порт AUX для проверки helper-доступа.');
  }
  const user = input.sshUser.trim();
  if (!/^[a-zA-Z0-9._-]{1,64}$/.test(user)) throw new Error('Некорректный SSH-пользователь AUX для проверки helper-доступа.');
  const knownHosts = input.knownHostsLine.trim();
  if (!knownHosts) throw new Error('Не передан подтверждённый host key AUX для проверки helper-доступа.');
  const host = input.host.trim();
  const sshHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  const target = `${user}@${sshHost}`;
  const encodedKnownHosts = b64(knownHosts + '\n');
  return `set -Eeuo pipefail
dir=${COVER_AUTO_DIR}
key="$dir/aux_key"
[[ -s "$key" ]] || { echo 'CASCADE_AUX_ACCESS_ERROR=missing aux_key' >&2; exit 1; }
tmp="$(mktemp -d /run/cascade-aux-access.XXXXXX)"
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT
base64 -d > "$tmp/known_hosts" <<'CASCADE_KNOWN_HOSTS_EOF'
${encodedKnownHosts}
CASCADE_KNOWN_HOSTS_EOF
chmod 0600 "$tmp/known_hosts"
ssh_aux() {
  ssh -n -F /dev/null -T -i "$key" -p ${input.sshPort} \
    -o BatchMode=yes \
    -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$tmp/known_hosts" \
    -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -o ConnectionAttempts=1 \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    -o LogLevel=ERROR \
    ${shellQuoteSingle(target)} "$1" </dev/null
}
if ! sni_out="$(ssh_aux get-sni 2>"$tmp/get-sni.err")"; then
  cat "$tmp/get-sni.err" >&2 || true
  printf 'CASCADE_AUX_ACCESS_ERROR=get-sni failed\\n' >&2
  exit 1
fi
if ! egress_out="$(ssh_aux egress-ip 2>"$tmp/egress-ip.err")"; then
  cat "$tmp/egress-ip.err" >&2 || true
  printf 'CASCADE_AUX_ACCESS_ERROR=egress-ip failed\\n' >&2
  exit 1
fi
printf '%s\\n' "$sni_out"
printf '%s\\n' "$egress_out"
printf 'CASCADE_AUX_ACCESS_OK=1\\n'
`;
}

function shellQuoteSingle(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildCoverAutoProbeScripts(candidates: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  candidates.forEach((candidate, index) => {
    out[`probe_${index}.sh`] = buildSniProbeScript(candidate);
  });
  return out;
}

/** One generic probe script so the agent can validate domains added to pool.json later. */
export function buildCoverAutoGenericProbeScript(): string {
  return `#!/usr/bin/env bash
set +e
host="$1"
[[ -n "$host" ]] || exit 2
[[ "$host" =~ ^[a-z0-9.-]+$ ]] || exit 2
probe_file="$(mktemp /tmp/cascade-sni-probe.XXXXXX 2>/dev/null)" || exit 3
success_file="$(mktemp /tmp/cascade-sni-success.XXXXXX 2>/dev/null)" || { rm -f "$probe_file"; exit 3; }
cleanup() { rm -f "$probe_file" "$success_file"; }
trap cleanup EXIT
passed_count=0
attempt_count=3
for attempt in 1 2 3; do
  timeout 12 openssl s_client -connect "$host:443" -servername "$host" -tls1_3 -alpn h2 -verify 5 -verify_return_error -verify_hostname "$host" -showcerts </dev/null >"$probe_file" 2>&1
  last_exit=$?
  if grep -Fq 'TLSv1.3' "$probe_file" && grep -Fq 'ALPN protocol: h2' "$probe_file" && { grep -Fq 'Verify return code: 0 (ok)' "$probe_file" || grep -Fq 'Verification: OK' "$probe_file"; } && (( last_exit == 0 )); then
    passed_count=$((passed_count + 1))
    cp "$probe_file" "$success_file"
  fi
  sleep 1
done
printf 'SNI_PROBE_SUCCESS_COUNT=%s\\n' "$passed_count"
printf 'SNI_PROBE_ATTEMPT_COUNT=%s\\n' "$attempt_count"
exit 0
`;
}

/** Python agent. It never embeds credentials: they are read from the 0600 config file. */
export function buildCoverAutoAgentScript(): string {
  return `#!/usr/bin/env python3
"""Cascade cover-target watchdog. Runs on MAIN without the desktop app."""
import ipaddress
import json
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import http.cookiejar
from pathlib import Path

BASE = Path(__file__).resolve().parent
CFG_PATH = BASE / "config.json"
STATE_PATH = BASE / "state.json"
LOG_PATH = BASE / "events.jsonl"
PANEL = None
LAST_SKIP_AT = 0
CANDIDATES = []
HOSTNAME_RE = re.compile(r"^(?=.{3,253}$)(?=.*\\.)(?![0-9.]+$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$", re.I)


def hostname_ok(value):
    host = str(value or "").strip().lower()
    return host if HOSTNAME_RE.match(host) else ""


def valid_ipv4(value):
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except Exception:
        return ""
    return str(addr) if addr.version == 4 else ""


def safe_int(value, fallback):
    try:
        return int(value)
    except Exception:
        return fallback


def load_cfg():
    with open(CFG_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def order_candidates(values):
    """Normalize the pool and keep timeweb.com as the very last fallback."""
    cleaned = []
    for value in values or []:
        domain = str(value).strip().lower()
        if domain and domain not in cleaned:
            cleaned.append(domain)
    if "timeweb.com" in cleaned:
        cleaned = [domain for domain in cleaned if domain != "timeweb.com"] + ["timeweb.com"]
    return cleaned


def load_candidates():
    """Read the pool saved by the desktop app; fall back to the install-time list."""
    try:
        with open(BASE / "pool.json", "r", encoding="utf-8") as fh:
            data = json.load(fh)
        values = data.get("candidates") if isinstance(data, dict) else data
        if isinstance(values, list):
            cleaned = order_candidates(values)
            if cleaned:
                return cleaned
    except Exception:
        pass
    return order_candidates(CFG.get("candidates") or [])


def as_obj(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def load_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            value = json.load(fh)
            return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def save_state(update):
    """Merge updates so availability flags survive target changes."""
    current = load_state()
    current.update(update)
    tmp = STATE_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(current, fh, ensure_ascii=False)
    tmp.replace(STATE_PATH)


def log_event(action, old, new, ok, reason, scope="main"):
    record = {
        "ts": int(time.time() * 1000),
        "action": action,
        "from": old,
        "to": new,
        "ok": ok,
        "reason": str(reason)[:300],
        "scope": scope
    }
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\\n")
    try:
        lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) > 500:
            LOG_PATH.write_text("\\n".join(lines[-500:]) + "\\n", encoding="utf-8")
    except Exception:
        pass


def log_skip(current, reason, scope="main"):
    """Avoid writing the same no-action line on every interval."""
    global LAST_SKIP_AT
    now = time.time()
    if now - LAST_SKIP_AT < 1800:
        return
    LAST_SKIP_AT = now
    log_event("skip", current, current, None, reason, scope)


def csrf_from(raw):
    raw = raw.strip()
    if raw.startswith("{") or raw.startswith('"'):
        try:
            obj = json.loads(raw)
        except Exception:
            return raw
        if isinstance(obj, str):
            return obj
        if isinstance(obj, dict):
            value = obj.get("obj", obj.get("token") or obj.get("csrfToken") or "")
            if isinstance(value, dict):
                value = value.get("token") or value.get("csrfToken") or ""
            return value if isinstance(value, str) else ""
        return ""
    return raw


class PanelApi:
    def __init__(self, cfg):
        self.host = "127.0.0.1:%d" % int(cfg["panelPort"])
        self.base = "/" + str(cfg["basePath"]).strip("/")
        self.username = cfg["username"]
        self.password = cfg["password"]
        self.csrf = ""
        self.scheme = "http"
        self.jar = http.cookiejar.CookieJar()
        self.ssl_context = ssl.create_default_context()
        self.ssl_context.check_hostname = False
        self.ssl_context.verify_mode = ssl.CERT_NONE
        self.opener = None
        self._build_opener()

    def _build_opener(self):
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if self.scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=self.ssl_context))
        self.opener = urllib.request.build_opener(*handlers)

    def raw(self, method, path, body=None, csrf=False):
        headers = {}
        if csrf and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        data = None
        if body is not None:
            if isinstance(body, dict):
                data = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            else:
                data = str(body).encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        url = "%s://%s%s%s" % (self.scheme, self.host, self.base, path)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with self.opener.open(req, timeout=30) as resp:
            return resp.read().decode("utf-8", "replace")

    def login(self):
        errors = []
        for scheme in ("http", "https"):
            self.scheme = scheme
            self.csrf = ""
            self.jar.clear()
            self._build_opener()
            try:
                self.csrf = csrf_from(self.raw("GET", "/csrf-token"))
                if not self.csrf:
                    raise RuntimeError("no initial CSRF token")
                login_raw = self.raw("POST", "/login", {"username": self.username, "password": self.password}, True)
                try:
                    login_body = json.loads(login_raw)
                except Exception:
                    login_body = None
                if not isinstance(login_body, dict) or not login_body.get("success"):
                    msg = str(login_body.get("msg") or "") if isinstance(login_body, dict) else login_raw[:120]
                    raise RuntimeError("login rejected: " + (msg or "no success flag"))
                self.csrf = csrf_from(self.raw("GET", "/csrf-token"))
                if not self.csrf:
                    raise RuntimeError("no CSRF token after login")
                return
            except Exception as exc:
                errors.append("%s://%s: %s" % (scheme, self.host, str(exc)[:120]))
        raise RuntimeError("panel login failed: " + " | ".join(errors)[:300])

    def api(self, method, path, body=None, retry=True):
        try:
            raw = self.raw(method, path, body, True)
        except urllib.error.HTTPError as exc:
            if retry and exc.code in (401, 403, 404):
                self.login()
                return self.api(method, path, body, retry=False)
            raise RuntimeError("%s panel API HTTP %s: %s" % (self.scheme, exc.code, exc.reason))
        except Exception as exc:
            raise RuntimeError("%s panel API request failed: %s" % (self.scheme, str(exc)[:160]))
        try:
            envelope = json.loads(raw)
        except Exception:
            raise RuntimeError("%s panel API returned non-JSON: %s" % (self.scheme, raw[:120]))
        if not isinstance(envelope, dict) or not envelope.get("success"):
            msg = str(envelope.get("msg") or "request rejected") if isinstance(envelope, dict) else "request rejected"
            if retry and ("login" in msg.lower() or "unauth" in msg.lower() or "csrf" in msg.lower()):
                self.login()
                return self.api(method, path, body, retry=False)
            raise RuntimeError("%s panel API: %s" % (self.scheme, msg))
        return envelope.get("obj")


def panel_for(cfg):
    global PANEL
    if PANEL is None:
        PANEL = PanelApi(cfg)
        PANEL.login()
    return PANEL


def active_aux(cfg=None, state=None):
    """Return the currently active AUX from state.json with a CFG fallback."""
    cfg = cfg or CFG
    state = state if isinstance(state, dict) else load_state()
    host = str(state.get("auxHost") or cfg.get("auxHost") or "").strip()
    aux_id = str(state.get("auxServerId") or cfg.get("auxServerId") or "")
    return {
        "id": aux_id,
        "host": host,
        "port": safe_int(state.get("auxPort") or cfg.get("auxPort"), 443),
        "sshPort": safe_int(state.get("auxSshPort") or cfg.get("auxSshPort"), 22),
        "sshUser": str(state.get("auxSshUser") or cfg.get("auxSshUser") or "root").strip() or "root",
    }


def standby_aux(item):
    if not isinstance(item, dict):
        return None
    host = str(item.get("host") or "").strip()
    if not host:
        return None
    return {
        "id": str(item.get("id") or ""),
        "host": host,
        "port": safe_int(CFG.get("auxPort"), 443),
        "sshPort": safe_int(item.get("sshPort"), 22),
        "sshUser": str(item.get("sshUser") or "root").strip() or "root",
    }


def set_target(cfg, host):
    panel = panel_for(cfg)
    inbounds = panel.api("GET", "/panel/api/inbounds/list")
    row = next((item for item in inbounds if item.get("remark") == "Cascade VPN Manager"), None)
    if not row or not isinstance(row.get("id"), int) or row["id"] < 1:
        raise RuntimeError("managed inbound not found")
    stream = as_obj(row.get("streamSettings"))
    reality = as_obj(stream.get("realitySettings"))
    names = reality.get("serverNames") or []
    if cfg["clientSni"] not in names:
        raise RuntimeError("client SNI mismatch; refusing to edit inbound")
    old = str(reality.get("target") or "").split(":")[0]
    reality["target"] = str(host) + ":443"
    stream["realitySettings"] = reality
    payload = {
        "enable": bool(row.get("enable")),
        "remark": row.get("remark") or "",
        "listen": row.get("listen") or "",
        "port": row.get("port"),
        "protocol": row.get("protocol"),
        "expiryTime": row.get("expiryTime") or 0,
        "total": row.get("total") or 0,
        "settings": as_obj(row.get("settings")),
        "streamSettings": stream,
        "sniffing": as_obj(row.get("sniffing")),
        "shareAddrStrategy": row.get("shareAddrStrategy") if isinstance(row.get("shareAddrStrategy"), str) else "node",
        "shareAddr": row.get("shareAddr") if isinstance(row.get("shareAddr"), str) else ""
    }
    panel.api("POST", "/panel/api/inbounds/update/%d" % row["id"], payload)
    panel.api("POST", "/panel/api/server/restartXrayService")
    inbounds = panel.api("GET", "/panel/api/inbounds/list")
    row2 = next((item for item in inbounds if item.get("id") == row["id"]), None)
    if not row2:
        raise RuntimeError("managed inbound disappeared after update")
    target2 = str(as_obj(as_obj(row2.get("streamSettings")).get("realitySettings")).get("target") or "")
    if target2 != str(host) + ":443":
        raise RuntimeError("target change was not confirmed")
    return old


def current_aux_from_main():
    """Read the active MAIN outbound aux SNI from the assembled Xray config."""
    try:
        with open("/usr/local/x-ui/bin/config.json", "r", encoding="utf-8") as fh:
            config = json.load(fh)
        for outbound in config.get("outbounds", []):
            if not isinstance(outbound, dict) or outbound.get("tag") != "aux" or outbound.get("protocol") != "vless":
                continue
            stream = as_obj(outbound.get("streamSettings"))
            reality = as_obj(stream.get("realitySettings"))
            name = reality.get("serverName")
            if isinstance(name, str) and name.strip():
                return name.strip().lower()
    except Exception:
        return ""
    return ""


def get_xray_template(panel):
    obj = as_obj(panel.api("POST", "/panel/api/xray/"))
    template = as_obj(obj.get("xraySetting"))
    if not template:
        raise RuntimeError("MAIN panel returned empty xraySetting")
    test_url = str(obj.get("outboundTestUrl") or "https://www.google.com/generate_204")
    return template, test_url


def update_xray_template(panel, template, test_url):
    body = urllib.parse.urlencode({"xraySetting": json.dumps(template), "outboundTestUrl": test_url})
    panel.api("POST", "/panel/api/xray/update", body)


def aux_outbound_details(template):
    outbounds = template.get("outbounds") if isinstance(template, dict) else None
    if not isinstance(outbounds, list):
        raise RuntimeError("MAIN template has no outbounds")
    matches = [item for item in outbounds if isinstance(item, dict) and item.get("tag") == "aux" and item.get("protocol") == "vless"]
    if len(matches) != 1:
        raise RuntimeError("MAIN template has no single managed aux outbound")
    outbound = matches[0]
    settings = as_obj(outbound.get("settings"))
    stream = as_obj(outbound.get("streamSettings"))
    reality = as_obj(stream.get("realitySettings"))
    if stream.get("security") != "reality" or stream.get("network") != "raw" or not settings.get("id") or not reality.get("password") or not reality.get("shortId"):
        raise RuntimeError("MAIN aux outbound structure is not VLESS Reality RAW")
    name = reality.get("serverName")
    if not isinstance(name, str) or not name.strip():
        raise RuntimeError("MAIN aux outbound serverName is missing")
    address = str(settings.get("address") or "").strip()
    port = safe_int(settings.get("port"), 0)
    if not address or port < 1 or port > 65535:
        raise RuntimeError("MAIN aux outbound address or port is missing")
    return {
        "host": address,
        "port": port,
        "sni": name.strip().lower(),
        "uuid": str(settings.get("id") or ""),
        "flow": str(settings.get("flow") or ""),
        "publicKey": str(reality.get("password") or ""),
        "shortId": str(reality.get("shortId") or ""),
    }


def aux_outbound_sni(template):
    return aux_outbound_details(template)["sni"]


def _single_aux_outbound(template):
    outbounds = template.get("outbounds") if isinstance(template, dict) else None
    if not isinstance(outbounds, list):
        raise RuntimeError("MAIN template has no outbounds")
    matches = [item for item in outbounds if isinstance(item, dict) and item.get("tag") == "aux" and item.get("protocol") == "vless"]
    if len(matches) != 1:
        raise RuntimeError("MAIN template has no single managed aux outbound")
    return matches[0]


def replace_aux_outbound_sni(template, sni):
    aux_outbound_details(template)
    updated = json.loads(json.dumps(template))
    outbound = _single_aux_outbound(updated)
    stream = as_obj(outbound.get("streamSettings"))
    reality = as_obj(stream.get("realitySettings"))
    reality["serverName"] = str(sni).strip().lower()
    stream["realitySettings"] = reality
    outbound["streamSettings"] = stream
    return updated


def replace_aux_outbound(template, host, port, sni):
    """Change address, port and serverName of the managed aux outbound only."""
    aux_outbound_details(template)
    host = str(host or "").strip()
    port = safe_int(port, 0)
    sni = str(sni or "").strip().lower()
    if not host or port < 1 or port > 65535 or not sni:
        raise RuntimeError("invalid target AUX parameters for MAIN outbound")
    updated = json.loads(json.dumps(template))
    outbound = _single_aux_outbound(updated)
    settings = as_obj(outbound.get("settings"))
    stream = as_obj(outbound.get("streamSettings"))
    reality = as_obj(stream.get("realitySettings"))
    settings["address"] = host
    settings["port"] = port
    reality["serverName"] = sni
    stream["realitySettings"] = reality
    outbound["settings"] = settings
    outbound["streamSettings"] = stream
    return updated


def aux_outbound_matches(value, expected):
    if isinstance(value, dict) and "outbounds" in value:
        try:
            details = aux_outbound_details(value)
        except Exception:
            return False
    elif isinstance(value, dict):
        details = value
    else:
        return False
    if "host" in expected and str(details.get("host") or "").strip().lower() != str(expected.get("host") or "").strip().lower():
        return False
    if "port" in expected and safe_int(details.get("port"), 0) != safe_int(expected.get("port"), 0):
        return False
    if "sni" in expected and str(details.get("sni") or "").strip().lower() != str(expected.get("sni") or "").strip().lower():
        return False
    for key in ("uuid", "publicKey", "shortId", "flow"):
        if key in expected and str(details.get(key) or "") != str(expected.get(key) or ""):
            return False
    return True


def get_assembled_config(panel):
    obj = as_obj(panel.api("GET", "/panel/api/server/getConfigJson"))
    if not obj:
        raise RuntimeError("MAIN panel returned empty assembled Xray config")
    return obj


def change_main_aux_outbound(next_sni, expected_from=None):
    panel = panel_for(CFG)
    template, test_url = get_xray_template(panel)
    current = aux_outbound_sni(template)
    if current == next_sni:
        return current
    if expected_from is not None and current != expected_from:
        raise RuntimeError("unexpected MAIN aux outbound SNI: " + current)
    updated = replace_aux_outbound_sni(template, next_sni)
    try:
        update_xray_template(panel, updated, test_url)
        panel.api("POST", "/panel/api/server/restartXrayService")
        confirmed, _ = get_xray_template(panel)
        if aux_outbound_sni(confirmed) != next_sni:
            raise RuntimeError("MAIN aux outbound SNI change was not confirmed")
        assembled = get_assembled_config(panel)
        if aux_outbound_sni(assembled) != next_sni:
            raise RuntimeError("MAIN assembled outbound aux SNI change was not confirmed")
    except Exception as exc:
        try:
            update_xray_template(panel, template, test_url)
            panel.api("POST", "/panel/api/server/restartXrayService")
        except Exception:
            pass
        raise RuntimeError(str(exc)[:160])
    return current


def aux_ssh(command, timeout=60, aux=None):
    target = aux or active_aux()
    host = str(target.get("host") or "").strip()
    if not host:
        raise RuntimeError("AUX host is not configured")
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    port = safe_int(target.get("sshPort"), 22)
    user = str(target.get("sshUser") or "root").strip() or "root"
    args = [
        "ssh", "-F", "/dev/null", "-T", "-i", str(BASE / "aux_key"),
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=" + str(BASE / "aux_known_hosts"),
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "ConnectionAttempts=1",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "LogLevel=ERROR",
        user + "@" + host,
        command,
    ]
    try:
        proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError("AUX SSH timed out after %s s" % timeout)
    except Exception as exc:
        raise RuntimeError("AUX SSH failed: " + str(exc)[:120])
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def aux_error_text(stdout, stderr):
    for line in (stdout + "\\n" + stderr).splitlines():
        line = line.strip()
        if line.startswith("CASCADE_AUX_ERROR="):
            return line.split("=", 1)[1][:180]
    for line in reversed(stderr.splitlines()):
        if line.strip():
            return line.strip()[:180]
    return (stderr or stdout or "AUX command failed").strip()[:180]


def aux_get_sni(aux=None):
    rc, out, err = aux_ssh("get-sni", timeout=30, aux=aux)
    sni = ""
    for line in out.splitlines():
        if line.startswith("CASCADE_AUX_SNI="):
            sni = line.split("=", 1)[1].strip().lower()
    if rc != 0 or not sni:
        raise RuntimeError(aux_error_text(out, err))
    if not hostname_ok(sni):
        raise RuntimeError("AUX returned invalid SNI")
    return sni


def aux_egress_ip(aux=None):
    rc, out, err = aux_ssh("egress-ip", timeout=35, aux=aux)
    ip = ""
    for line in out.splitlines():
        if line.startswith("CASCADE_AUX_EGRESS_IP="):
            ip = valid_ipv4(line.split("=", 1)[1])
    if rc != 0 or not ip:
        raise RuntimeError(aux_error_text(out, err) or "AUX returned invalid egress IPv4")
    return ip


def aux_get_shared_target(aux=None):
    try:
        rc, out, err = aux_ssh("get-shared-target", timeout=30, aux=aux)
    except Exception:
        return ""
    if rc != 0:
        return ""
    for line in out.splitlines():
        if line.startswith("CASCADE_COVER_TARGET="):
            return hostname_ok(line.split("=", 1)[1])
    return ""


def aux_set_shared_target(target, aux=None):
    target = hostname_ok(target)
    if not target:
        raise RuntimeError("invalid shared cover target")
    rc, out, err = aux_ssh("set-shared-target " + target, timeout=40, aux=aux)
    confirmed = any(line.strip() == "CASCADE_COVER_TARGET_SET=" + target for line in out.splitlines())
    if rc != 0 or not confirmed:
        raise RuntimeError(aux_error_text(out, err))
    return target


def aux_health(aux=None):
    """Check helper reachability together with Xray service, listener and inbound config."""
    try:
        rc, out, err = aux_ssh("health", timeout=35, aux=aux)
    except Exception as exc:
        return {"ok": False, "reachable": False, "sni": "", "service": "", "listener": False, "error": str(exc)[:180]}
    sni = ""
    service = ""
    listener = False
    marker_error = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("CASCADE_AUX_SNI="):
            sni = hostname_ok(line.split("=", 1)[1])
        elif line.startswith("CASCADE_AUX_SERVICE="):
            service = line.split("=", 1)[1].strip().lower()
        elif line.startswith("CASCADE_AUX_LISTENER="):
            listener = line.split("=", 1)[1].strip() == "1"
        elif line.startswith("CASCADE_AUX_ERROR="):
            marker_error = line.split("=", 1)[1].strip()[:180]
    error = marker_error or aux_error_text(out, err)
    reachable = bool(sni or service or listener or "CASCADE_AUX_HEALTH_OK=1" in out or marker_error)
    ok = rc == 0 and "CASCADE_AUX_HEALTH_OK=1" in out and bool(sni) and listener and service == "active"
    if not error and not ok:
        error = "AUX health check failed"
    return {
        "ok": ok,
        "reachable": reachable,
        "sni": sni,
        "service": service,
        "listener": listener,
        "error": error[:180],
    }


def aux_probe(sni, attempts=1, aux=None):
    sni = hostname_ok(sni)
    if not sni:
        return False, "invalid SNI"
    if attempts not in (1, 3):
        attempts = 1
    try:
        rc, out, err = aux_ssh("probe %s %d" % (sni, attempts), timeout=75, aux=aux)
    except Exception as exc:
        return False, str(exc)[:160]
    passed = -1
    diag = ""
    for line in out.splitlines():
        if line.startswith("SNI_PROBE_SUCCESS_COUNT="):
            try:
                passed = int(line.split("=", 1)[1].strip())
            except Exception:
                pass
        elif line.startswith("SNI_PROBE_DIAGNOSTICS="):
            diag = line.split("=", 1)[1][:160]
    if passed < 0:
        return False, aux_error_text(out, err)
    return passed > 0, diag


def aux_set_sni(sni, expected_current=None, aux=None):
    sni = hostname_ok(sni)
    if not sni:
        raise RuntimeError("invalid AUX SNI")
    if expected_current is not None:
        actual = aux_get_sni(aux=aux)
        if actual != expected_current:
            raise RuntimeError("AUX SNI is %s, expected %s" % (actual or "unknown", expected_current))
    rc, out, err = aux_ssh("set-sni " + sni, timeout=100, aux=aux)
    confirmed = False
    for line in out.splitlines():
        if line.strip() == "CASCADE_AUX_SNI_SET=" + sni:
            confirmed = True
    if rc != 0 or not confirmed:
        raise RuntimeError(aux_error_text(out, err))
    actual = aux_get_sni(aux=aux)
    if actual != sni:
        raise RuntimeError("AUX SNI confirmation failed: " + (actual or "empty"))
    return actual


def apply_aux_pair(aux_from, aux_to, main_to, main_expected=None, aux=None):
    """Change AUX SNI and MAIN outbound aux together, rolling back the already changed side on error."""
    panel = panel_for(CFG)
    template, test_url = get_xray_template(panel)
    previous_main = aux_outbound_sni(template)
    if main_expected is not None and previous_main != main_expected:
        raise RuntimeError("unexpected MAIN aux outbound SNI: " + previous_main)
    aux_set_sni(aux_to, expected_current=aux_from, aux=aux)
    if previous_main != main_to:
        try:
            update_xray_template(panel, replace_aux_outbound_sni(template, main_to), test_url)
            panel.api("POST", "/panel/api/server/restartXrayService")
            confirmed, _ = get_xray_template(panel)
            if aux_outbound_sni(confirmed) != main_to:
                raise RuntimeError("MAIN aux outbound SNI change was not confirmed")
        except Exception as exc:
            rollback_errors = []
            try:
                update_xray_template(panel, template, test_url)
                panel.api("POST", "/panel/api/server/restartXrayService")
                restored, _ = get_xray_template(panel)
                if aux_outbound_sni(restored) != previous_main:
                    rollback_errors.append("MAIN template rollback not confirmed")
            except Exception as rollback_exc:
                rollback_errors.append("MAIN template rollback failed: " + str(rollback_exc)[:100])
            try:
                aux_set_sni(aux_from, expected_current=aux_to, aux=aux)
            except Exception as rollback_exc:
                rollback_errors.append("AUX rollback failed: " + str(rollback_exc)[:100])
            message = str(exc)[:140]
            if rollback_errors:
                message += "; " + "; ".join(rollback_errors)
            raise RuntimeError(message)
    return previous_main


def restore_aux_pair(aux_back, aux_expected, main_back, main_expected, aux=None):
    errors = []
    if main_back != main_expected:
        try:
            change_main_aux_outbound(main_back, expected_from=main_expected)
        except Exception as exc:
            errors.append("MAIN rollback failed: " + str(exc)[:120])
    try:
        aux_set_sni(aux_back, expected_current=aux_expected, aux=aux)
    except Exception as exc:
        errors.append("AUX rollback failed: " + str(exc)[:120])
    return "; ".join(errors)


def run_script(name, timeout, args=None):
    """Run a helper script and keep stderr for failure diagnostics."""
    try:
        command = ["bash", str(BASE / name)]
        if args:
            command.extend(str(item) for item in args)
        proc = subprocess.run(command, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, text=True)
        return proc.stdout or "", proc.stderr or "", False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return out, err + "\\nscript timed out after %s s" % timeout, True
    except Exception as exc:
        return "", "script failed to start: %s" % str(exc)[:160], False


def script_failure_detail(out, err, label, exit_marker):
    detail = label
    exit_code = ""
    lines = []
    for line in err.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(exit_marker):
            exit_code = line.split("=", 1)[1]
        else:
            lines.append(line)
    needles = ("error", "fail", "refused", "timeout", "timed out", "reset", "closed", "invalid", "not found", "unsupported", "mismatch")
    picked = [line for line in lines if any(token in line.lower() for token in needles)]
    if not picked:
        picked = lines[-2:]
    if exit_code:
        detail += " (exit %s)" % exit_code
    summary = " | ".join(picked[-2:])
    if summary:
        detail += ": " + summary
    return detail[:240]


def e2e_check(expected_ip=None):
    expected = ""
    if expected_ip is not None and str(expected_ip).strip():
        expected = valid_ipv4(expected_ip)
        if not expected:
            return False, "invalid expected AUX egress IPv4"
    if not expected:
        state = load_state()
        expected = valid_ipv4(state.get("auxEgressIp"))
    if not expected:
        try:
            expected = aux_egress_ip()
            if expected:
                save_state({"auxEgressIp": expected})
        except Exception as exc:
            return False, ("cannot determine active AUX egress IP: " + str(exc)[:160])
    out, err, timed_out = run_script("e2e.sh", 90)
    actual = ""
    for line in out.splitlines():
        if line.startswith("CASCADE_E2E_CLIENT_IP="):
            actual = valid_ipv4(line.split("=", 1)[1])
    if "CASCADE_E2E_OK=1" in out and actual == expected:
        return True, ""
    detail = "E2E timed out" if timed_out else "E2E script failed"
    if "CASCADE_E2E_OK=1" in out:
        return False, ("E2E egress IP mismatch: got %s, expected %s" % (actual or "invalid", expected))[:240]
    detail = script_failure_detail(out, err, detail, "CASCADE_E2E_EXIT=")
    return False, detail[:240]


def aux_direct_e2e(aux, sni):
    """Run the dynamic direct MAIN -> candidate AUX E2E script and return its client IP."""
    host = str(aux.get("host") or "").strip()
    port = safe_int(aux.get("port"), safe_int(CFG.get("auxPort"), 443))
    out, err, timed_out = run_script("e2e_aux.sh", 90, [host, str(port), sni])
    actual = ""
    for line in out.splitlines():
        if line.startswith("CASCADE_AUX_E2E_CLIENT_IP="):
            actual = valid_ipv4(line.split("=", 1)[1])
    if "CASCADE_AUX_E2E_OK=1" in out and actual:
        return actual
    detail = "direct AUX E2E timed out" if timed_out else "direct AUX E2E failed"
    detail = script_failure_detail(out, err, detail, "CASCADE_AUX_E2E_EXIT=")
    raise RuntimeError(detail[:240])


def current_target_from_disk():
    """Read the active Xray config so manually applied targets stay visible."""
    try:
        with open("/usr/local/x-ui/bin/config.json", "r", encoding="utf-8") as fh:
            config = json.load(fh)
        for inbound in config.get("inbounds", []):
            if str(inbound.get("port")) != str(CFG["clientPort"]):
                continue
            stream = as_obj(inbound.get("streamSettings"))
            reality = as_obj(stream.get("realitySettings"))
            names = reality.get("serverNames") or []
            target = str(reality.get("target") or "")
            if target and CFG["clientSni"] in names:
                return target.rsplit(":", 1)[0]
    except Exception:
        return ""
    return ""


def format_duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "%d с" % seconds
    minutes = seconds // 60
    if minutes < 60:
        return "%d мин" % minutes
    hours = minutes // 60
    if hours < 24:
        return "%d ч %d мин" % (hours, minutes % 60)
    return "%d д %d ч" % (hours // 24, hours % 24)


def record_vpn_state(healthy, state):
    """Journal VPN up/down transitions. Outages need 3 minutes of failures."""
    now = int(time.time())
    status = str(state.get("vpnStatus") or "unknown")
    since = int(state.get("vpnSince") or now)
    if healthy:
        recovered = status == "down"
        if recovered:
            detail = "E2E прошёл, VPN снова доступен; простой %s" % format_duration(now - since)
            log_event("vpn_up", "", "", True, detail, "vpn")
        save_state({"vpnStatus": "up", "vpnSince": since if status == "up" else now,
                    "vpnDownSince": None, "vpnLastCheckAt": now, "lastFailureAt": 0})
        return
    if status == "down":
        save_state({"vpnStatus": "down", "vpnDownSince": state.get("vpnDownSince") or now,
                    "vpnLastCheckAt": now})
        return
    down_since = state.get("vpnDownSince") or now
    if now - int(down_since) < 180:
        save_state({"vpnStatus": "down", "vpnSince": down_since, "vpnDownSince": down_since,
                    "vpnLastCheckAt": now})
        return
    log_event("vpn_down", "", "", False, "E2E не проходит 3 минуты подряд, VPN недоступен", "vpn")
    save_state({"vpnStatus": "down", "vpnSince": down_since, "vpnDownSince": None,
                "vpnLastCheckAt": now})


def probe_ok(host):
    if not host or host not in CANDIDATES:
        return False
    try:
        out = subprocess.run(["bash", str(BASE / "probe.sh"), host], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=60, text=True).stdout
    except Exception:
        return False
    for line in out.splitlines():
        if line.startswith("SNI_PROBE_SUCCESS_COUNT="):
            try:
                return int(line.split("=", 1)[1]) > 0
            except Exception:
                return False
    return False


def rollback_standby_sni(cand, original_sni, current_sni):
    if original_sni == current_sni:
        return True
    try:
        aux_set_sni(original_sni, expected_current=current_sni, aux=cand)
        return True
    except Exception as exc:
        log_event("skip", cand.get("host") or "", original_sni, None, "standby SNI rollback failed: " + str(exc)[:140], "aux")
        return False


def verify_active_aux_data_path(aux, sni, state):
    """Return (broken, detail): direct MAIN -> active AUX Reality E2E proves real data flow."""
    expected_ip = valid_ipv4(state.get("auxEgressIp") if isinstance(state, dict) else "")
    if not expected_ip:
        try:
            expected_ip = aux_egress_ip(aux)
        except Exception as exc:
            return True, "cannot determine active AUX egress IP: " + str(exc)[:140]
    try:
        actual_ip = aux_direct_e2e(aux, sni)
    except Exception as exc:
        return True, str(exc)[:160]
    if actual_ip != expected_ip:
        return True, "direct active AUX E2E egress mismatch: got %s, expected %s" % (actual_ip, expected_ip)
    return False, ""


def failover_aux(old_aux, current, original, last_detail, state):
    """Move MAIN's aux outbound to a pre-prepared standby AUX after the active AUX failed."""
    global PANEL
    if not CFG.get("autoFailoverAux"):
        return False
    raw_standbys = CFG.get("standbys")
    standbys = raw_standbys if isinstance(raw_standbys, list) else []
    if not standbys:
        log_skip(current, "AUX failover enabled but no standby AUX configured: " + last_detail, "aux")
        return False
    try:
        panel = panel_for(CFG)
        template, test_url = get_xray_template(panel)
        original_details = aux_outbound_details(template)
    except Exception as exc:
        log_event("skip", old_aux.get("host") or "", "", None, "AUX failover cannot read MAIN outbound: " + str(exc)[:140], "aux")
        PANEL = None
        return False
    old_host = str(old_aux.get("host") or original_details.get("host") or "")
    for raw_standby in standbys:
        cand = standby_aux(raw_standby)
        if not cand:
            continue
        if cand["id"] and old_aux.get("id") and cand["id"] == old_aux.get("id"):
            continue
        if cand["host"].strip().lower() == old_host.strip().lower():
            continue
        try:
            standby_sni = aux_get_sni(cand)
            egress_ip = aux_egress_ip(cand)
        except Exception as exc:
            log_event("skip", cand["host"], "", None, "standby helper check failed: " + str(exc)[:160], "aux")
            continue
        sni_order = []
        for value in [state.get("currentAuxSni"), CFG.get("currentAuxSni"), standby_sni, CFG.get("originalAuxSni")] + list(CANDIDATES):
            domain = hostname_ok(value)
            if domain and domain not in sni_order:
                sni_order.append(domain)
        selected_sni = ""
        for sni in sni_order:
            sni_ok, _ = aux_probe(sni, 1, aux=cand)
            if not sni_ok:
                continue
            sni_changed = sni != standby_sni
            if sni_changed:
                try:
                    aux_set_sni(sni, expected_current=standby_sni, aux=cand)
                except Exception as exc:
                    log_event("skip", standby_sni, sni, None, "standby SNI set failed: " + str(exc)[:160], "aux")
                    continue
            try:
                direct_ip = aux_direct_e2e(cand, sni)
                if direct_ip != egress_ip:
                    raise RuntimeError("direct AUX E2E egress mismatch: got %s, expected %s" % (direct_ip, egress_ip))
            except Exception as exc:
                log_event("skip", standby_sni, sni, None, "standby data-path check failed: " + str(exc)[:160], "aux")
                if sni_changed and not rollback_standby_sni(cand, standby_sni, sni):
                    return False
                continue
            selected_sni = sni
            break
        if not selected_sni:
            continue
        sni = selected_sni
        sni_changed = sni != standby_sni
        expected_new = {
            "host": cand["host"],
            "port": cand["port"],
            "sni": sni,
            "uuid": original_details["uuid"],
            "publicKey": original_details["publicKey"],
            "shortId": original_details["shortId"],
            "flow": original_details["flow"],
        }
        try:
            panel = panel_for(CFG)
            template, test_url = get_xray_template(panel)
            current_details = aux_outbound_details(template)
            if not aux_outbound_matches(current_details, original_details):
                raise RuntimeError("MAIN outbound aux changed unexpectedly before failover switch")
            updated_template = replace_aux_outbound(template, cand["host"], cand["port"], sni)
            if not aux_outbound_matches(updated_template, expected_new):
                raise RuntimeError("MAIN outbound aux transformation did not preserve credentials")
        except Exception as exc:
            log_event("skip", old_host, cand["host"], None, "AUX failover preparation failed: " + str(exc)[:160], "aux")
            if sni_changed and not rollback_standby_sni(cand, standby_sni, sni):
                return False
            continue
        switch_reason = "AUX %s unavailable or SNI recovery failed; switching MAIN outbound to standby %s via SNI %s (%s)" % (old_host, cand["host"], sni, str(last_detail)[:120])
        log_event("switch", old_host, cand["host"], None, switch_reason, "aux")
        update_attempted = False
        failure = ""
        try:
            update_attempted = True
            update_xray_template(panel, updated_template, test_url)
            panel.api("POST", "/panel/api/server/restartXrayService")
            confirmed_template, _ = get_xray_template(panel)
            if not aux_outbound_matches(confirmed_template, expected_new):
                raise RuntimeError("MAIN template outbound aux change was not confirmed")
            assembled = get_assembled_config(panel)
            if not aux_outbound_matches(assembled, expected_new):
                raise RuntimeError("MAIN assembled config outbound aux change was not confirmed")
            time.sleep(5)
            switch_ok, switch_detail = e2e_check(expected_ip=egress_ip)
            if not switch_ok:
                raise RuntimeError(switch_detail or "E2E failed after AUX failover switch")
        except Exception as exc:
            failure = str(exc)[:160]
            PANEL = None
            template_rollback_ok = True
            if update_attempted:
                try:
                    rollback_panel = panel_for(CFG)
                    update_xray_template(rollback_panel, template, test_url)
                    rollback_panel.api("POST", "/panel/api/server/restartXrayService")
                    restored_template, _ = get_xray_template(rollback_panel)
                    if not aux_outbound_matches(restored_template, original_details):
                        raise RuntimeError("MAIN template restore not confirmed")
                    restored_assembled = get_assembled_config(rollback_panel)
                    if not aux_outbound_matches(restored_assembled, original_details):
                        raise RuntimeError("MAIN assembled config restore not confirmed")
                except Exception as rollback_exc:
                    template_rollback_ok = False
                    failure += "; MAIN rollback failed: " + str(rollback_exc)[:120]
                    PANEL = None
            standby_rollback_ok = rollback_standby_sni(cand, standby_sni, sni)
            if not standby_rollback_ok:
                failure += "; standby SNI rollback failed"
            log_event("result", old_host, cand["host"], False, "AUX failover failed: " + failure, "aux")
            if not template_rollback_ok or not standby_rollback_ok:
                log_event("skip", old_host, "", None, "AUX failover stopped after unconfirmed rollback", "aux")
                return False
            continue
        save_state({
            "auxServerId": cand["id"],
            "auxHost": cand["host"],
            "auxPort": cand["port"],
            "auxSshPort": cand["sshPort"],
            "auxSshUser": cand["sshUser"],
            "currentAuxSni": sni,
            "auxEgressIp": egress_ip,
            "currentTarget": current,
            "originalTarget": original,
            "lastFailureAt": 0,
        })
        record_vpn_state(True, load_state())
        log_event("result", old_host, cand["host"], True, "E2E restored after AUX failover to " + cand["host"], "aux")
        return True
    return False


def cycle():
    global PANEL, CANDIDATES
    CANDIDATES = load_candidates()
    state = load_state()
    aux_active = active_aux(CFG, state)
    current = state.get("currentTarget") or CFG["currentTarget"]
    original = CFG["originalTarget"]
    original_aux = CFG.get("originalAuxSni") or CFG.get("currentAuxSni") or ""
    current_aux = state.get("currentAuxSni") or CFG.get("currentAuxSni") or original_aux
    shared_target = aux_get_shared_target(aux_active)
    local_target = current_target_from_disk() or current
    if shared_target and shared_target != local_target:
        if probe_ok(shared_target):
            try:
                previous = set_target(CFG, shared_target)
                log_event("switch", previous, shared_target, None, "shared cover target sync")
                current = shared_target
                save_state({"currentTarget": shared_target, "originalTarget": original})
            except Exception as exc:
                log_event("skip", local_target, shared_target, None, "shared cover target sync failed: " + str(exc)[:160])
                PANEL = None
        else:
            log_skip(local_target, "shared target " + shared_target + " unreachable from this MAIN; keeping local target", "main")
    healthy, failure_detail = e2e_check()
    last_detail = failure_detail
    record_vpn_state(healthy, state)
    if healthy:
        current = current_target_from_disk() or current
        if current and not shared_target:
            try:
                aux_set_shared_target(current, aux_active)
            except Exception:
                pass
        update = {
            "currentTarget": current,
            "originalTarget": original,
            "lastFailureAt": 0,
            "auxServerId": aux_active["id"],
            "auxHost": aux_active["host"],
            "auxPort": aux_active["port"],
            "auxSshPort": aux_active["sshPort"],
            "auxSshUser": aux_active["sshUser"],
        }
        if original_aux:
            update["originalAuxSni"] = original_aux
        try:
            aux_actual = aux_get_sni(aux_active)
        except Exception:
            aux_actual = ""
        if aux_actual:
            update["currentAuxSni"] = aux_actual
        elif current_aux:
            update["currentAuxSni"] = current_aux
        if not valid_ipv4(state.get("auxEgressIp")):
            try:
                egress = aux_egress_ip(aux_active)
                if egress:
                    update["auxEgressIp"] = egress
            except Exception:
                pass
        save_state(update)
        return
    try:
        if time.time() - float(state.get("lastFailureAt") or 0) < 600:
            return
    except Exception:
        pass

    # 1. If the MAIN cover target itself is unreachable, try every reachable
    # pool candidate in order instead of giving up after the first one.
    if not probe_ok(current):
        for candidate in CANDIDATES:
            if candidate == current:
                continue
            if not probe_ok(candidate):
                continue
            try:
                previous = set_target(CFG, candidate)
            except Exception as exc:
                log_event("skip", current, candidate, None, "set target failed: " + str(exc)[:160])
                PANEL = None
                continue
            log_event("switch", previous, candidate, None, "E2E failed and current target unreachable")
            time.sleep(10)
            switched_ok, switch_detail = e2e_check()
            last_detail = switch_detail or last_detail
            record_vpn_state(switched_ok, load_state())
            if switched_ok:
                log_event("result", previous, candidate, True, "E2E restored")
                try:
                    aux_set_shared_target(candidate, aux_active)
                except Exception as exc:
                    log_event("skip", previous, candidate, None, "shared cover target publish failed: " + str(exc)[:160])
                save_state({"currentTarget": candidate, "originalTarget": original})
                return
            log_event("result", previous, candidate, False, "E2E still failing after switch (check AUX link SNI/target): " + switch_detail)
            current = candidate
            # Continue with the next pool candidate: a reachable TLS target may
            # still be rejected by the client E2E path for REALITY reasons.

    # 2. Distinguish SNI/target problems from a real AUX outage before changing anything.
    aux_actual = ""
    aux_repair = False
    aux_recovery_failed = False
    aux_unavailable = False
    health = aux_health(aux_active)
    if not health["reachable"]:
        aux_unavailable = True
        aux_recovery_failed = True
        last_detail = "AUX helper/SSH unavailable: " + str(health["error"])[:140]
        log_skip(current, last_detail + "; SNI changes skipped: " + failure_detail, "aux")
    elif not health["ok"]:
        aux_unavailable = True
        aux_recovery_failed = True
        detail = str(health["error"] or ("service=" + str(health.get("service") or "unknown") + " listener=" + ("1" if health.get("listener") else "0")))
        last_detail = "AUX Xray/service unavailable: " + detail[:140]
        log_skip(current, last_detail + "; SNI changes skipped: " + failure_detail, "aux")
    else:
        aux_actual = health["sni"]
        aux_repair = True
    if aux_actual:
        aux_ok, aux_diag = aux_probe(aux_actual, 1, aux=aux_active)
        try:
            main_template, _ = get_xray_template(panel_for(CFG))
            main_aux = aux_outbound_sni(main_template)
        except Exception:
            main_aux = current_aux_from_main()
        if main_aux and main_aux != aux_actual:
            if aux_ok:
                try:
                    previous_main = change_main_aux_outbound(aux_actual, expected_from=main_aux)
                except Exception as exc:
                    log_event("skip", main_aux, aux_actual, None, "MAIN outbound aux SNI align failed: " + str(exc)[:160], "aux")
                    PANEL = None
                    aux_repair = False
                    broken, broken_detail = verify_active_aux_data_path(aux_active, aux_actual, state)
                    if broken:
                        aux_recovery_failed = True
                        last_detail = "AUX data path is broken after MAIN align failure: " + broken_detail[:140]
                        log_skip(current, last_detail + "; replacement required", "aux")
                else:
                    if previous_main != aux_actual:
                        log_event("switch", previous_main, aux_actual, None, "MAIN outbound aux SNI differs from AUX SNI " + aux_actual + "; aligning", "aux")
                        time.sleep(5)
                        aligned_ok, aligned_detail = e2e_check()
                        last_detail = aligned_detail or last_detail
                        record_vpn_state(aligned_ok, load_state())
                        if aligned_ok:
                            log_event("result", previous_main, aux_actual, True, "E2E restored after aligning MAIN outbound aux SNI", "aux")
                            save_state({"currentTarget": current, "originalTarget": original, "currentAuxSni": aux_actual})
                            return
                        log_event("result", previous_main, aux_actual, False, "E2E still failing after aligning MAIN outbound aux SNI: " + aligned_detail, "aux")
                        rollback_ok = True
                        try:
                            change_main_aux_outbound(previous_main, expected_from=aux_actual)
                        except Exception as exc:
                            log_event("skip", aux_actual, previous_main, None, "MAIN outbound aux SNI rollback failed: " + str(exc)[:140], "aux")
                            PANEL = None
                            rollback_ok = False
                        broken, broken_detail = verify_active_aux_data_path(aux_active, aux_actual, state)
                        if broken:
                            aux_recovery_failed = True
                            last_detail = "AUX data path is broken: " + broken_detail[:140]
                            log_skip(current, last_detail + ("; MAIN rollback failed" if not rollback_ok else ""), "aux")
                        else:
                            log_skip(current, "AUX data path works; E2E failure has another cause: " + last_detail, "aux")
                    else:
                        log_skip(current, "MAIN outbound aux already uses AUX SNI " + aux_actual + "; checking AUX data path", "aux")
                        broken, broken_detail = verify_active_aux_data_path(aux_active, aux_actual, state)
                        if broken:
                            aux_recovery_failed = True
                            last_detail = "AUX data path is broken: " + broken_detail[:140]
                            log_skip(current, last_detail + "; replacement required", "aux")
                    aux_repair = False
        elif aux_ok:
            # Xray is healthy and the current SNI is reachable; check the real
            # data path through the active AUX before blaming it.
            broken, broken_detail = verify_active_aux_data_path(aux_active, aux_actual, state)
            if broken:
                aux_recovery_failed = True
                last_detail = "AUX data path is broken: " + broken_detail[:140]
                log_skip(current, last_detail + "; replacement required", "aux")
            else:
                log_skip(current, "AUX SNI and data path " + aux_actual + " work; E2E failure has another cause: " + last_detail, "aux")
            aux_repair = False
        else:
            log_skip(current, "AUX SNI " + aux_actual + " unreachable from healthy AUX; trying pool candidates before replacement", "aux")
        if aux_repair:
            aux_recovery_failed = True
            for candidate in CANDIDATES:
                candidate = hostname_ok(candidate)
                if not candidate or candidate == aux_actual:
                    continue
                candidate_ok, candidate_diag = aux_probe(candidate, 1, aux=aux_active)
                if not candidate_ok:
                    continue
                try:
                    old_main_aux = apply_aux_pair(aux_actual, candidate, candidate, aux=aux_active)
                except Exception as exc:
                    log_event("skip", aux_actual, candidate, None, "AUX SNI set failed: " + str(exc)[:160], "aux")
                    PANEL = None
                    try:
                        if aux_get_sni(aux_active) != aux_actual:
                            break
                    except Exception:
                        break
                    continue
                reason = "AUX SNI " + aux_actual + " unreachable from AUX; switching AUX and MAIN outbound"
                if candidate_diag:
                    reason += " (" + candidate_diag + ")"
                log_event("switch", aux_actual, candidate, None, reason, "aux")
                time.sleep(5)
                switch_ok, aux_detail = e2e_check()
                last_detail = aux_detail or last_detail
                record_vpn_state(switch_ok, load_state())
                if switch_ok:
                    log_event("result", aux_actual, candidate, True, "E2E restored after AUX SNI switch", "aux")
                    save_state({"currentTarget": current, "originalTarget": original, "currentAuxSni": candidate})
                    return
                log_event("result", aux_actual, candidate, False, "E2E still failing after AUX SNI switch: " + aux_detail, "aux")
                rollback_error = restore_aux_pair(aux_actual, candidate, old_main_aux, candidate, aux=aux_active)
                PANEL = None
                if rollback_error:
                    log_event("skip", candidate, aux_actual, None, "AUX/MAIN rollback: " + rollback_error[:160], "aux")
                    break
            else:
                log_skip(current, "no working SNI candidate restored AUX; replacement required: " + last_detail, "aux")

    if CFG.get("autoFailoverAux") and aux_recovery_failed:
        if failover_aux(aux_active, current, original, last_detail, load_state()):
            return
    elif aux_unavailable:
        log_skip(current, "AUX is unavailable, but automatic AUX failover is disabled: " + last_detail, "aux")

    if current != original:
        if probe_ok(original):
            try:
                old = set_target(CFG, original)
                log_event("rollback", old, original, False, "no candidate restored E2E; original target restored: " + last_detail)
                try:
                    aux_set_shared_target(original, aux_active)
                except Exception:
                    pass
            except Exception as exc:
                log_event("skip", current, original, None, "original target rollback failed: " + str(exc)[:160])
                PANEL = None
            save_state({"currentTarget": original, "originalTarget": original, "lastFailureAt": int(time.time())})
            return
        log_skip(current, "original target " + original + " is unreachable too; keeping last reachable target: " + last_detail)
        try:
            aux_set_shared_target(current, aux_active)
        except Exception:
            pass
        save_state({"currentTarget": current, "originalTarget": original, "lastFailureAt": int(time.time())})
        return
    log_skip(original, "no candidate restored E2E; target unchanged: " + last_detail)
    save_state({"currentTarget": original, "originalTarget": original, "lastFailureAt": int(time.time())})


def main():
    global CFG
    CFG = load_cfg()
    while True:
        try:
            cycle()
        except Exception as exc:
            log_event("skip", "", "", None, "cycle error: " + str(exc)[:200])
            PANEL = None
        time.sleep(int(CFG.get("intervalSec", 60)))


if __name__ == "__main__":
    main()
`;
}

export function buildCoverAutoServiceUnit(): string {
  return `[Unit]
Description=Cascade VPN Manager cover target watchdog
After=network-online.target x-ui.service
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${COVER_AUTO_DIR}
ExecStart=/usr/bin/python3 ${COVER_AUTO_DIR}/agent.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`;
}

function b64(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

export function buildCoverAutoInstallScript(files: Record<string, string>): string {
  const lines = ['set -Eeuo pipefail', `dir=${COVER_AUTO_DIR}`, 'install -d -m 0700 "$dir"'];
  for (const [name, content] of Object.entries(files)) {
    lines.push(`base64 -d > "$dir/${name}" <<'CASCADE_B64_EOF'`);
    lines.push(b64(content));
    lines.push('CASCADE_B64_EOF');
    lines.push(`chmod 0600 "$dir/${name}"`);
  }
  lines.push(`base64 -d > /etc/systemd/system/${COVER_AUTO_SERVICE} <<'CASCADE_B64_EOF'`);
  lines.push(b64(buildCoverAutoServiceUnit()));
  lines.push('CASCADE_B64_EOF');
  lines.push('chmod 0644 /etc/systemd/system/' + COVER_AUTO_SERVICE);
  lines.push('systemctl daemon-reload');
  lines.push('systemctl enable ' + COVER_AUTO_SERVICE);
  lines.push('systemctl restart ' + COVER_AUTO_SERVICE);
  lines.push('systemctl is-active --quiet ' + COVER_AUTO_SERVICE);
  lines.push('echo CASCADE_COVER_AUTO_INSTALLED=1');
  return lines.join('\n') + '\n';
}

export function buildCoverAutoUninstallScript(): string {
  return `set -Eeuo pipefail
systemctl disable --now ${COVER_AUTO_SERVICE} 2>/dev/null || true
rm -f /etc/systemd/system/${COVER_AUTO_SERVICE}
rm -rf ${COVER_AUTO_DIR}
systemctl daemon-reload
echo CASCADE_COVER_AUTO_REMOVED=1
`;
}

/** Generate (or keep) the dedicated root key used by MAIN to call the restricted AUX helper. */
export function buildCoverAutoAuxKeyScript(): string {
  return `set -Eeuo pipefail
command -v ssh-keygen >/dev/null || { echo 'ssh-keygen not found' >&2; exit 1; }
dir=${COVER_AUTO_DIR}
install -d -m 0700 "$dir"
if [[ ! -s "$dir/aux_key" || ! -s "$dir/aux_key.pub" ]]; then
  rm -f "$dir/aux_key" "$dir/aux_key.pub"
  ssh-keygen -q -t ed25519 -N '' -C 'cascade-cover-auto' -f "$dir/aux_key"
fi
chmod 0600 "$dir/aux_key"
chmod 0644 "$dir/aux_key.pub"
printf 'CASCADE_AUX_PUBLIC_KEY=%s %s\\n' "$(awk '{print $1}' "$dir/aux_key.pub")" "$(awk '{print $2}' "$dir/aux_key.pub")"
`;
}

/** Restricted forced-command helper installed on AUX. It is only allowed to read/probe/change the managed AUX SNI. */
export function buildCoverAutoAuxHelperScript(port: number): string {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Некорректный порт AUX для helper-скрипта.');
  return `#!/usr/bin/env python3
"""Restricted AUX helper for the MAIN cover-target agent. Executed as a forced SSH command."""
import fcntl
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CONFIG_PATH = Path("/usr/local/etc/xray/config.json")
BACKUP_DIR = Path("/var/backups/cascade")
SHARED_TARGET_PATH = Path("/root/.cascade-manager/cover-auto/shared-cover-target")
LOCK_PATH = Path("/root/.cascade-manager/cover-auto/aux-control.lock")
PORT = ${port}
HOSTNAME_RE = re.compile(r"^(?=.{3,253}$)(?=.*\\.)(?![0-9.]+$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$", re.I)


def fail(message):
    print("CASCADE_AUX_ERROR=" + " ".join(str(message).split())[:240])
    return 1


def valid_host(value):
    host = str(value or "").strip().lower()
    return host if HOSTNAME_RE.match(host) else ""


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise RuntimeError("AUX config is not a JSON object")
    return data


def managed_inbound(config):
    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list):
        raise RuntimeError("AUX config has no inbounds")
    matches = [item for item in inbounds if isinstance(item, dict) and item.get("tag") == "in-reality" and item.get("protocol") == "vless"]
    if len(matches) != 1:
        raise RuntimeError("single managed AUX inbound not found")
    inbound = matches[0]
    stream = inbound.get("streamSettings")
    if not isinstance(stream, dict) or not isinstance(stream.get("realitySettings"), dict):
        raise RuntimeError("AUX inbound realitySettings missing")
    return inbound, stream, stream["realitySettings"]


def read_sni(config):
    _, _, reality = managed_inbound(config)
    target = str(reality.get("target") or reality.get("dest") or "")
    host = target.rsplit(":", 1)[0] if ":" in target else target
    names = reality.get("serverNames")
    if not host or not isinstance(names, list) or host not in [str(item) for item in names]:
        return ""
    return host


def current_sni():
    return read_sni(load_config())


def probe(sni, attempts):
    diagnostics = []
    passed = 0
    for _ in range(attempts):
        command = ["openssl", "s_client", "-connect", sni + ":443", "-servername", sni, "-tls1_3", "-alpn", "h2",
                   "-verify", "5", "-verify_return_error", "-verify_hostname", sni, "-showcerts"]
        output = ""
        rc = 1
        try:
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=12, text=True)
            output = proc.stdout or ""
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            diagnostics.append("openssl timed out")
        except Exception as exc:
            diagnostics.append(str(exc)[:120])
        else:
            for line in output.splitlines():
                low = line.lower()
                if any(token in low for token in ("error", "fail", "refused", "timed out", "reset", "no peer certificate", "verify return code")):
                    if "verify return code: 0 (ok)" not in low:
                        diagnostics.append(line.strip()[:140])
            if rc == 0 and "TLSv1.3" in output and "ALPN protocol: h2" in output and (
                "Verify return code: 0 (ok)" in output or "Verification: OK" in output
            ):
                passed += 1
        time.sleep(1)
    print("SNI_PROBE_SUCCESS_COUNT=%d" % passed)
    print("SNI_PROBE_ATTEMPT_COUNT=%d" % attempts)
    print("SNI_PROBE_DIAGNOSTICS=" + " | ".join(diagnostics[-3:])[:300])
    return 0


def xray_binary():
    return shutil.which("xray") or "/usr/local/bin/xray"


def activate_config(text, stat_result):
    fd, tmp_name = tempfile.mkstemp(prefix=".cascade-cover-auto-", suffix=".json", dir=str(CONFIG_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, stat_result.st_mode & 0o777)
        os.chown(tmp_name, stat_result.st_uid, stat_result.st_gid)
        test = subprocess.run([xray_binary(), "run", "-test", "-format=json", "-config", tmp_name],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
        if test.returncode != 0:
            detail = (test.stderr or test.stdout or "").strip().splitlines()
            raise RuntimeError("xray config test failed: " + (detail[-1] if detail else "unknown error")[:140])
        os.replace(tmp_name, str(CONFIG_PATH))
        tmp_name = ""
        restart = subprocess.run(["systemctl", "restart", "xray"], stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, timeout=30)
        if restart.returncode != 0:
            raise RuntimeError("xray restart failed")
        ready = False
        for _ in range(30):
            ss = subprocess.run(["ss", "-H", "-ltn", "sport = :%d" % PORT], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
            if ss.stdout.strip():
                ready = True
                break
            time.sleep(0.5)
        if not ready:
            raise RuntimeError("xray did not open TCP port %d after 15 seconds" % PORT)
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except Exception:
                pass


def set_sni(sni):
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(LOCK_PATH, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            return set_sni_locked(sni)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def set_sni_locked(sni):
    original_text = CONFIG_PATH.read_text(encoding="utf-8")
    original = load_config()
    current = read_sni(original)
    if not current:
        raise RuntimeError("cannot read current AUX SNI")
    if current == sni:
        print("CASCADE_AUX_SNI_SET=" + sni)
        return 0
    updated = json.loads(original_text)
    _, stream, reality = managed_inbound(updated)
    if stream.get("security") != "reality" or (stream.get("method") != "raw" and stream.get("network") != "raw"):
        raise RuntimeError("AUX inbound has unexpected transport structure")
    if not reality.get("privateKey") or not isinstance(reality.get("shortIds"), list):
        raise RuntimeError("AUX inbound has incomplete Reality settings")
    reality["target"] = sni + ":443"
    reality["serverNames"] = [sni]
    stat_result = CONFIG_PATH.stat()
    BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_name = "aux-config." + time.strftime("%Y%m%d%H%M%S") + "-" + str(os.getpid()) + ".json"
    try:
        shutil.copy2(str(CONFIG_PATH), str(BACKUP_DIR / backup_name))
    except Exception:
        pass
    try:
        activate_config(json.dumps(updated, indent=2) + "\\n", stat_result)
    except Exception as exc:
        try:
            activate_config(original_text, stat_result)
            print("CASCADE_AUX_ROLLED_BACK=1")
        except Exception as rollback_exc:
            raise RuntimeError(str(exc)[:120] + "; rollback failed: " + str(rollback_exc)[:120])
        raise
    print("CASCADE_AUX_SNI_SET=" + sni)
    return 0


def get_shared_target():
    try:
        value = SHARED_TARGET_PATH.read_text(encoding="utf-8").strip()
    except Exception:
        return ""
    return valid_host(value)


def set_shared_target(target):
    target = valid_host(target)
    if not target:
        raise RuntimeError("invalid cover target")
    SHARED_TARGET_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = SHARED_TARGET_PATH.with_name("shared-cover-target.%d.tmp" % os.getpid())
    tmp.write_text(target + "\\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, SHARED_TARGET_PATH)
    print("CASCADE_COVER_TARGET_SET=" + target)
    return 0


def main():
    command = os.environ.get("SSH_ORIGINAL_COMMAND", "").strip()
    if not command:
        return fail("missing command")
    parts = command.split()
    action = parts[0] if parts else ""
    if action == "get-sni":
        if len(parts) != 1:
            return fail("get-sni takes no arguments")
        try:
            sni = current_sni()
        except Exception as exc:
            return fail(str(exc))
        if not sni:
            return fail("current AUX SNI not found")
        print("CASCADE_AUX_SNI=" + sni)
        return 0
    if action == "health":
        if len(parts) != 1:
            return fail("health takes no arguments")
        try:
            sni = current_sni()
        except Exception as exc:
            return fail(str(exc))
        if not sni:
            return fail("current AUX SNI not found")
        service = "unknown"
        try:
            service_proc = subprocess.run(["systemctl", "is-active", "xray"], stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, timeout=10, text=True)
            service = (service_proc.stdout or "").strip().lower() or "unknown"
        except Exception as exc:
            service = "unknown"
        listener = False
        try:
            listener_proc = subprocess.run(["ss", "-H", "-ltn", "sport = :%d" % PORT], stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, timeout=10, text=True)
            listener = bool((listener_proc.stdout or "").strip())
        except Exception:
            listener = False
        print("CASCADE_AUX_SERVICE=" + service)
        print("CASCADE_AUX_LISTENER=%d" % (1 if listener else 0))
        print("CASCADE_AUX_SNI=" + sni)
        if service != "active":
            return fail("xray service is not active: " + service)
        if not listener:
            return fail("xray is not listening on TCP port %d" % PORT)
        print("CASCADE_AUX_HEALTH_OK=1")
        return 0
    if action == "probe":
        if len(parts) not in (2, 3):
            return fail("usage: probe <sni> [1|3]")
        sni = valid_host(parts[1])
        if not sni:
            return fail("invalid SNI")
        attempts = 1
        if len(parts) == 3:
            if parts[2] not in ("1", "3"):
                return fail("attempts must be 1 or 3")
            attempts = int(parts[2])
        return probe(sni, attempts)
    if action == "set-sni":
        if len(parts) != 2:
            return fail("usage: set-sni <sni>")
        sni = valid_host(parts[1])
        if not sni:
            return fail("invalid SNI")
        try:
            return set_sni(sni)
        except Exception as exc:
            return fail(str(exc))
    if action == "get-shared-target":
        if len(parts) != 1:
            return fail("get-shared-target takes no arguments")
        print("CASCADE_COVER_TARGET=" + get_shared_target())
        return 0
    if action == "set-shared-target":
        if len(parts) != 2:
            return fail("usage: set-shared-target <host>")
        try:
            return set_shared_target(parts[1])
        except Exception as exc:
            return fail(str(exc))
    if action == "egress-ip":
        if len(parts) != 1:
            return fail("egress-ip takes no arguments")
        try:
            proc = subprocess.run(
                ["curl", "-4", "-fsS", "--max-time", "20", "https://api.ipify.org"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=25,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError((proc.stderr or proc.stdout or "api.ipify.org request failed").strip()[:180])
            raw_ip = (proc.stdout or "").strip()
            try:
                parsed = ipaddress.ip_address(raw_ip)
            except Exception:
                raise RuntimeError("api.ipify.org returned invalid IPv4 address")
            if parsed.version != 4:
                raise RuntimeError("api.ipify.org returned a non-IPv4 address")
            print("CASCADE_AUX_EGRESS_IP=" + str(parsed))
            return 0
        except Exception as exc:
            return fail(str(exc))
    return fail("unknown command")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.exit(fail(str(exc)))
`;
}

export function buildCoverAutoAuxSetupScript(input: {
  cascadeId: string;
  agentId?: string;
  publicKey: string;
  helperScript: string;
}): string {
  if (!/^[A-Za-z0-9-]{1,80}$/.test(input.cascadeId)) throw new Error('Некорректный ID каскада для authorized_keys AUX.');
  const agentId = (input.agentId ?? input.cascadeId).trim();
  if (!/^[A-Za-z0-9-]{1,140}$/.test(agentId)) throw new Error('Некорректный ID агента для authorized_keys AUX.');
  const publicKey = input.publicKey.trim();
  if (!/^ssh-ed25519 [A-Za-z0-9+/=]{20,200}$/.test(publicKey)) throw new Error('Некорректный публичный ключ агента для AUX.');
  const marker = `cascade-cover-auto-${agentId}`;
  const authLine = `command="/usr/bin/python3 ${COVER_AUTO_AUX_HELPER_PATH}",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ${publicKey} ${marker}`;
  return `set -Eeuo pipefail
command -v python3 >/dev/null || { echo 'python3 not found' >&2; exit 1; }
dir=${COVER_AUTO_DIR}
install -d -m 0700 "$dir"
base64 -d > "$dir/aux-control.py" <<'CASCADE_B64_EOF'
${b64(input.helperScript)}
CASCADE_B64_EOF
chmod 0700 "$dir/aux-control.py"
chown root:root "$dir/aux-control.py" 2>/dev/null || true
install -d -m 0700 /root/.ssh
touch /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
python3 - <<'CASCADE_AUX_AUTH_PY'
import base64
import os
import pathlib
marker = "${marker}"
line = base64.b64decode("${b64(authLine)}").decode("utf-8")
path = pathlib.Path("/root/.ssh/authorized_keys")
existing = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []
kept = [item for item in existing if marker not in item.split()]
kept.append(line)
tmp = path.with_name("authorized_keys.cascade.tmp")
tmp.write_text("\\n".join(kept) + "\\n", encoding="utf-8")
os.chmod(tmp, 0o600)
tmp.replace(path)
CASCADE_AUX_AUTH_PY
echo CASCADE_AUX_AGENT_SETUP=1
`;
}

export function buildCoverAutoAuxCleanupScript(cascadeId: string, agentId?: string): string {
  if (!/^[A-Za-z0-9-]{1,80}$/.test(cascadeId)) throw new Error('Некорректный ID каскада для очистки AUX.');
  const id = (agentId ?? cascadeId).trim();
  if (!/^[A-Za-z0-9-]{1,140}$/.test(id)) throw new Error('Некорректный ID агента для очистки AUX.');
  const marker = `cascade-cover-auto-${id}`;
  return `set -Eeuo pipefail
other_agents="$(python3 - <<'CASCADE_AUX_CLEAN_PY'
import os
import pathlib
marker = "${marker}"
path = pathlib.Path("/root/.ssh/authorized_keys")
other = 0
if path.exists():
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [line for line in lines if marker not in line.split()]
    if len(kept) != len(lines):
        tmp = path.with_name("authorized_keys.cascade.tmp")
        tmp.write_text(("\\n".join(kept) + "\\n") if kept else "", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    for line in kept:
        if any(token.startswith("cascade-cover-auto-") for token in line.split()):
            other += 1
print(other)
CASCADE_AUX_CLEAN_PY
)"
if [[ "\${other_agents:-0}" == "0" ]]; then
  rm -f ${COVER_AUTO_AUX_HELPER_PATH}
  rm -f ${COVER_AUTO_DIR}/shared-cover-target
  rm -f ${COVER_AUTO_DIR}/aux-control.lock
  rmdir ${COVER_AUTO_DIR} 2>/dev/null || true
  rmdir /root/.cascade-manager 2>/dev/null || true
fi
echo CASCADE_AUX_AGENT_CLEANED=1
`;
}

/** Older agent v9 logs have no scope; infer AUX rows from the reason text. */
export function inferCoverAutoEventScope(action: string, reason: string): 'main' | 'aux' | 'vpn' {
  if (action === 'vpn_up' || action === 'vpn_down') return 'vpn';
  const text = String(reason || '').toLowerCase();
  if (
    text.startsWith('aux sni ') ||
    text.startsWith('aux/main ') ||
    text.startsWith('main outbound aux ') ||
    text.includes('after aux sni switch') ||
    text.includes('after aligning main outbound aux sni') ||
    text.includes('aligning main outbound aux sni') ||
    text.includes('ручное изменение sni aux')
  ) {
    return 'aux';
  }
  return 'main';
}

export function buildCoverAutoEventScript(event: {
  ts: number;
  action: string;
  from: string;
  to: string;
  ok: boolean | null;
  reason: string;
  scope: 'main' | 'aux' | 'vpn';
}): string {
  const line = JSON.stringify(event).replace(/'/g, `'\\''`);
  return `mkdir -p -m 0700 ${COVER_AUTO_DIR} && printf '%s\\n' '${line}' >> ${COVER_AUTO_DIR}/events.jsonl`;
}

export function buildCoverAutoStatusScript(): string {
  return `set +e
printf 'CASCADE_AGENT_ACTIVE='; systemctl is-active --quiet ${COVER_AUTO_SERVICE} && echo active || echo inactive
printf 'CASCADE_AGENT_INSTALLED='; [[ -f /etc/systemd/system/${COVER_AUTO_SERVICE} ]] && echo 1 || echo 0
printf 'CASCADE_AGENT_VERSION='; python3 -c 'import json; print(json.load(open("${COVER_AUTO_DIR}/config.json")).get("agentVersion", 0))' 2>/dev/null || echo 0
echo CASCADE_AGENT_STATE_BEGIN
cat ${COVER_AUTO_DIR}/state.json 2>/dev/null || echo '{}'
echo
echo CASCADE_AGENT_STATE_END
echo CASCADE_AGENT_EVENTS_BEGIN
tail -n 200 ${COVER_AUTO_DIR}/events.jsonl 2>/dev/null
echo
echo CASCADE_AGENT_EVENTS_END
`;
}
