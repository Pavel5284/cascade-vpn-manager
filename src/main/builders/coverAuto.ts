import { buildMainCascadeE2eScript } from './mainE2e';
import { buildSniProbeScript } from './sniProbe';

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
  auxHost: string;
  candidates: string[];
  intervalSec: number;
}

export const COVER_AUTO_DIR = '/root/.cascade-manager/cover-auto';
export const COVER_AUTO_SERVICE = 'cascade-cover-auto.service';
/** Bump when agent.py/probe.sh/config contract changes; the app auto-updates installed agents. */
export const COVER_AUTO_AGENT_VERSION = 6;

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
      auxHost: input.auxHost,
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
import json
import ssl
import subprocess
import time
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


def load_cfg():
    with open(CFG_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_candidates():
    """Read the pool saved by the desktop app; fall back to the install-time list."""
    try:
        with open(BASE / "pool.json", "r", encoding="utf-8") as fh:
            data = json.load(fh)
        values = data.get("candidates") if isinstance(data, dict) else data
        if isinstance(values, list):
            cleaned = []
            for value in values:
                domain = str(value).strip().lower()
                if domain and domain not in cleaned:
                    cleaned.append(domain)
            if cleaned:
                return cleaned
    except Exception:
        pass
    return list(CFG.get("candidates") or [])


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


def log_event(action, old, new, ok, reason):
    record = {
        "ts": int(time.time() * 1000),
        "action": action,
        "from": old,
        "to": new,
        "ok": ok,
        "reason": str(reason)[:300]
    }
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\\n")
    try:
        lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) > 500:
            LOG_PATH.write_text("\\n".join(lines[-500:]) + "\\n", encoding="utf-8")
    except Exception:
        pass


def log_skip(current, reason):
    """Avoid writing the same no-action line on every interval."""
    global LAST_SKIP_AT
    now = time.time()
    if now - LAST_SKIP_AT < 1800:
        return
    LAST_SKIP_AT = now
    log_event("skip", current, current, None, reason)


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
            return str(obj.get("token") or obj.get("csrfToken") or "")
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
                self.raw("POST", "/login", {"username": self.username, "password": self.password}, True)
                self.csrf = csrf_from(self.raw("GET", "/csrf-token"))
                if not self.csrf:
                    raise RuntimeError("no CSRF token after login")
                return
            except Exception as exc:
                errors.append("%s://%s: %s" % (scheme, self.host, str(exc)[:120]))
        raise RuntimeError("panel login failed: " + " | ".join(errors)[:300])

    def api(self, method, path, body=None):
        raw = self.raw(method, path, body, True)
        try:
            envelope = json.loads(raw)
        except Exception:
            raise RuntimeError("%s panel API returned non-JSON: %s" % (self.scheme, raw[:120]))
        if not envelope.get("success"):
            raise RuntimeError("%s panel API: %s" % (self.scheme, str(envelope.get("msg") or "request rejected")))
        return envelope.get("obj")


def panel_for(cfg):
    global PANEL
    if PANEL is None:
        PANEL = PanelApi(cfg)
        PANEL.login()
    return PANEL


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
        "sniffing": as_obj(row.get("sniffing"))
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


def run_script(name, timeout):
    try:
        return subprocess.run(["bash", str(BASE / name)], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, text=True).stdout
    except Exception:
        return ""


def e2e_ok():
    out = run_script("e2e.sh", 90)
    return "CASCADE_E2E_OK=1" in out and ("CASCADE_E2E_CLIENT_IP=" + str(CFG["auxHost"])) in out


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
            log_event("vpn_up", "", "", True, detail)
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
    log_event("vpn_down", "", "", False, "E2E не проходит 3 минуты подряд, VPN недоступен")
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


def cycle():
    global PANEL, CANDIDATES
    CANDIDATES = load_candidates()
    state = load_state()
    current = state.get("currentTarget") or CFG["currentTarget"]
    healthy = e2e_ok()
    record_vpn_state(healthy, state)
    if healthy:
        current = current_target_from_disk() or current
        save_state({"currentTarget": current, "originalTarget": CFG["originalTarget"]})
        return
    try:
        if time.time() - float(state.get("lastFailureAt") or 0) < 600:
            return
    except Exception:
        pass
    if probe_ok(current):
        log_skip(current, "current target reachable; E2E failure has another cause")
        return
    original = CFG["originalTarget"]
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
        switched_ok = e2e_ok()
        record_vpn_state(switched_ok, load_state())
        if switched_ok:
            log_event("result", previous, candidate, True, "E2E restored")
            save_state({"currentTarget": candidate, "originalTarget": original})
            return
        log_event("result", previous, candidate, False, "E2E still failing after switch")
        current = candidate
    if current != original:
        old = set_target(CFG, original)
        log_event("rollback", old, original, False, "no candidate restored E2E; original target restored")
        save_state({"currentTarget": original, "originalTarget": original, "lastFailureAt": int(time.time())})
    else:
        log_skip(original, "no candidate restored E2E; target unchanged")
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

export function buildCoverAutoEventScript(event: {
  ts: number;
  action: string;
  from: string;
  to: string;
  ok: boolean | null;
  reason: string;
}): string {
  const line = JSON.stringify(event).replace(/'/g, `'\\''`);
  return `mkdir -p -m 0700 ${COVER_AUTO_DIR} && printf '%s\\n' '${line}' >> ${COVER_AUTO_DIR}/events.jsonl`;
}

export function buildCoverAutoStatusScript(): string {
  return `set +e
printf 'CASCADE_AGENT_ACTIVE='; systemctl is-active --quiet ${COVER_AUTO_SERVICE} && echo active || echo inactive
printf 'CASCADE_AGENT_INSTALLED='; [[ -f /etc/systemd/system/${COVER_AUTO_SERVICE} ]] && echo 1 || echo 0
printf 'CASCADE_AGENT_VERSION='; python3 -c 'import json; print(json.load(open("${COVER_AUTO_DIR}/config.json")).get("agentVersion", 0))' 2>/dev/null || echo 0
printf 'CASCADE_AGENT_STATE='; cat ${COVER_AUTO_DIR}/state.json 2>/dev/null || echo '{}'
echo CASCADE_AGENT_EVENTS_BEGIN
tail -n 200 ${COVER_AUTO_DIR}/events.jsonl 2>/dev/null
echo CASCADE_AGENT_EVENTS_END
`;
}
