/** Build a read-only AUX firewall verification script.
 *
 * UFW's plain `status` output omits the `IN` direction token (e.g. `443/tcp ALLOW`),
 * while `status verbose` includes it (`443/tcp ALLOW IN`). Parse the verbose output
 * consistently so the direction and source restriction are verified from the same
 * authoritative view.
 */
function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildAuxFirewallVerificationScript(mainIp: string, auxPort: number): string {
  if (!Number.isInteger(auxPort) || auxPort < 1 || auxPort > 65535) {
    throw new Error('Порт AUX должен быть целым числом от 1 до 65535.');
  }
  if (!mainIp.trim()) throw new Error('Не задан IP-адрес MAIN для проверки firewall AUX.');

  const quotedMainIp = shellQuote(mainIp);
  const quotedPort = shellQuote(String(auxPort));

  return `set -Eeuo pipefail
status="$(ufw status verbose)"
grep -q '^Status: active' <<< "$status"
grep -Eq '^Default: deny \\(incoming\\)' <<< "$status"
port_rules="$(awk -v port=${quotedPort} '$1 == port || $1 == port "/tcp" || $1 == port "/udp" { print }' <<< "$status")"
restricted="$(grep -F ${quotedMainIp} <<< "$port_rules" | grep -F 'ALLOW IN' || true)"
[[ -n "$restricted" ]] || { echo 'AUX VPN port is not restricted to MAIN IP' >&2; printf '%s\\n' "$port_rules" >&2; exit 54; }
broad="$(grep -F 'ALLOW IN' <<< "$port_rules" | grep -vF ${quotedMainIp} || true)"
[[ -z "$broad" ]] || { echo 'AUX VPN port also has a broader ALLOW rule' >&2; printf '%s\\n' "$broad" >&2; exit 55; }
printf 'AUX_FIREWALL_OK\\n'
`;
}

/** Allow the new MAIN address on AUX before the old rule is cleaned up. */
export function buildAuxAllowNewMainScript(mainIp: string, auxPort: number): string {
  if (!Number.isInteger(auxPort) || auxPort < 1 || auxPort > 65535) {
    throw new Error('Порт AUX должен быть целым числом от 1 до 65535.');
  }
  const ip = mainIp.trim();
  if (!ip || !/^[0-9a-fA-F:.]+$/.test(ip)) throw new Error('Некорректный IP-адрес нового MAIN.');
  const quotedIp = shellQuote(ip);
  const port = String(auxPort);
  return `set -Eeuo pipefail
status="$(ufw status verbose)"
grep -q '^Status: active' <<< "$status"
ufw allow from ${quotedIp} to any port '${port}' proto tcp comment 'Cascade MAIN to AUX' >/dev/null
status="$(ufw status verbose)"
rule="$(awk -v port='${port}' '$1 == port || $1 == port "/tcp" { print }' <<< "$status" | grep -F ${quotedIp} || true)"
[[ -n "$rule" ]] || { echo 'AUX: new MAIN allow rule was not created' >&2; exit 61; }
echo 'AUX_FIREWALL_ALLOWED=1'
`;
}

/** Remove AUX VPN allow rules that belong to the retired MAIN once the new path is verified. */
export function buildAuxRemoveStaleMainScript(mainIp: string, auxPort: number): string {
  if (!Number.isInteger(auxPort) || auxPort < 1 || auxPort > 65535) {
    throw new Error('Порт AUX должен быть целым числом от 1 до 65535.');
  }
  const ip = mainIp.trim();
  if (!ip || !/^[0-9a-fA-F:.]+$/.test(ip)) throw new Error('Некорректный IP-адрес нового MAIN.');
  const quotedIp = shellQuote(ip);
  const port = String(auxPort);
  return `set -Eeuo pipefail
mapfile -t stale_rules < <(ufw status numbered | grep -E "^[[:space:]]*\\[[[:space:]]*[0-9]+\\][[:space:]]+${port}(/tcp|/udp)?([[:space:]]|$).*ALLOW IN" | grep -vF ${quotedIp} | sed -E 's/^[[:space:]]*\\[[[:space:]]*([0-9]+)\\].*/\\1/' | sort -rn)
for rule_number in "\${stale_rules[@]}"; do
  ufw --force delete "$rule_number"
done
echo 'AUX_FIREWALL_CLEANED=1'
`;
}

/** Open the public MAIN client TCP listener only after Xray has passed its local and cascade checks. */
export function buildMainClientFirewallApplyScript(clientPort: number): string {
  if (!Number.isInteger(clientPort) || clientPort < 1 || clientPort > 65535) {
    throw new Error('Порт клиента MAIN должен быть целым числом от 1 до 65535.');
  }
  const port = String(clientPort);
  return `set -Eeuo pipefail
status="$(ufw status verbose)"
grep -q '^Status: active' <<< "$status"
grep -Eq '^Default: deny \\(incoming\\)' <<< "$status"
port_rules="$(awk -v port='${port}' '$1 == port || $1 == port "/tcp" || $1 == port "/udp" { print }' <<< "$status")"
[[ -z "$port_rules" ]] || { echo 'MAIN client port already has a UFW rule; refusing to alter a pre-existing rule' >&2; printf '%s\\n' "$port_rules" >&2; exit 71; }
if ! ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then
  echo 'MAIN client Xray listener is not active; firewall will remain closed' >&2
  exit 72
fi
ufw allow ${port}/tcp comment 'Cascade VPN Manager client inbound'
status="$(ufw status verbose)"
port_rules="$(awk -v port='${port}' '$1 == port || $1 == port "/tcp" || $1 == port "/udp" { print }' <<< "$status")"
grep -Eq '^${port}/tcp[[:space:]]+ALLOW IN[[:space:]]+Anywhere([[:space:]]|$)' <<< "$port_rules" || { echo 'MAIN client TCP rule was not confirmed after UFW update' >&2; printf '%s\\n' "$port_rules" >&2; exit 73; }
if grep -Eq '^${port}/udp([[:space:]]|$)' <<< "$port_rules"; then
  echo 'Unexpected UDP exposure detected for the client port' >&2
  exit 74
fi
printf 'CASCADE_MAIN_CLIENT_FIREWALL_ADDED=1\\n'
printf 'CASCADE_MAIN_CLIENT_FIREWALL_OK=1\\n'
`;
}

/** Read-only verification of the intentionally public, TCP-only client port. */
export function buildMainClientFirewallVerificationScript(clientPort: number): string {
  if (!Number.isInteger(clientPort) || clientPort < 1 || clientPort > 65535) {
    throw new Error('Порт клиента MAIN должен быть целым числом от 1 до 65535.');
  }
  const port = String(clientPort);
  return `set -Eeuo pipefail
status="$(ufw status verbose)"
grep -q '^Status: active' <<< "$status"
grep -Eq '^Default: deny \\(incoming\\)' <<< "$status"
port_rules="$(awk -v port='${port}' '$1 == port || $1 == port "/tcp" || $1 == port "/udp" { print }' <<< "$status")"
grep -Eq '^${port}/tcp[[:space:]]+ALLOW IN[[:space:]]+Anywhere([[:space:]]|$)' <<< "$port_rules" || { echo 'MAIN client TCP port is not publicly allowed' >&2; printf '%s\\n' "$port_rules" >&2; exit 75; }
if grep -Eq '^${port}/udp([[:space:]]|$)' <<< "$port_rules"; then echo 'MAIN client UDP port must remain closed' >&2; exit 76; fi
if ! ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then echo 'MAIN client Xray listener is not active' >&2; exit 77; fi
printf 'CASCADE_MAIN_CLIENT_FIREWALL_OK=1\\n'
`;
}

/** Remove only the exact UFW rule introduced by this application, not a user-owned rule. */
export function buildMainClientFirewallRollbackScript(clientPort: number): string {
  if (!Number.isInteger(clientPort) || clientPort < 1 || clientPort > 65535) {
    throw new Error('Порт клиента MAIN должен быть целым числом от 1 до 65535.');
  }
  const port = String(clientPort);
  return `set -Eeuo pipefail
comment='Cascade VPN Manager client inbound'
while true; do
  rule_number="$(ufw status numbered | awk -v marker="$comment" 'index($0, marker) { if (match($0, /\[[[:space:]]*[0-9]+\]/)) { value=substr($0, RSTART+1, RLENGTH-2); gsub(/[[:space:]]/, "", value); print value; exit } }')"
  [[ -n "$rule_number" ]] || break
  ufw --force delete "$rule_number" >/dev/null
done
status="$(ufw status verbose)"
port_rules="$(awk -v port='${port}' '$1 == port || $1 == port "/tcp" || $1 == port "/udp" { print }' <<< "$status")"
if grep -q 'ALLOW IN' <<< "$port_rules"; then
  echo 'A public ALLOW rule for the MAIN client port remains after rollback; manual firewall review is required' >&2
  printf '%s\\n' "$port_rules" >&2
  exit 78
fi
printf 'CASCADE_MAIN_CLIENT_FIREWALL_ROLLED_BACK=1\\n'
`;
}
