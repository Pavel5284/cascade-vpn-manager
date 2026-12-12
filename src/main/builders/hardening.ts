import { buildEnsureSwapCommands } from './swap';
import { isIP } from 'node:net';
export function buildSshHardeningConfig(): string {
  return [
    '# Cascade VPN Manager — Ubuntu Server 24.04',
    '# SSH password access remains enabled by requirement.',
    'PasswordAuthentication yes',
    'PermitRootLogin yes',
    'PubkeyAuthentication yes',
    'KbdInteractiveAuthentication no',
    'PermitEmptyPasswords no',
    'MaxAuthTries 3',
    'LoginGraceTime 30',
    'X11Forwarding no',
    'AllowAgentForwarding no',
    'AllowTcpForwarding yes',
    '# Required for the private 3x-ui SSH tunnel.',
    ''
  ].join('\n');
}

export function buildFail2banConfig(): string {
  return [
    '[DEFAULT]', 'backend = systemd', 'bantime = 1h', 'findtime = 10m', 'maxretry = 3',
    'bantime.increment = true', 'bantime.factor = 2', 'bantime.maxtime = 1w',
    'ignoreip = 127.0.0.1/8 ::1 <ADMIN_IP> <PEER_IP>', 'banaction = ufw', '',
    '[sshd]', 'enabled = true', 'port = <SSH_PORT>', 'mode = normal', '',
    '[recidive]', 'enabled = true', 'backend = auto', 'bantime = 1w', 'findtime = 1d', 'maxretry = 3', ''
  ].join('\n');
}

export function buildSysctlConfig(): string {
  return [
    'net.core.default_qdisc = fq',
    'net.ipv4.tcp_congestion_control = bbr',
    'net.ipv4.tcp_syncookies = 1',
    'net.ipv4.conf.all.accept_redirects = 0',
    'net.ipv4.conf.default.accept_redirects = 0',
    'net.ipv6.conf.all.accept_redirects = 0',
    'net.ipv4.conf.all.send_redirects = 0',
    'net.ipv4.conf.all.accept_source_route = 0',
    'net.ipv6.conf.all.accept_source_route = 0',
    'net.ipv4.icmp_ignore_bogus_error_responses = 1',
    ''
  ].join('\n');
}

/** Script is executed only after an explicit user confirmation. It preserves password SSH. */
export function buildHardeningScript(
  peerIp = '',
  role: 'main' | 'aux' = 'main',
  vpnPort = 443,
  allowMainVpnPort = true,
  requireSwapBeforePackageOps = false
): string {
  const peer = isIpLiteral(peerIp) ? peerIp : '';
  const safePort = Number.isInteger(vpnPort) && vpnPort >= 1 && vpnPort <= 65535 ? vpnPort : 443;
  const roleFirewall = role === 'main'
    ? allowMainVpnPort
      ? `ufw allow \"${safePort}/tcp\" comment 'Cascade client inbound'`
      : `# MAIN client port deliberately remains closed until Stage 3.`
    : peer ? `# Remove every pre-existing inbound ALLOW rule for this AUX VPN port, including protocol-less and IPv6 entries.
mapfile -t stale_aux_rules < <(ufw status numbered | grep -E "^[[:space:]]*\\[[[:space:]]*[0-9]+\\][[:space:]]+${safePort}(/tcp|/udp)?([[:space:]]|$).*ALLOW IN" | sed -E 's/^[[:space:]]*\\[[[:space:]]*([0-9]+)\\].*/\\1/' | sort -rn)
for rule_number in "${'${stale_aux_rules[@]}'}"; do
  ufw --force delete "$rule_number"
done
ufw allow from \"${peer}\" to any port \"${safePort}\" proto tcp comment 'Cascade MAIN to AUX'`
      : `echo 'MAIN IP is not known: AUX VPN port stays closed by fail-closed policy.'`;
  const fail2ban = buildFail2banConfig().replace('<PEER_IP>', peer);
  return `#!/usr/bin/env bash
set -Eeuo pipefail
SSH_CONFIG_CHANGED=0
SSH_CONFIG_COMMITTED=0
rollback_ssh_dropin() {
  set +e
  if [[ -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup ]]; then
    cp -a /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup /etc/ssh/sshd_config.d/00-cascade-hardening.conf
  else
    rm -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf
  fi
  sshd -t && systemctl reload ssh
}
on_error() {
  local status=$?
  trap - ERR
  if [[ \"$SSH_CONFIG_CHANGED\" == 1 && \"$SSH_CONFIG_COMMITTED\" == 0 ]]; then rollback_ssh_dropin; fi
  exit \"$status\"
}
trap on_error ERR
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
exec 9>/var/lock/cascade-hardening.lock
flock -w 300 9 || { echo 'Не удалось дождаться блокировки харденинга'; exit 20; }

# OpenSSH exports two different connection variables:
# SSH_CONNECTION: client_ip client_port server_ip server_port (4 fields).
# SSH_CLIENT: client_ip client_port server_port (3 fields).
# Prefer SSH_CONNECTION for the server-side port; use SSH_CLIENT's third
# field only as a compatibility fallback. The old code incorrectly read $4
# from SSH_CLIENT, which is always empty on standard OpenSSH sessions.
SSH_PORT="$(awk 'NF >= 4 { print $4; exit }' <<< "${'${SSH_CONNECTION:-}'}")"
ADMIN_IP="$(awk 'NF >= 4 { print $1; exit }' <<< "${'${SSH_CONNECTION:-}'}")"
if ! [[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] || (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
  SSH_PORT="$(awk 'NF >= 3 { print $3; exit }' <<< "${'${SSH_CLIENT:-}'}")"
fi
if [[ -z "$ADMIN_IP" ]]; then
  ADMIN_IP="$(awk 'NF >= 1 { print $1; exit }' <<< "${'${SSH_CLIENT:-}'}")"
fi
if ! [[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] || (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
  echo 'Не удалось определить реальный SSH-порт из SSH_CONNECTION или SSH_CLIENT. Firewall не будет включён.' >&2
  exit 21
fi
# Confirm that the selected server-side destination port is actually listening
# before touching UFW. This also supports systemd ssh.socket activation.
if ! ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\])${'${SSH_PORT}'}$"; then
  echo "SSH-порт ${'${SSH_PORT}'} не найден среди TCP listener-ов. Firewall не будет включён." >&2
  exit 23
fi
if [[ -z "$ADMIN_IP" ]]; then echo 'Не удалось определить IP администратора. Отмена.' >&2; exit 22; fi

for i in $(seq 1 60); do
  if ! fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 && ! fuser /var/lib/apt/lists/lock >/dev/null 2>&1; then break; fi
  sleep 5
done

# Prepare/activate SWAP before apt update/full-upgrade, which can be memory intensive.
${buildEnsureSwapCommands()}
${requireSwapBeforePackageOps ? `CURRENT_SWAP_KB=\"$(awk '/^SwapTotal:/ {print $2; exit}' /proc/meminfo)\"
CURRENT_SWAP_KB=\"${'${CURRENT_SWAP_KB:-0}'}\"
if (( CURRENT_SWAP_KB < 524288 )); then
  echo 'Low-memory AUX requires at least 512 MiB active SWAP; stopping before APT operations.' >&2
  exit 43
fi
cat > /etc/sysctl.d/99-z-cascade-low-memory.conf <<'CASCADE_LOW_MEMORY_EOF'
vm.swappiness=20
CASCADE_LOW_MEMORY_EOF
sysctl -w vm.swappiness=20 >/dev/null 2>&1 || true` : ''}

apt-get update -y
apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold full-upgrade -y
apt-get -o DPkg::Lock::Timeout=300 autoremove -y
if ! apt-cache show fail2ban >/dev/null 2>&1; then
  apt-get install -y software-properties-common
  add-apt-repository -y universe
  apt-get update -y
fi
apt-get -o DPkg::Lock::Timeout=300 install -y ufw fail2ban unattended-upgrades curl ca-certificates tar unzip openssl jq sqlite3 iputils-ping

timedatectl set-ntp true || true
install -d -m 0755 /etc/ssh/sshd_config.d
if [[ -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf ]]; then
  cp -a /etc/ssh/sshd_config.d/00-cascade-hardening.conf /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup
else
  rm -f /etc/ssh/sshd_config.d/00-cascade-hardening.conf.cascade-backup
fi
SSH_CONFIG_CHANGED=1
cat > /etc/ssh/sshd_config.d/00-cascade-hardening.conf <<'CASCADE_SSH_EOF'
${buildSshHardeningConfig()}CASCADE_SSH_EOF
sshd -t
systemctl reload ssh
SSH_EFFECTIVE="$(sshd -T)"
grep -qi '^passwordauthentication yes$' <<< "$SSH_EFFECTIVE"
grep -qi '^permitrootlogin yes$' <<< "$SSH_EFFECTIVE"
grep -qi '^pubkeyauthentication yes$' <<< "$SSH_EFFECTIVE"
grep -qi '^allowtcpforwarding yes$' <<< "$SSH_EFFECTIVE"

# Critical ordering: open the live SSH port BEFORE enabling UFW.
ufw allow "${'${SSH_PORT}'}/tcp" comment 'Cascade SSH access'
ufw default deny incoming
ufw default allow outgoing
ufw --force enable
ufw status | grep -F "${'${SSH_PORT}'}/tcp" >/dev/null
# Apply the role-specific VPN rule only after UFW is active; this makes numbered
# rule cleanup reliable even when UFW had been disabled before this deployment.
${roleFirewall}

install -d -m 0755 /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/cascade.local <<CASCADE_F2B_EOF
${fail2ban}CASCADE_F2B_EOF
sed -i "s|<ADMIN_IP>|$ADMIN_IP|g; s|<SSH_PORT>|$SSH_PORT|g" /etc/fail2ban/jail.d/cascade.local
fail2ban-client -t
systemctl enable --now fail2ban
systemctl restart fail2ban
# systemd may report the service started a fraction before fail2ban-server
# creates its control socket. Wait for the protocol-level ping instead of
# racing fail2ban-client status against socket creation.
FAIL2BAN_READY=0
for attempt in $(seq 1 30); do
  if fail2ban-client ping 2>/dev/null | grep -qi 'pong'; then
    FAIL2BAN_READY=1
    break
  fi
  sleep 1
done
if [[ "$FAIL2BAN_READY" != 1 ]]; then
  echo 'Fail2ban не ответил на ping за 30 секунд. Диагностика службы:' >&2
  systemctl --no-pager -l status fail2ban >&2 || true
  journalctl -u fail2ban -n 60 --no-pager >&2 || true
  exit 32
fi
fail2ban-client status sshd >/dev/null
fail2ban-client set sshd banip 192.0.2.1 >/dev/null
sleep 1
ufw status | grep -F '192.0.2.1' >/dev/null
fail2ban-client set sshd unbanip 192.0.2.1 >/dev/null
if ufw status | grep -F '192.0.2.1' >/dev/null; then echo 'Тестовый IP остался заблокирован в UFW' >&2; exit 31; fi

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CASCADE_UPDATES_EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CASCADE_UPDATES_EOF
cat > /etc/apt/apt.conf.d/52cascade-unattended-upgrades <<'CASCADE_AUTO_EOF'
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
CASCADE_AUTO_EOF
systemctl enable --now unattended-upgrades

cat > /etc/sysctl.d/99-cascade.conf <<'CASCADE_SYSCTL_EOF'
${buildSysctlConfig()}CASCADE_SYSCTL_EOF
sysctl --system >/dev/null || true
install -d -m 0755 /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/cascade.conf <<'CASCADE_JOURNAL_EOF'
[Journal]
SystemMaxUse=200M
CASCADE_JOURNAL_EOF
systemctl restart systemd-journald

printf 'CASCADE_HARDENING_OK\\n'
printf 'SSH_PORT=%s\\nADMIN_IP=%s\\n' "$SSH_PORT" "$ADMIN_IP"
printf 'BBR=%s\\n' "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unavailable)"
printf 'REBOOT_REQUIRED=%s\\n' "$(test -f /var/run/reboot-required && echo yes || echo no)"
printf 'SSH_PASSWORD_AUTH=%s\\n' "$(sshd -T | awk '$1==\"passwordauthentication\" {print $2; exit}')"
printf 'SSH_ROOT_LOGIN=%s\\n' "$(sshd -T | awk '$1==\"permitrootlogin\" {print $2; exit}')"
printf 'FAIL2BAN=%s\\n' "$(systemctl is-active fail2ban)"
SSH_CONFIG_COMMITTED=1
`;
}

export function encodeScriptCommand(script: string): string {
  return `printf %s '${Buffer.from(script, 'utf8').toString('base64')}' | base64 -d | bash`;
}

function isIpLiteral(value: string): boolean {
  return isIP(value) !== 0;
}
