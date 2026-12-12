/**
 * Idempotent SWAP provisioning for small Ubuntu VPS instances.
 * A dedicated path is used so an existing provider/user swap is never overwritten.
 */
export function buildEnsureSwapCommands(): string {
  return `SWAP_PATH='/swapfile-cascade'
SWAP_ACTION='already_present'
SWAP_TOTAL_KB="$(awk '/^SwapTotal:/ {print $2; exit}' /proc/meminfo)"
SWAP_TOTAL_KB="${'${SWAP_TOTAL_KB:-0}'}"

# Keep an existing swap configuration intact when it already provides at least 512 MiB.
if (( SWAP_TOTAL_KB < 524288 )); then
  ROOT_FREE_KB="$(df -Pk / | awk 'NR==2 {print $4}')"
  if (( ROOT_FREE_KB < 1258292 )); then
    SWAP_ACTION='skipped_insufficient_disk'
  elif [[ -e "$SWAP_PATH" ]]; then
    if grep -Fq "$SWAP_PATH" /proc/swaps; then
      SWAP_ACTION='already_present'
    elif grep -Fq "$SWAP_PATH" /etc/fstab; then
      chmod 600 "$SWAP_PATH"
      if swapon "$SWAP_PATH"; then SWAP_ACTION='activated_existing'; else SWAP_ACTION='failed_to_activate_existing'; fi
    else
      SWAP_ACTION='skipped_path_exists'
    fi
  else
    SWAP_ALLOCATED=0
    if fallocate -l 1G "$SWAP_PATH" 2>/dev/null; then
      SWAP_ALLOCATED=1
    elif dd if=/dev/zero of="$SWAP_PATH" bs=1M count=1024 status=none conv=fsync; then
      SWAP_ALLOCATED=1
    fi
    if (( SWAP_ALLOCATED == 1 )); then
      chmod 600 "$SWAP_PATH"
      if mkswap "$SWAP_PATH" >/dev/null 2>&1 && swapon "$SWAP_PATH"; then
        SWAP_ACTION='created'
        if ! grep -Fq "$SWAP_PATH" /etc/fstab; then printf '%s none swap sw 0 0\\n' "$SWAP_PATH" >> /etc/fstab; fi
        cat > /etc/sysctl.d/99-cascade-swap.conf <<'CASCADE_SWAP_SYSCTL_EOF'
vm.swappiness=10
CASCADE_SWAP_SYSCTL_EOF
        sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
      else
        swapoff "$SWAP_PATH" >/dev/null 2>&1 || true
        rm -f "$SWAP_PATH"
        SWAP_ACTION='failed_to_activate'
      fi
    else
      rm -f "$SWAP_PATH"
      SWAP_ACTION='failed_to_allocate'
    fi
  fi
fi
SWAP_TOTAL_MB="$(awk '/^SwapTotal:/ {printf "%d", $2/1024; exit}' /proc/meminfo)"
printf 'SWAP_ACTION=%s\\nSWAP_TOTAL_MB=%s\\n' "$SWAP_ACTION" "$SWAP_TOTAL_MB"`;
}

export function buildEnsureSwapScript(): string {
  return `#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$(id -u)" != '0' ]]; then echo 'SWAP_ERROR=root_required'; exit 41; fi
${buildEnsureSwapCommands()}
`;
}
