#!/usr/bin/env bash
set -Eeuo pipefail
rc=0
printf '=== Host resources ===\n'
free -h || rc=1
df -h / || rc=1
df -i / || rc=1
printf '\n=== Container usage ===\n'
if ! docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}'; then
  printf 'WARN: docker stats unavailable (daemon down or permission denied)\n'
  rc=1
fi
if ! docker system df; then
  printf 'WARN: docker system df unavailable\n'
  rc=1
fi
printf '\n=== Listening ports ===\n'
ss -lntup || rc=1
printf '\n=== Docker firewall backend and rules (read only) ===\n'
for tool in iptables ip6tables; do
  if command -v "$tool" >/dev/null; then
    if ! out="$("$tool" -S DOCKER-USER 2>&1)"; then
      case "$out" in
        *"No chain/target/match"*|*"does not exist"*)
          printf 'INFO: %s DOCKER-USER chain not present\n' "$tool"
          ;;
        *)
          printf 'WARN: %s -S DOCKER-USER failed: %s\n' "$tool" "$out"
          rc=1
          ;;
      esac
    else
      printf '%s\n' "$out"
    fi
  fi
done
if command -v nft >/dev/null; then
  if ! nft list ruleset 2>&1 | head -n 120; then
    printf 'WARN: nft list ruleset unavailable (permission denied or error)\n'
  fi
fi
printf '\n=== Memory pressure / OOM ===\n'
journalctl -k --since '24 hours ago' --no-pager | grep -Ei 'out of memory|oom-kill|killed process' || true
printf '\n=== Journal capacity ===\n'
journalctl --disk-usage || true
printf '\nInterface counters reset on reboot; use cloud billing for monthly allowance.\n'
cat /proc/net/dev
exit "$rc"
