#!/bin/sh
# No parser output can enter Docker's retained health log.
set -eu
check_dir="$(mktemp -d /tmp/check.XXXXXX)"
trap 'rm -rf "$check_dir"' EXIT INT TERM
/mihomo -t -d "$check_dir" -f /config/server.yaml >/dev/null 2>&1
proc_files=""
for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
  if [ -r "$f" ]; then
    proc_files="$proc_files $f"
  fi
done
[ -n "$proc_files" ] || exit 1
# shellcheck disable=SC2086
awk '
FNR == NR { expected[$1 ":" toupper($2)] = 1; next }
$1 == "sl" { next }
{
  split($2, address, ":")
  kind = FILENAME ~ /udp/ ? "udp" : "tcp"
  if ((kind == "udp" && $4 == "07") || (kind == "tcp" && $4 == "0A")) seen[kind ":" toupper(address[2])] = 1
}
END {
  for (endpoint in expected) if (!(endpoint in seen)) exit 1
}
' /config/listeners.expected $proc_files
