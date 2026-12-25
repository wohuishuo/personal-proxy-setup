#!/bin/sh
set -eu

user="${RELAY_GUEST_USER:-relay-guest}"
chain=RELAY_GUEST_OUT
core_port="${CORE_PORT:-18767}"

if [ -z "${CORE_PORT:-}" ] && [ -r /var/lib/relay-guest/settings.json ] && command -v python3 >/dev/null 2>&1; then
  detected_port="$(python3 -c 'import json; p=json.load(open("/var/lib/relay-guest/settings.json")).get("core_port", 18767); assert isinstance(p, int) and 1 <= p <= 65535; print(p)' 2>/dev/null || true)"
  if [ -n "$detected_port" ]; then
    core_port="$detected_port"
  fi
fi

case "$core_port" in
  ''|*[!0-9]*)
    echo "Invalid core_port: $core_port" >&2
    exit 1
    ;;
esac

uid="$(id -u "$user")"
jump_rule="-A OUTPUT -m owner --uid-owner $uid -j $chain"

reserved_nets="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4"

expected_chain_rules() {
  printf '%s\n' "-A $chain -d 127.0.0.1/32 -p tcp -m tcp --dport $core_port -j ACCEPT"
  printf '%s\n' "-A $chain -d 127.0.0.53/32 -p udp -m udp --dport 53 -j ACCEPT"
  printf '%s\n' "-A $chain -d 127.0.0.53/32 -p tcp -m tcp --dport 53 -j ACCEPT"
  printf '%s\n' "-A $chain -m addrtype --dst-type LOCAL -j REJECT --reject-with icmp-port-unreachable"
  for net in $reserved_nets; do
    printf '%s\n' "-A $chain -d $net -j REJECT --reject-with icmp-port-unreachable"
  done
  printf '%s\n' "-A $chain -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
  printf '%s\n' "-A $chain -p tcp -m multiport --dports 80,443 -j ACCEPT"
  printf '%s\n' "-A $chain -j REJECT --reject-with icmp-port-unreachable"
}

apply_v4() {
  current="$(iptables-save -t filter)"
  expected_rules="$(expected_chain_rules)"
  actual_rules="$(printf '%s\n' "$current" | awk -v c="$chain" '$1 == "-A" && $2 == c { print }')"
  first_output="$(printf '%s\n' "$current" | awk '$1 == "-A" && $2 == "OUTPUT" { print; exit }')"
  jump_count="$(printf '%s\n' "$current" | awk -v c="$chain" '$1 == "-A" && $2 == "OUTPUT" && $0 ~ ("-j " c "($| )") { n++ } END { print n + 0 }')"

  if [ "$actual_rules" = "$expected_rules" ] && [ "$first_output" = "$jump_rule" ] && [ "$jump_count" -eq 1 ]; then
    return 0
  fi

  output_policy="$(printf '%s\n' "$current" | awk '$1 == ":OUTPUT" { print $2; exit }')"
  [ -n "$output_policy" ] || output_policy=ACCEPT

  # Atomic single-commit replacement via iptables-restore --noflush (no live iptables -F window).
  {
    printf '*filter\n'
    printf ':OUTPUT %s [0:0]\n' "$output_policy"
    printf ':%s - [0:0]\n' "$chain"
    printf '%s\n' "$expected_rules"
    printf '%s\n' "$jump_rule"
    printf '%s\n' "$current" | awk -v c="$chain" '
      $1 == "-A" && $2 == "OUTPUT" && $0 !~ ("-j " c "($| )") { print }
    '
    printf 'COMMIT\n'
  } | iptables-restore --wait --noflush
}

apply_v6() {
  jump_v6="-A OUTPUT -m owner --uid-owner $uid -j REJECT --reject-with icmp6-port-unreachable"
  current_v6="$(ip6tables-save -t filter)"
  first_v6="$(printf '%s\n' "$current_v6" | awk '$1 == "-A" && $2 == "OUTPUT" { print; exit }')"
  jump_v6_count="$(printf '%s\n' "$current_v6" | awk -v u="$uid" '$1 == "-A" && $2 == "OUTPUT" && $0 ~ ("--uid-owner " u "($| )") && $0 ~ "-j REJECT" { n++ } END { print n + 0 }')"
  if [ "$first_v6" = "$jump_v6" ] && [ "$jump_v6_count" -eq 1 ]; then
    return 0
  fi
  output_v6_policy="$(printf '%s\n' "$current_v6" | awk '$1 == ":OUTPUT" { print $2; exit }')"
  [ -n "$output_v6_policy" ] || output_v6_policy=ACCEPT
  {
    printf '*filter\n'
    printf ':OUTPUT %s [0:0]\n' "$output_v6_policy"
    printf '%s\n' "$jump_v6"
    printf '%s\n' "$current_v6" | awk -v u="$uid" '
      $1 == "-A" && $2 == "OUTPUT" && !($0 ~ ("--uid-owner " u "($| )") && $0 ~ "-j REJECT") { print }
    '
    printf 'COMMIT\n'
  } | ip6tables-restore --wait --noflush
}

rc=0
apply_v4 || rc=$?
apply_v6 || rc=$?
exit "$rc"
