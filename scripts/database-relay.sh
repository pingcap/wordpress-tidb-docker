#!/bin/sh
set -eu
fail() { printf '%s\n' 'Invalid database relay configuration.' >&2; exit 1; }
host=${TIDB_HOST:-}
port=${TIDB_PORT:-}
export LC_ALL=C
[ "${#host}" -le 253 ] || fail
# Check the entire environment value before using any line-oriented utility.
case "$host" in ''|*[!a-zA-Z0-9.-]*) fail ;; esac
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
number='([0-9]+|0x[0-9a-f]*)'
printf '%s\n' "$host" | grep -Eiq "^$label([.]$label)*$" || fail
printf '%s\n' "$host" | grep -Eiq "^$number([.]$number){0,3}$" && fail
case "$host" in *[a-zA-Z]*) ;; *) fail ;; esac
case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
  wordpress|proxy|db-relay|database-gateway) fail ;;
esac
case "$port" in ''|*[!0-9]*) fail ;; esac
[ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail
case "${1:-}" in db-relay|db-gateway) ;; *) fail ;; esac
config=/usr/local/etc/haproxy/$1.cfg
haproxy -c -q -f "$config"
exec haproxy -W -db -f "$config"
