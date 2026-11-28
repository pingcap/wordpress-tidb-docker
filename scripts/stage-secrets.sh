#!/bin/sh
set -eu
umask 077
cd /run/secrets
exec 9<.
flock -x 9
temp=$(mktemp -d .stage-XXXXXXXX)
trap 'rm -rf -- "$temp"' EXIT
for name in db_password wp_salts.json audit_hmac_key tidb_ca.pem; do
    file=/secret-source/$name
    if [ ! -f "$file" ] || [ -L "$file" ]; then
        echo "Expected a regular source file for $name" >&2
        exit 1
    fi
    case "$(stat -c %a "$file")" in
        400|600) ;;
        *) echo "Set owner-only permissions on $name before starting WordPress" >&2; exit 1 ;;
    esac
    install -m 0440 "$file" "$temp/$name"
done
for name in db_password wp_salts.json audit_hmac_key tidb_ca.pem; do
    mv -fT "$temp/$name" "$name"
done
