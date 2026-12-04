#!/bin/sh
set -eu
umask 077
cd /run/secrets
exec 9<.
flock -x 9
temp=$(mktemp -d /run/secrets/.stage-XXXXXXXX)
trap 'rm -rf -- "$temp"' EXIT
stage_file() {
    file=$1
    name=$2
    if [ ! -f "$file" ] || [ -L "$file" ]; then
        echo "Expected a regular source file for $name" >&2
        exit 1
    fi
    case "$(stat -c %a "$file"):$name" in
        400:*|600:*|444:wp_origin_ca|444:wp_origin_cert) ;;
        *) echo "Unexpected source permissions for $name" >&2; exit 1 ;;
    esac
    install -m 0440 "$file" "$temp/$name"
}
for name in db_password wp_salts.json audit_hmac_key tidb_ca.pem; do
    stage_file "/secret-source/$name" "$name"
done
# Resolve the generation once so a concurrent rotation cannot mix identities.
(
    cd -P /secret-source/origin-tls/current
    stage_file ca.pem wp_origin_ca
    stage_file cert.pem wp_origin_cert
    stage_file key.pem wp_origin_key
)
for file in "$temp"/*; do
    mv -fT "$file" "${file##*/}"
done
