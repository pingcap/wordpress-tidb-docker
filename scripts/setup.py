#!/usr/bin/env python3
"""Create local configuration and secrets without printing secret material."""
import argparse
import json
import os
from pathlib import Path
import secrets
import re
import ssl

KEYS = ('AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY',
        'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT')


def create(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as output:
        output.write(text)



def configure_database_ca(source, secret_dir):
    if not (secret_dir / 'wp_salts.json').is_file():
        raise ValueError('initialize this deployment before configuring database trust')
    pem = source.read_text(encoding='ascii')
    pattern = r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----'
    certificates = re.findall(pattern, pem)
    if not 1 <= len(certificates) <= 2 or re.sub(pattern, '', pem).strip():
        raise ValueError('provide the current database CA and optionally its replacement as PEM certificates')
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trust.load_verify_locations(cadata=pem)
    if trust.cert_store_stats()['x509_ca'] != len(certificates):
        raise ValueError('every supplied certificate must be a distinct CA certificate')
    # Keep audit pseudonyms stable across signing-key and database-CA rotations.
    key_path = secret_dir / 'audit_hmac_key'
    if (secret_dir / 'tidb_ca.pem').exists() and not key_path.exists():
        raise ValueError('restore the existing deployment audit key before rotating database trust')
    try:
        create(key_path, secrets.token_hex(32) + '\n')
    except FileExistsError:
        if key_path.is_symlink() or not key_path.is_file() or not re.fullmatch(
                rb'[0-9a-f]{64}\n?', key_path.read_bytes()):
            raise ValueError('restore the deployment audit key before configuring database trust')
    temp = secret_dir / ('db-ca-' + secrets.token_hex(8))
    try:
        create(temp, pem)
        os.replace(temp, secret_dir / 'tidb_ca.pem')
    finally:
        temp.unlink(missing_ok=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--database-ca', type=Path, metavar='PEM', help='stage trusted database CA certificates and initialize the independent audit key')
    action.add_argument('--rotate-salts', action='store_true', help='prepare new signing keys; recreate and verify the running service separately')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    secret_dir = root / 'secrets'
    if secret_dir.is_symlink():
        parser.error('secrets must not be a symbolic link')
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    secret_dir.chmod(0o700)
    if args.database_ca is not None:
        try:
            configure_database_ca(args.database_ca, secret_dir)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print('Prepared database trust and the audit key. Run stage-secrets before starting WordPress.')
        return
    salts = json.dumps({key: secrets.token_hex(64) for key in KEYS}, indent=2) + '\n'
    salt_file = secret_dir / 'wp_salts.json'
    if args.rotate_salts:
        if not salt_file.is_file() or salt_file.is_symlink():
            parser.error('initialize this deployment before rotating its signing keys')
        temp = secret_dir / ('salts-' + secrets.token_hex(8))
        try:
            create(temp, salts)
            os.replace(temp, salt_file)
        finally:
            temp.unlink(missing_ok=True)
        print('New signing key file prepared; running sessions are NOT yet verified revoked. '
              'Recreate WordPress, then run python3 scripts/verify-salts.py.')
        return
    if any(path.exists() for path in (root / '.env', salt_file, secret_dir / 'db_password')):
        parser.error('configuration already exists; refusing to overwrite deployment data')
    suffix = secrets.token_hex(6)
    create(root / '.env', f'COMPOSE_PROJECT_NAME=wordpress-{suffix}\n'
           f'WORDPRESS_SECRET_SOURCE_UID={os.getuid()}\n'
           'TIDB_HOST=\nTIDB_PORT=4000\nTIDB_USER=\n'
           f'TIDB_DB_NAME=wordpress{suffix}\nWORDPRESS_TABLE_PREFIX=wp_{suffix}_\n')
    create(secret_dir / 'db_password', secrets.token_urlsafe(48) + '\n')
    create(salt_file, salts)
    print('Created .env and secrets. Configure the dedicated TiDB account as described in README.md.')


if __name__ == '__main__':
    main()
