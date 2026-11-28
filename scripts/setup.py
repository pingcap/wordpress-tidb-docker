#!/usr/bin/env python3
"""Create local configuration and secrets without printing secret material."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

KEYS = ('AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY',
        'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT')


def create(path, text, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as output:
        output.write(text)
    path.chmod(mode)


def origin_tls(secret_dir, rotate=False):
    directory = secret_dir / 'origin-tls'
    if directory.is_symlink():
        raise ValueError('origin-tls must be a private directory')
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    current = directory / 'current'
    if current.exists() or current.is_symlink():
        if (not current.is_symlink() or current.resolve().parent != directory.resolve()
                or not all((current / name).is_file() and not (current / name).is_symlink()
                           for name in ('ca.pem', 'cert.pem', 'key.pem'))):
            raise ValueError('existing origin TLS identity is incomplete')
        if not rotate:
            return
    elif rotate:
        raise ValueError('initialize origin TLS before rotating it')

    version = Path(tempfile.mkdtemp(prefix='identity-', dir=directory))
    pending = directory / ('pending-' + secrets.token_hex(12))
    try:
        config = version / 'openssl.cnf'
        config.write_text(
            '[req]\nprompt=no\ndistinguished_name=subject\n[subject]\nCN=wordpress\n'
            '[issuer]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n'
            'keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'
            '[server]\nsubjectAltName=DNS:wordpress\nbasicConstraints=critical,CA:FALSE\n'
            'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
        def openssl(*args):
            subprocess.run(['openssl', *args], cwd=version, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl('req', '-new', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256',
                '-days', '366', '-config', 'openssl.cnf', '-subj', '/CN=WordPress origin issuer',
                '-extensions', 'issuer', '-keyout', 'issuer.key', '-out', 'ca.pem')
        openssl('req', '-new', '-newkey', 'rsa:3072', '-nodes', '-config', 'openssl.cnf',
                '-keyout', 'key.pem', '-out', 'server.csr')
        openssl('x509', '-req', '-sha256', '-days', '365', '-in', 'server.csr',
                '-CA', 'ca.pem', '-CAkey', 'issuer.key', '-set_serial', hex(secrets.randbits(127) or 1),
                '-extfile', 'openssl.cnf', '-extensions', 'server', '-out', 'cert.pem')
        for name in ('issuer.key', 'server.csr', 'openssl.cnf'):
            (version / name).unlink()
        # Compose mounts these files separately. Only the deployment owner can
        # traverse the enclosing directories on the host.
        for name in ('ca.pem', 'cert.pem', 'key.pem'):
            (version / name).chmod(0o444)
        if rotate:
            pending.symlink_to(version.name)
            os.replace(pending, current)
        else:
            current.symlink_to(version.name)
    except BaseException:
        if not current.is_symlink() or current.resolve() != version.resolve():
            shutil.rmtree(version)
        raise
    finally:
        pending.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--init-origin-tls', action='store_true', help='add the origin identity to an existing deployment')
    group.add_argument('--rotate-origin-tls', action='store_true', help='prepare a new origin identity for coordinated container recreation')
    group.add_argument('--rotate-salts', action='store_true', help='prepare new signing keys; recreate and verify the running service separately')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    secret_dir = root / 'secrets'
    if secret_dir.is_symlink():
        parser.error('secrets must not be a symbolic link')
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    secret_dir.chmod(0o700)
    if args.init_origin_tls or args.rotate_origin_tls:
        if not (root / '.env').is_file():
            parser.error('initialize this deployment first')
        try:
            origin_tls(secret_dir, rotate=args.rotate_origin_tls)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(f'could not prepare the origin TLS identity: {error}')
        print('Origin TLS identity is ready. Recreate WordPress and the proxy together.')
        return
    salts = json.dumps({key: secrets.token_hex(64) for key in KEYS}, indent=2) + '\n'
    salt_file = secret_dir / 'wp_salts.json'
    if args.rotate_salts:
        if not salt_file.is_file() or salt_file.is_symlink():
            parser.error('initialize this deployment before rotating its signing keys')
        temp = secret_dir / ('salts-' + secrets.token_hex(8))
        try:
            create(temp, salts, 0o444)
            os.replace(temp, salt_file)
        finally:
            temp.unlink(missing_ok=True)
        print('New signing key file prepared; running sessions are NOT yet verified revoked. '
              'Recreate WordPress, then run python3 scripts/verify-salts.py.')
        return
    if any(path.exists() for path in (root / '.env', salt_file, secret_dir / 'db_password')):
        parser.error('configuration already exists; refusing to overwrite deployment data')
    try:
        origin_tls(secret_dir)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(f'could not prepare the origin TLS identity: {error}')
    suffix = secrets.token_hex(6)
    create(root / '.env', f'COMPOSE_PROJECT_NAME=wordpress-{suffix}\n'
           'TIDB_HOST=\nTIDB_PORT=4000\nTIDB_USER=\n'
           f'TIDB_DB_NAME=wordpress{suffix}\nWORDPRESS_TABLE_PREFIX=wp_{suffix}_\n', 0o600)
    # Parent directory is owner-only. Files are readable inside non-root containers;
    # Compose file-backed secrets cannot remap uid/gid permissions on Linux.
    create(secret_dir / 'db_password', secrets.token_urlsafe(48) + '\n', 0o444)
    create(salt_file, salts, 0o444)
    print('Created .env and secrets. Configure the dedicated TiDB account as described in README.md.')


if __name__ == '__main__':
    main()
