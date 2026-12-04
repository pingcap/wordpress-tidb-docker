"""Exercise the production Docker logging options with disposable credentials and a local TLS collector."""
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]


def openssl(directory, *args):
    subprocess.run(['openssl', *args], cwd=directory, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True)


def identity(directory, name, usage, host=None):
    openssl(directory, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
            '-keyout', name + '.key', '-out', name + '.csr')
    extensions = 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=' + usage + '\n'
    if host:
        extensions += 'subjectAltName=DNS:' + host + '\n'
    (directory / (name + '.ext')).write_text(extensions)
    openssl(directory, 'x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey',
            'ca.key', '-CAcreateserial', '-days', '1', '-sha256', '-extfile', name + '.ext',
            '-out', name + '.pem')


def main():
    host = 'host.docker.internal' if platform.system() == 'Darwin' else 'localhost'
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='.audit-fixture-') as temp, socket.socket() as listener:
        directory = Path(temp)
        openssl(directory, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=Audit test issuer', '-keyout', 'ca.key', '-out', 'ca.pem')
        identity(directory, 'collector', 'serverAuth', host)
        identity(directory, 'docker-test', 'clientAuth')
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(35)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(directory / 'collector.pem', directory / 'collector.key')
        tls.load_verify_locations(directory / 'ca.pem')
        tls.verify_mode = ssl.CERT_REQUIRED
        env = dict(os.environ, COMPOSE_PROJECT_NAME='audit-fixture', WORDPRESS_SECRET_SOURCE_UID=str(os.getuid()),
                   TIDB_HOST='db.invalid',
                   TIDB_USER='wp', TIDB_DB_NAME='wp', WORDPRESS_TABLE_PREFIX='wp_fixture_',
                   AUDIT_SYSLOG_HOST=host, AUDIT_SYSLOG_PORT=str(listener.getsockname()[1]),
                   AUDIT_SYSLOG_CA=str(directory / 'ca.pem'), AUDIT_SYSLOG_CERT=str(directory / 'docker-test.pem'),
                   AUDIT_SYSLOG_KEY=str(directory / 'docker-test.key'))
        config = subprocess.check_output(['docker', 'compose', '-f', 'docker-compose.yml',
                                          '-f', 'compose.audit.yaml', 'config', '--format', 'json'],
                                         cwd=ROOT, env=env)
        logging = json.loads(config)['services']['wordpress']['logging']
        assert logging['driver'] == 'syslog' and logging['options']['syslog-tls-skip-verify'] == 'false'
        assert 'max-size' not in logging['options']
        image = (ROOT / 'Dockerfile').read_text().splitlines()[0].split()[1]
        # Fetch before starting the collector's bounded accept window.
        if subprocess.run(['docker', 'image', 'inspect', image], capture_output=True).returncode:
            subprocess.run(['docker', 'pull', image], check=True, timeout=180)
        payload = bytearray()
        peer = []
        errors = []

        def collect():
            try:
                conn, _ = listener.accept()
                with conn, tls.wrap_socket(conn, server_side=True) as stream:
                    stream.settimeout(20)
                    peer.extend(stream.getpeercert()['subject'])
                    while len(payload) < 65536:
                        block = stream.recv(4096)
                        if not block:
                            break
                        payload.extend(block)
            except OSError as exc:
                errors.append(str(exc))

        thread = threading.Thread(target=collect, daemon=True)
        thread.start()
        cmd = ['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--user', '33:33',
               '--tmpfs', '/var/lib/wordpress-security:uid=33,gid=33,mode=0700',
               '-v', str(ROOT / 'config') + ':/opt/security:ro', '--log-driver', logging['driver']]
        for name, value in logging['options'].items():
            cmd.extend(['--log-opt', name + '=' + value])
        subprocess.run(cmd + ['--entrypoint', 'php', image, '-r',
                              'require "/opt/security/audit.php"; deployment_audit("role_changed", 42);'],
                       check=True, timeout=45)
        thread.join(25)
        assert not errors, errors
        assert not thread.is_alive() and (('commonName', 'docker-test'),) in peer
        line = next(x for x in bytes(payload).splitlines() if b'"event":"role_changed"' in x)
        record = json.loads(line[line.index(b'{"type"'):])
        assert record['target_id'] == 42 and len(record['request_id']) == 32
        print('Authenticated collector retained the privileged event after the application container was removed.')


if __name__ == '__main__':
    main()
