import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import importlib.util


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'scripts').mkdir()
        shutil.copy(Path(__file__).resolve().parents[1] / 'scripts/setup.py', self.root / 'scripts')

    def tearDown(self):
        self.temp.cleanup()

    def run_setup(self, *args):
        return subprocess.run(['python3', str(self.root / 'scripts/setup.py'), *args],
                              capture_output=True, text=True)

    def test_origin_identity_is_pinned_and_rotates_independently(self):
        import socket
        import ssl
        import threading

        first = self.run_setup()
        self.assertEqual(first.returncode, 0, first.stderr)
        current = self.root / 'secrets/origin-tls/current'
        self.assertTrue(current.is_symlink())
        self.assertEqual((current / 'key.pem').stat().st_mode & 0o777, 0o600)
        self.assertEqual((current / 'ca.pem').stat().st_mode & 0o777, 0o444)
        # Upgrade a generation created by the previous origin TLS setup.
        (current / 'key.pem').chmod(0o444)
        previous = current.resolve()
        cert = current / 'cert.pem'
        original = ssl.PEM_cert_to_DER_cert(cert.read_text())
        salts = (self.root / 'secrets/wp_salts.json').read_bytes()
        self.assertEqual(self.run_setup('--init-origin-tls').returncode, 0)
        self.assertEqual(current.resolve(), previous)
        self.assertEqual((current / 'key.pem').stat().st_mode & 0o777, 0o600)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, current / 'key.pem')
        client = ssl.create_default_context(cafile=str(current / 'ca.pem'))
        self.assertEqual({p.name for p in current.iterdir()}, {'ca.pem', 'cert.pem', 'key.pem'})
        def serve(peer):
            with peer:
                try:
                    with server.wrap_socket(peer, server_side=True):
                        pass
                except ssl.SSLError:
                    pass  # The client rejected this handshake.

        for hostname in ('wordpress', 'localhost'):
            peer, local = socket.socketpair()
            peer.settimeout(3)
            local.settimeout(3)
            thread = threading.Thread(target=serve, args=(peer,))
            thread.start()
            try:
                with local:
                    if hostname == 'wordpress':
                        with client.wrap_socket(local, server_hostname=hostname):
                            pass
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            client.wrap_socket(local, server_hostname=hostname)
            finally:
                thread.join()
        self.assertEqual(self.run_setup('--rotate-origin-tls').returncode, 0)
        self.assertNotEqual(ssl.PEM_cert_to_DER_cert(cert.read_text()), original)
        self.assertEqual((self.root / 'secrets/wp_salts.json').read_bytes(), salts)
        self.assertEqual(previous.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.run_setup('--rotate-salts').returncode, 0)
        self.assertEqual(self.run_setup('--init-origin-tls').returncode, 0)

    def test_setup_keeps_secrets_private_and_is_not_destructive(self):
        first = self.run_setup()
        self.assertEqual(first.returncode, 0, first.stderr)
        password = (self.root / 'secrets/db_password').read_text().strip()
        keys = json.loads((self.root / 'secrets/wp_salts.json').read_text())
        env = (self.root / '.env').read_text()
        self.assertNotIn(password, first.stdout + first.stderr + env)
        self.assertGreaterEqual(len(password), 48)
        self.assertEqual(len(set(keys.values())), 8)
        self.assertTrue(all(len(k) == 128 for k in keys.values()))
        self.assertEqual((self.root / 'secrets').stat().st_mode & 0o777, 0o700)
        for name in ('db_password', 'wp_salts.json'):
            self.assertEqual((self.root / 'secrets' / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / '.env').stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.run_setup().returncode, 0)
        self.assertEqual((self.root / '.env').read_text(), env)
        self.assertEqual((self.root / 'secrets/db_password').read_text().strip(), password)

    def test_rotation_only_changes_signing_keys(self):
        self.assertEqual(self.run_setup().returncode, 0)
        env = (self.root / '.env').read_bytes()
        password = (self.root / 'secrets/db_password').read_bytes()
        salts = (self.root / 'secrets/wp_salts.json').read_bytes()
        result = self.run_setup('--rotate-salts')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / '.env').read_bytes(), env)
        self.assertEqual((self.root / 'secrets/db_password').read_bytes(), password)
        self.assertNotEqual((self.root / 'secrets/wp_salts.json').read_bytes(), salts)
        self.assertEqual((self.root / 'secrets/wp_salts.json').stat().st_mode & 0o777, 0o600)

    def test_ca_rollover_keeps_audit_identity_and_rejects_unrelated_input(self):
        self.assertEqual(self.run_setup().returncode, 0)
        certs = []
        for name in ('current', 'next'):
            key, cert = self.root / (name + '.key'), self.root / (name + '.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-days', '1', '-subj', '/CN=' + name, '-addext', 'basicConstraints=critical,CA:TRUE',
                            '-keyout', str(key), '-out', str(cert)], capture_output=True, check=True)
            certs.append(cert)
        secret_dir = self.root / 'secrets'
        ca = secret_dir / 'tidb_ca.pem'
        key = secret_dir / 'audit_hmac_key'
        self.assertEqual(self.run_setup('--database-ca', certs[0]).returncode, 0)
        self.assertEqual(ca.read_bytes(), certs[0].read_bytes())
        audit = key.read_bytes()
        self.assertRegex(audit, rb'^[0-9a-f]{64}\n$')
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        both = self.root / 'rollover.pem'
        both.write_bytes(certs[0].read_bytes() + certs[1].read_bytes())
        self.assertEqual(self.run_setup('--database-ca', both).returncode, 0)
        self.assertEqual(ca.read_bytes(), both.read_bytes())
        self.assertEqual(self.run_setup('--rotate-salts').returncode, 0)
        self.assertEqual(self.run_setup('--database-ca', certs[1]).returncode, 0)
        self.assertEqual(key.read_bytes(), audit)
        self.assertNotEqual(self.run_setup('--database-ca', self.root / 'next.key').returncode, 0)
        self.assertEqual(ca.read_bytes(), certs[1].read_bytes())
        key.unlink()
        self.assertNotEqual(self.run_setup('--database-ca', certs[0]).returncode, 0)
        self.assertFalse(key.exists())
        self.assertEqual(ca.read_bytes(), certs[1].read_bytes())

    def test_symlink_secret_directory_is_rejected(self):
        (self.root / 'destination').mkdir()
        (self.root / 'secrets').symlink_to(self.root / 'destination')
        self.assertNotEqual(self.run_setup().returncode, 0)
        self.assertEqual(list((self.root / 'destination').iterdir()), [])

    def test_interrupted_rotation_preserves_current_keys_and_cleans_temporary_file(self):
        self.assertEqual(self.run_setup().returncode, 0)
        before = (self.root / 'secrets/wp_salts.json').read_bytes()
        spec = importlib.util.spec_from_file_location('isolated_setup', self.root / 'scripts/setup.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(module.os, 'replace', side_effect=OSError('fixture failure')):
            with patch('sys.argv', ['setup.py', '--rotate-salts']):
                with self.assertRaises(OSError):
                    module.main()
        self.assertEqual((self.root / 'secrets/wp_salts.json').read_bytes(), before)
        self.assertEqual(list((self.root / 'secrets').glob('salts-*')), [])


if __name__ == '__main__':
    unittest.main()
