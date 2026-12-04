import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
VALID = ['db', 'tidb', 'TiDB-01.example.com', '3db.example', '0xfeed.example',
         'a' * 63 + '.example', '.'.join(['a' * 63] * 3 + ['b' * 61])]
INVALID = ['', '127.0.0.1', '0x20', '12.0x20', '::1', '123', 'PROXY',
           'database-gateway', '.db', 'db.', 'db..example', '-db', 'bad-.example',
           'db example', 'db\nexample', 'db\n', 'a' * 64 + '.example',
           '.'.join(['a' * 63] * 3 + ['b' * 62])]


class DatabaseHostTests(unittest.TestCase):
    def test_application_and_relay_agree(self):
        php = os.environ.get('PHP_BIN', 'php')
        with tempfile.TemporaryDirectory() as directory:
            # Exercise the relay entrypoint without connecting to a database.
            haproxy = Path(directory) / 'haproxy'
            haproxy.write_text('#!/bin/sh\nexit 0\n')
            haproxy.chmod(0o700)
            for host in VALID + INVALID:
                with self.subTest(host=host):
                    expected = host in VALID
                    relay = subprocess.run(
                        ['sh', 'scripts/database-relay.sh', 'db-relay'], cwd=ROOT,
                        env={**os.environ, 'TIDB_HOST': host, 'TIDB_PORT': '4000',
                             'PATH': directory + os.pathsep + os.environ['PATH']},
                        capture_output=True)
                    self.assertEqual(relay.returncode == 0, expected, relay.stderr)
            # Batch the fixtures so both native PHP and embedded CLI runtimes
            # need only start once. Pass configuration as data, including newlines.
            application = subprocess.run(
                [php, '-r', 'require "config/settings.php"; '
                 'foreach (json_decode($argv[1], true) as $host) '
                 '{ echo deployment_valid_database_host($host) ? "1" : "0"; }',
                 '--', json.dumps(VALID + INVALID)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(application.returncode, 0, application.stderr)
            self.assertEqual(application.stdout.strip(), '1' * len(VALID) + '0' * len(INVALID))
