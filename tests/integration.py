#!/usr/bin/env python3
"""Exercise the real images with disposable TLS MySQL and TiDB fixtures."""
import base64
import json
import http.cookiejar
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

SOURCE = Path(__file__).resolve().parents[1]
MYSQL = 'mysql:8.4@sha256:a0225d1ea6631c8bc2385dc4c2faba17bbf1834ecf369e1659a9a382bd8d5dd7'
TIDB = 'pingcap/tidb:v8.5.4@sha256:e986dadd59937fbfcbdfe7fd084421cc65988da8b795f75194b05a0292635ead'


def run(args, cwd=None, check=True, input=None):
    result = subprocess.run(args, cwd=cwd, input=input, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f'{args[0]} failed:\n{result.stdout[-4000:]}\n{result.stderr[-4000:]}')
    return result


def main():
    # Refuse to displace any existing service on the example's loopback port.
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 8443))
    with tempfile.TemporaryDirectory(prefix='wordpress-security-') as directory:
        # copytree copies the checkout's mode too. Keep the private parent intact.
        root = Path(directory) / 'checkout'
        shutil.copytree(SOURCE, root,
                        ignore=shutil.ignore_patterns('.git', '.env', 'secrets', '__pycache__'))
        run(['python3', 'scripts/setup.py'], cwd=root)
        project = 'wpsecurity' + secrets.token_hex(5)
        password = (root / 'secrets/db_password').read_text().strip()
        root_password = secrets.token_urlsafe(48)
        (root / '.env').write_text(f'COMPOSE_PROJECT_NAME={project}\nWORDPRESS_SECRET_SOURCE_UID={os.getuid()}\n'
                                  'TIDB_HOST=db\nTIDB_PORT=3306\n'
                                  'TIDB_USER=wpfixture\nTIDB_DB_NAME=wordpresstest\nWORDPRESS_TABLE_PREFIX=wptest_\n')
        fixture = root / 'test-fixtures'
        fixture.mkdir()
        token = 'SENSITIVELOGMARKER' + secrets.token_hex(12)
        (fixture / 'empty-audit.php').write_text('')
        (fixture / 'egress-canary.php').write_text('<?php echo "controlled-egress-canary";')
        shutil.copy(SOURCE / 'tests/security-state.php', fixture / 'security-state.php')
        (fixture / 'security-probe.php').write_text(
            '<?php require "/opt/wordpress/wp-load.php"; '
            'if (get_current_user_id() !== 1) { http_response_code(403); exit; } '
            'switch ($_GET["case"] ?? "") { '
            'case "client-bucket": $context=deployment_login_context(""); '
            'echo substr($context["source_tag"],0,2); exit; '
            'case "query": $wpdb->query("SELECT * FROM nonexistent_' + token + '"); break; '
            'case "connect": $before = getenv("TIDB_USER"); putenv("TIDB_USER=fixture.root"); '
            '$wpdb->db_connect(false); putenv("TIDB_USER=" . $before); break; '
            'case "roles": add_role("fixture_role", "Fixture role", ["read" => true]); '
            'get_role("fixture_role")->add_cap("edit_posts"); remove_role("fixture_role"); break; '
            'default: http_response_code(400); exit; } echo "fixture-ok";')
        (fixture / 'root-password').write_text(root_password)
        (fixture / 'init.sql').write_text(
            'CREATE DATABASE wordpresstest;\n'
            f"CREATE USER 'wpfixture'@'%' IDENTIFIED BY '{password}' REQUIRE SSL;\n"
            "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES "
            "ON wordpresstest.* TO 'wpfixture'@'%';\n")
        for ca in ['ca', 'untrusted']:
            run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '1',
                 '-keyout', f'{ca}.key', '-out', f'{ca}.crt', '-subj', f'/CN=Disposable {ca}'], cwd=fixture)
        run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key',
             '-out', 'server.csr', '-subj', '/CN=db'], cwd=fixture)
        (fixture / 'extensions').write_text('subjectAltName=DNS:db,DNS:tidb\nextendedKeyUsage=serverAuth\n')
        (fixture / 'tidb.toml').write_text('[security]\nssl-ca="/tls/ca.crt"\n'
                                         'ssl-cert="/tls/server.crt"\nssl-key="/tls/server.key"\n')
        run(['openssl', 'x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
             '-CAcreateserial', '-out', 'server.crt', '-days', '1', '-sha256', '-extfile', 'extensions'], cwd=fixture)
        run(['python3', 'scripts/setup.py', '--database-ca', str(fixture / 'ca.crt')], cwd=root)
        for name in ['server.key', 'server.crt', 'ca.crt', 'untrusted.crt', 'root-password']:
            (fixture / name).chmod(0o444)
        with (root / 'Dockerfile').open('a') as output:
            output.write('\nFROM wordpress AS wordpress-test\nUSER 0\n'
                         'COPY test-fixtures/ca.crt /usr/local/share/ca-certificates/fixture.crt\n'
                         'COPY test-fixtures/security-probe.php /opt/wordpress/security-probe.php\n'
                         'COPY test-fixtures/security-state.php /opt/security-state-test.php\n'
                         'COPY test-fixtures/egress-canary.php /opt/egress-canary.php\n'
                         'RUN update-ca-certificates\nUSER 33:33\n')
        with (root / '.dockerignore').open('a') as output:
            output.write('\n!test-fixtures/\n!test-fixtures/ca.crt\n!test-fixtures/security-probe.php\n!test-fixtures/security-state.php\n!test-fixtures/egress-canary.php\n')
        override = {
            'services': {
                'wordpress': {'build': {'target': 'wordpress-test'}},
                'db-relay': {'networks': {'backend': {'aliases': ['wrongdb']}}},
                'egress-canary': {
                    'build': {'context': '.', 'target': 'wordpress-test'},
                    'entrypoint': ['php', '-S', '0.0.0.0:8090', '/opt/egress-canary.php'],
                    'user': '33:33', 'read_only': True, 'cap_drop': ['ALL'],
                    'security_opt': ['no-new-privileges:true'],
                    'networks': ['database_egress'],
                },
                'db': {
                    'image': MYSQL,
                    'environment': {'MYSQL_ROOT_PASSWORD_FILE': '/run/secrets/root-password'},
                    'command': ['--ssl-ca=/tls/ca.crt', '--ssl-cert=/tls/server.crt',
                                '--ssl-key=/tls/server.key', '--require-secure-transport=ON'],
                    'volumes': ['./test-fixtures/server.key:/tls/server.key:ro',
                                './test-fixtures/server.crt:/tls/server.crt:ro',
                                './test-fixtures/ca.crt:/tls/ca.crt:ro',
                                './test-fixtures/root-password:/run/secrets/root-password:ro',
                                './test-fixtures/init.sql:/docker-entrypoint-initdb.d/init.sql:ro'],
                    'networks': ['database_egress'],
                },
                'tidb': {
                    'image': TIDB,
                    'command': ['--store=unistore', '--path=/tmp/tidb', '--host=0.0.0.0',
                                '--config=/tls/tidb.toml', '-L=error'],
                    'volumes': ['./test-fixtures/server.key:/tls/server.key:ro',
                                './test-fixtures/server.crt:/tls/server.crt:ro',
                                './test-fixtures/ca.crt:/tls/ca.crt:ro',
                                './test-fixtures/tidb.toml:/tls/tidb.toml:ro'],
                    'networks': ['database_egress'],
                },
            }
        }
        (root / 'test-compose.json').write_text(json.dumps(override))
        compose = ['docker', 'compose', '-f', 'docker-compose.yml', '-f', 'test-compose.json']

        def dc(*args, **kwargs):
            return run(compose + list(args), cwd=root, **kwargs)

        def dbsql(sql):
            return dc('exec', '-T', 'db', 'sh', '-c',
                      'MYSQL_PWD="$(cat /run/secrets/root-password)" exec mysql -uroot', input=sql)

        connection = ('require "/opt/security/settings.php"; require "/opt/security/db-connection.php"; '
                      'try { deployment_database(deployment_settings()); echo "verified\n"; } '
                      'catch (Throwable $e) { fwrite(STDERR, $e->getMessage() . "\n"); exit(1); }')

        def connect(*options, expect=True):
            result = dc('exec', '-T', *options, 'wordpress', 'php', '-r', connection, check=False)
            if (result.returncode == 0) != expect:
                raise AssertionError('Unexpected database connection outcome: ' + result.stdout + result.stderr)

        try:
            print('Building pinned application and proxy images...', flush=True)
            dc('build')
            dc('up', '-d')
            for attempt in range(90):
                result = dc('exec', '-T', 'wordpress', 'php', '-r', connection, check=False)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise AssertionError('Fixture did not become available: ' + result.stderr)
            print('Verified TLS database connection succeeds.', flush=True)
            for name in ('db_password', 'wp_salts.json', 'audit_hmac_key', 'tidb_ca.pem',
                         'wp_origin_ca', 'wp_origin_cert', 'wp_origin_key'):
                mode = dc('exec', '-T', 'wordpress', 'stat', '-c', '%a:%g', f'/run/secrets/{name}')
                assert mode.stdout.strip() == '440:33'
            state_tests = dc('exec', '-T', 'wordpress', 'php', '/opt/security-state-test.php')
            assert 'concurrency passed' in state_tests.stdout
            print(state_tests.stdout.strip(), flush=True)
            # The canary and real databases sit outside the app's isolated
            # network. A positive control prevents mistaking a dead target for
            # a successful network restriction.
            positive = dc('exec', '-T', 'database-gateway', 'wget', '-qO-', 'http://egress-canary:8090/')
            assert positive.stdout == 'controlled-egress-canary', 'External canary unavailable'
            outside_ids = dc('ps', '-q', 'egress-canary', 'db').stdout.split()
            outside = json.loads(run(['docker', 'inspect'] + outside_ids).stdout)
            outside_ips = [network['IPAddress'] for item in outside
                           for network in item['NetworkSettings']['Networks'].values()]
            targets = [[address, port] for address in outside_ips for port in [8090, 3306]]
            targets += [['1.1.1.1', 443], ['169.254.169.254', 80], ['[2606:4700:4700::1111]', 443]]
            dc('exec', '-T', 'wordpress', 'php', '-r',
               '$targets=json_decode(stream_get_contents(STDIN), true); '
               'foreach ($targets as [$host,$port]) { '
               '$c=@stream_socket_client("tcp://".$host.":".$port,$e,$s,1); '
               'if ($c) { fclose($c); exit(1); } } '
               'foreach (["example.com","egress-canary","database-gateway"] as $name) '
               '{ if (gethostbyname($name)!==$name) exit(1); } '
               '$routes=file("/proc/net/route"); foreach (array_slice($routes,1) as $line) '
               '{ $parts=preg_split("/\\s+/", trim($line)); if ($parts[1]==="00000000") exit(1); }',
               input=json.dumps(targets))
            for network_name in ['backend', 'database_transit']:
                network = json.loads(run(['docker', 'network', 'inspect', project + '_' + network_name]).stdout)[0]
                assert network['Internal'] and not network['EnableIPv6']
                assert all(not entry.get('Gateway') for entry in network['IPAM']['Config']), 'Host gateway still exposed'
                assert network['Options']['com.docker.network.bridge.gateway_mode_ipv4'] == 'isolated'
            print('Fixed-target database relay works; direct external/DNS/IPv6/metadata paths are blocked.', flush=True)

            # Re-resolve a recreated gateway without recreating WordPress or
            # changing its TLS identity.
            dc('up', '-d', '--no-deps', '--force-recreate', 'database-gateway')
            for attempt in range(30):
                if dc('exec', '-T', 'wordpress', 'php', '-r', connection, check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError('Fixed relay did not recover after gateway recreation')
            connect('-e', 'TIDB_HOST=wrongdb', expect=False)
            result = dc('run', '--rm', '--no-deps', '--volume',
                        str(fixture / 'untrusted.crt') + ':/run/secrets/tidb_ca.pem:ro',
                        '--entrypoint', 'php', 'wordpress', '-r', connection, check=False)
            assert result.returncode != 0, 'Database certificate signed only by the system trust store was accepted'
            connect('-e', 'TIDB_USER=fixture.root', expect=False)
            connect('-e', 'TIDB_DB_NAME=test', expect=False)
            connect('-e', 'WORDPRESS_TABLE_PREFIX=wp_', expect=False)
            connect('-e', 'WORDPRESS_TABLE_PREFIX=WP_', expect=False)
            connect('-e', 'WORDPRESS_TABLE_PREFIX=Wp_', expect=False)
            for bad_host in ['127.0.0.1', 'proxy', 'database-gateway']:
                connect('-e', 'TIDB_HOST=' + bad_host, expect=False)
            dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/security/db-connection.php"; '
               '$account = "`wpfixture`@`%`"; '
               '$usage = "GRANT USAGE ON *.* TO $account"; '
               '$schema = "GRANT SELECT, INSERT ON `wordpresstest`.* TO $account"; '
               'deployment_verify_grants([$usage, $schema], "wordpresstest"); '
               'foreach ([[], [$schema . " WITH GRANT OPTION"], '
               '["GRANT ALL PRIVILEGES ON wordpresstest.* TO $account"]] as $rows) { '
               'try { deployment_verify_grants($rows, "wordpresstest"); exit(1); } '
               'catch (RuntimeException $e) {} }')
            missing_audit = dc('run', '--rm', '--no-deps', '--volume',
                str(fixture / 'empty-audit.php') + ':/opt/wordpress/wp-content/mu-plugins/security-audit.php:ro',
                'wordpress', 'true', check=False)
            assert missing_audit.returncode != 0, 'Missing audit plugin allowed startup'
            dbsql("GRANT SELECT ON *.* TO 'wpfixture'@'%';\n")
            connect(expect=False)
            dbsql("REVOKE SELECT ON *.* FROM 'wpfixture'@'%';\n")
            connect()
            print('Wrong hostname, untrusted CA, root/shared settings and global grants rejected.', flush=True)

            admin_password = secrets.token_urlsafe(32)
            install = ('define("WP_INSTALLING", true); require "/opt/wordpress/wp-load.php"; '
                       'require "/opt/wordpress/wp-admin/includes/upgrade.php"; '
                       '$_SERVER["HTTP_HOST"] = "localhost:8443"; $_SERVER["HTTPS"] = "on"; '
                       f'wp_install("Test site", "fixtureadmin", "admin@example.invalid", false, "", "{admin_password}"); '
                       'update_option("home", "https://localhost:8443"); '
                       'update_option("siteurl", "https://localhost:8443");')
            installation = dc('exec', '-T', 'wordpress', 'php', '-r', install)

            tidb_client = ('exec', '-T', 'db', 'mysql', '--host=tidb', '--port=4000',
                           '--ssl-mode=VERIFY_IDENTITY', '--ssl-ca=/tls/ca.crt', '-uroot')
            for attempt in range(60):
                result = dc(*tidb_client, input='SELECT 1;\n', check=False)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise AssertionError('TiDB fixture did not become available: ' + result.stderr)
            dc(*tidb_client, input=(fixture / 'init.sql').read_text())
            # Reconfigure the actual fixed destination, not a bypass test
            # network. Subsequent web/media/login tests run on real TLS TiDB.
            env = (root / '.env').read_text().replace('TIDB_HOST=db\n', 'TIDB_HOST=tidb\n').replace('TIDB_PORT=3306\n', 'TIDB_PORT=4000\n')
            (root / '.env').write_text(env)
            dc('up', '-d', '--wait', '--wait-timeout', '90', '--no-deps', '--force-recreate',
               'database-gateway', 'db-relay', 'wordpress')
            for attempt in range(30):
                if dc('exec', '-T', 'wordpress', 'php', '-r', connection, check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError('Fixed relay could not connect to the reconfigured TiDB endpoint')
            connect()
            dc(*tidb_client, input="GRANT SELECT ON *.* TO 'wpfixture'@'%';\n")
            connect(expect=False)
            dc(*tidb_client, input="REVOKE SELECT ON *.* FROM 'wpfixture'@'%';\n")
            connect()
            installation = dc('exec', '-T', 'wordpress', 'php', '-r', install)
            print('TiDB verified TLS, schema-scoped grants and WordPress installation passed.', flush=True)
            dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; '
               'if (!$wpdb->db_connect(false) || !is_blog_installed() || !class_exists("FIX_WP_SLOW_QUERY")) exit(1);')
            dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; wp_set_current_user(1); '
               'if (!current_user_can("manage_options") || current_user_can("install_plugins") '
               '|| current_user_can("edit_plugins") || current_user_can("edit_themes")) exit(1);')
            dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; wp_set_current_user(1); '
               'wp_insert_post(["post_title"=>"Fixture post", "post_name"=>"fixture-post", '
               '"post_content"=>"fixture-permalink-ok", "post_status"=>"publish"]); '
               'update_option("permalink_structure", "/%postname%/"); flush_rewrite_rules(false);')
            for attempt in range(30):
                result = dc('cp', 'proxy:/data/caddy/pki/authorities/local/root.crt', str(fixture / 'local-ca.crt'), check=False)
                if result.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError('Proxy certificate unavailable: ' + result.stderr)
            context = ssl.create_default_context(cafile=str(fixture / 'local-ca.crt'))
            cookies = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                       urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(cookies))

            with opener.open('https://localhost:8443/healthz', timeout=10) as edge:
                assert "object-src 'none'" in edge.headers['Content-Security-Policy']
                assert 'Strict-Transport-Security' not in edge.headers
            dc('exec', '-T', 'proxy', 'curl', '--fail', '--silent', '--cacert',
               '/run/secrets/wp_origin_ca', 'https://wordpress:8080/wp-login.php')
            dc('exec', '-T', 'proxy', 'sh', '-ec', 'test ! -e /run/secrets/wp_origin_key')
            wrong_trust = dc('exec', '-T', 'proxy', 'curl', '--fail', '--silent', '--cacert',
                             '/data/caddy/pki/authorities/local/root.crt',
                             'https://wordpress:8080/wp-login.php', check=False)
            assert wrong_trust.returncode == 60, 'origin TLS must require the pinned identity'

            def request(path, headers=None):
                try:
                    response = opener.open(urllib.request.Request('https://localhost:8443' + path, headers=headers or {}), timeout=10)
                except urllib.error.HTTPError as error:
                    response = error
                return response.status, response.read()

            status, body = request('/wp-login.php')
            assert status == 200 and b'user_login' in body, 'WordPress login unavailable'
            for path in ['/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users/1']:
                status, body = request(path)
                assert status == 401 and json.loads(body)['code'] == 'rest_user_directory_requires_login'
            with opener.open('https://localhost:8443/wp-json/wp/v2/posts', timeout=10) as response:
                assert response.status == 200 and isinstance(json.load(response), list)
                assert response.headers['Permissions-Policy'] == 'camera=(), microphone=(), geolocation=()'
                assert response.headers['Cross-Origin-Opener-Policy'] == 'same-origin-allow-popups'
            login_data = urllib.parse.urlencode({'log': 'fixtureadmin', 'pwd': admin_password,
                         'wp-submit': 'Log In', 'testcookie': '1'}).encode()
            with opener.open('https://localhost:8443/wp-login.php', data=login_data, timeout=10) as response:
                assert response.status == 200
            auth_cookies = [cookie for cookie in cookies if cookie.name.startswith('wordpress_logged_in_')]
            assert auth_cookies and all(cookie.secure and cookie.has_nonstandard_attr('HttpOnly')
                                        for cookie in auth_cookies), 'Missing protected login cookie'
            assert b'fixture-permalink-ok' in request('/fixture-post/')[1], 'Permalink regressed'
            status, nonce = request('/wp-admin/admin-ajax.php?action=rest-nonce')
            assert status == 200
            status, body = request('/wp-json/wp/v2/users/me', {'X-WP-Nonce': nonce.decode().strip()})
            assert status == 200 and json.loads(body)['id'] == 1
            for case in ['query', 'connect', 'roles']:
                assert request('/security-probe.php?case=' + case) == (200, b'fixture-ok')
            # Another backend peer cannot impersonate the proxy using headers.
            direct = dc('exec', '-T', 'wordpress', 'php', '-r',
                '$c=stream_context_create(["ssl"=>["cafile"=>"/run/secrets/wp_origin_ca",'
                '"peer_name"=>"wordpress","verify_peer"=>true,"verify_peer_name"=>true],'
                '"http"=>["ignore_errors"=>true, "header"=>'
                '"X-Forwarded-Proto: https\\r\\nX-Deployment-Client-IP: 192.0.2.1\\r\\n" . '
                '"X-Forwarded-For: " . gethostbyname("proxy") . "\\r\\n"]]); '
                '@file_get_contents("https://127.0.0.1:8080/wp-login.php", false, $c); '
                'if (!str_contains($http_response_header[0] ?? "", "403")) exit(1);')
            for path in ['/xmlrpc.php', '/wp-cron.php', '/wp-config.php', '/healthz.txt', '/wp-content/debug.log']:
                assert request(path)[0] == 403, 'Protected endpoint accessible: ' + path
            for service, expected_user in [('wordpress', '33'), ('proxy', '1000'), ('db-relay', '99'), ('database-gateway', '99')]:
                assert dc('exec', '-T', service, 'id', '-u').stdout.strip() == expected_user
            assert dc('exec', '-T', 'wordpress', 'touch', '/opt/wordpress/wp-content/mu-plugins/evil.php', check=False).returncode != 0
            dc('exec', '-T', 'wordpress', 'sh', '-c',
               'printf "%s" "<?php echo 123456;" > /opt/wordpress/wp-content/uploads/probe.php')
            assert request('/wp-content/uploads/probe.php')[0] == 403, 'Uploaded PHP executable'
            dc('exec', '-T', 'wordpress', 'sh', '-c',
               'printf "fixture-media-ok" > /opt/wordpress/wp-content/uploads/media.txt; '
               'ln -s /run/secrets/db_password /opt/wordpress/wp-content/uploads/linked.txt; '
               'ln -s /run/secrets /opt/wordpress/wp-content/uploads/linked-dir')
            assert request('/wp-content/uploads/media.txt') == (200, b'fixture-media-ok')
            assert request('/wp-content/uploads/linked.txt')[0] == 403, 'Upload file symlink served'
            assert request('/wp-content/uploads/linked-dir/db_password')[0] == 403, 'Upload directory symlink served'
            request('/wp-login.php?key=' + token, {'Cookie': 'secret=' + token, 'User-Agent': token})
            cookies.clear()
            request('/wp-login.php')
            invalid_login = urllib.parse.urlencode({'log': token, 'pwd': token, 'testcookie': '1'}).encode()
            with opener.open('https://localhost:8443/wp-login.php', data=invalid_login, timeout=10) as response:
                assert response.status == 200
            with opener.open(urllib.request.Request('https://localhost:8443/wp-login.php',
                    data=invalid_login, headers={'X-Deployment-Client-IP': '192.0.2.123',
                                                'X-Forwarded-For': '198.51.100.10'}), timeout=10) as response:
                assert response.status == 200
            failed_query = dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; $wpdb->query("SELECT * FROM nonexistent_' + token + '");')
            # Docker exec has its own stdout/stderr; it is not the container's
            # main process log stream. Inspect both paths for CLI and web events.
            web_logs = dc('logs', '--no-color').stdout
            logs = web_logs + installation.stderr + failed_query.stderr
            assert token not in logs and password not in logs and admin_password not in logs, 'Sensitive data appeared in logs'
            assert 'admin_bootstrap' in installation.stderr, 'Missing bootstrap audit event'
            assert 'login_success' in web_logs and 'login_failure' in web_logs, 'Missing web login audit events'
            events = []
            for line in web_logs.splitlines():
                start = line.find('{"type":"wordpress_security"')
                if start >= 0:
                    events.append(json.loads(line[start:]))
            names = {event['event'] for event in events}
            assert {'database_query_failed', 'database_connection_validation_failed', 'role_definitions_changed'} <= names
            failures = [event for event in events if event['event'] == 'login_failure'][-2:]
            assert len(failures) == 2 and failures[0]['request_id'] != failures[1]['request_id']
            assert failures[0]['account_tag'] == failures[1]['account_tag']
            assert failures[0]['source_tag'] == failures[1]['source_tag'], 'Client spoofed audit source'
            assert all(len(event['account_tag']) == 32 and len(event['source_tag']) == 32 for event in failures)
            account_audit = dc('exec', '-T', 'wordpress', 'php', '-r', """
                $_SERVER['HTTPS'] = 'on';
                require '/opt/wordpress/wp-load.php';
                wp_set_current_user(1);
                $id = wp_insert_user(['user_login' => 'auditfixture', 'user_pass' => wp_generate_password()]);
                if (is_wp_error($id)) exit(1);
                wp_update_user(['ID' => $id, 'user_email' => 'account-audit@example.invalid']);
                wp_set_password(wp_generate_password(), $id);
                $user = get_userdata($id);
                $user->add_cap('edit_posts');
                $result = WP_Application_Passwords::create_new_application_password($id, ['name' => 'audit fixture']);
                if (is_wp_error($result)) exit(1);
                add_filter('application_password_is_api_request', '__return_true');
                $authenticated = wp_authenticate_application_password(null, $user->user_login, $result[0]);
                if (!($authenticated instanceof WP_User) || $authenticated->ID !== $id) exit(1);
                WP_Application_Passwords::delete_application_password($id, $result[1]['uuid']);
                echo $id;
            """)
            fixture_user_id = int(account_audit.stdout.strip())
            account_events = [json.loads(line) for line in account_audit.stderr.splitlines()
                              if line.startswith('{"type":"wordpress_security"')]
            names_for_user = {event['event'] for event in account_events
                              if event['target_id'] == fixture_user_id}
            assert {'email_changed', 'password_set', 'user_capabilities_changed', 'application_password_created',
                    'application_password_login', 'application_password_revoked'} <= names_for_user
            assert 'account-audit@example.invalid' not in account_audit.stderr
            # Make normal, cookie-free authenticated REST reads with a disposable credential.
            create_app_password = dc('exec', '-T', 'wordpress', 'php', '-r', """
                $_SERVER['HTTPS'] = 'on';
                require '/opt/wordpress/wp-load.php';
                $id = get_user_by('login', 'auditfixture')->ID;
                $app = WP_Application_Passwords::create_new_application_password($id, ['name' => 'REST fixture']);
                if (is_wp_error($app)) exit(1);
                echo $app[0];
            """)
            basic = base64.b64encode(('auditfixture:' + create_app_password.stdout.strip()).encode()).decode()
            rest = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
            me = urllib.request.Request('https://localhost:8443/?rest_route=/wp/v2/users/me',
                                        headers={'Authorization': 'Basic ' + basic})
            for _ in range(8):
                with rest.open(me, timeout=10) as response:
                    assert response.status == 200 and json.load(response)['id'] == fixture_user_id
            def fixture_bucket(flow):
                status, body = request('/security-probe.php?case=client-bucket')
                suffix = body.decode()
                assert status == 200 and len(suffix) == 2 and all(c in '0123456789abcdef' for c in suffix)
                return f'/var/lib/wordpress-security/{flow}-{suffix}.json'

            # At this point the browser is logged out. Its two recorded login attempts
            # and this REST client reach the proxy from the same fixture address.
            application_bucket = '/var/lib/wordpress-security/application-' + failures[0]['source_tag'][:2] + '.json'
            ledger = dc('exec', '-T', 'wordpress', 'cat', application_bucket)
            state = json.loads(ledger.stdout)
            assert state['total'] == 0 and not state['accounts'] and not state['sources']
            assert state['window'] > 0, 'Core authentication did not enter the API admission hook'

            role_audit = dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; wp_set_current_user(1); '
               '$name=$wpdb->get_blog_prefix()."user_roles"; $roles=get_option($name); '
               'delete_option($name); add_option($name, $roles);')
            assert 'role_definitions_deleted' in role_audit.stderr and 'role_definitions_created' in role_audit.stderr
            assert '"actor_id":1' in role_audit.stderr
            config = json.loads(dc('config', '--format', 'json').stdout)
            assert not config['services']['wordpress'].get('ports')
            assert set(config['services']['wordpress']['networks']) == {'backend'}
            for relay in ['db-relay', 'database-gateway']:
                assert not config['services'][relay].get('ports')
                assert not config['services'][relay].get('secrets')
                assert not config['services'][relay].get('volumes')
            ports = config['services']['proxy']['ports']
            assert len(ports) == 1 and ports[0]['host_ip'] == '127.0.0.1'
            assert password not in json.dumps(config), 'Password included in rendered Compose config'
            # File replacement must not be confused with a live secret remount.
            request('/wp-login.php')
            with opener.open('https://localhost:8443/wp-login.php', data=login_data, timeout=10):
                pass
            assert b'wp-admin-bar-logout' in request('/wp-admin/')[1], 'Fixture login failed before rotation'
            dc('up', '--no-recreate', '--no-deps', '--wait', '--wait-timeout', '90', 'wordpress')
            run(['python3', 'scripts/verify-salts.py'], cwd=root)
            salt_path = root / 'secrets/wp_salts.json'
            before_rotation = hashlib.sha256(salt_path.read_bytes()).hexdigest()
            run(['python3', 'scripts/setup.py', '--rotate-salts'], cwd=root)
            prepared = hashlib.sha256(salt_path.read_bytes()).hexdigest()
            assert prepared != before_rotation
            assert run(['python3', 'scripts/verify-salts.py'], cwd=root, check=False).returncode != 0, 'Stale live salts reported verified'
            dc('run', '--rm', '--no-deps', 'stage-secrets')
            dc('up', '-d', '--no-deps', '--force-recreate', 'wordpress')
            for attempt in range(45):
                verification = run(['python3', 'scripts/verify-salts.py'], cwd=root, check=False)
                if verification.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise AssertionError('Rotated live mount never verified')
            assert b'id="user_login"' in request('/wp-admin/')[1], 'Old session survived signing-key rotation'
            request('/wp-login.php')
            with opener.open('https://localhost:8443/wp-login.php', data=login_data, timeout=10):
                pass
            assert b'wp-admin-bar-logout' in request('/wp-admin/')[1], 'New login failed after rotation'

            def private_php(code):
                return dc('exec', '-T', 'wordpress', 'php', '-r', code).stdout

            login_bucket = fixture_bucket('login')
            php_login_bucket = json.dumps(login_bucket)
            private_php(f'file_put_contents({php_login_bucket}, "");')
            audit_before = private_php('echo hash_file("sha256", "/var/lib/wordpress-security/privileged.jsonl");')

            def login_attempt(name='fixture-rate-account', spoof='192.0.2.123', supplied_password=token):
                # Each request has an independent cookie jar/connection. The
                # supplied source headers must not select a different budget.
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                            urllib.request.HTTPSHandler(context=context))
                data = urllib.parse.urlencode({'log': name, 'pwd': supplied_password, 'testcookie': '1'}).encode()
                req = urllib.request.Request('https://localhost:8443/wp-login.php', data=data,
                    headers={'X-Deployment-Client-IP': spoof, 'X-Forwarded-For': spoof})
                try:
                    response = client.open(req, timeout=10)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    return response.status, dict(response.headers), response.read()

            with ThreadPoolExecutor(max_workers=12) as pool:
                attempts = list(pool.map(lambda i: login_attempt(spoof=f'192.0.2.{i+1}'), range(12)))
            assert sum(status == 200 for status, _, _ in attempts) == 5, 'Shared HTTP account limit not atomic'
            assert sum(status == 429 for status, _, _ in attempts) == 7, 'Concurrent attempts escaped throttling'
            for status, headers, body in attempts:
                if status == 429:
                    assert 1 <= int(headers['Retry-After']) <= 60
                    assert 'no-store' in headers['Cache-Control']
                    assert token.encode() not in body
            for alias in ['FIXTURE-RATE-ACCOUNT', '<b>fixture-rate-account</b>']:
                assert login_attempt(alias)[0] == 429, 'Normalized identifier bypassed its budget'
            assert login_attempt('x' * 257)[0] == 400, 'Oversized identifier accepted'
            for i in range(15):
                assert login_attempt(f'fixture-other-account-{i}')[0] == 200
            assert login_attempt('fixtureadmin', supplied_password=admin_password)[0] == 429, 'Correct password bypassed source admission'
            assert private_php('echo hash_file("sha256", "/var/lib/wordpress-security/privileged.jsonl");') == audit_before, 'Anonymous noise altered privileged audit retention'
            # Finish a normal reset through core's cookie and form, from the same fixture client.
            reset_key = dc('exec', '-T', 'wordpress', 'php', '-r',
                           'require "/opt/wordpress/wp-load.php"; '
                           '$key=get_password_reset_key(get_user_by("login","auditfixture")); '
                           'if (is_wp_error($key)) exit(1); echo $key;').stdout.strip()
            reset_url = 'https://localhost:8443/wp-login.php?action=rp'
            with opener.open(reset_url + '&' + urllib.parse.urlencode(
                    {'login': 'auditfixture', 'key': reset_key}), timeout=10) as response:
                assert response.status == 200
            new_password = secrets.token_urlsafe(32)
            reset_data = urllib.parse.urlencode(
                {'rp_key': reset_key, 'pass1': new_password, 'pass2': new_password}).encode()
            with opener.open(reset_url, data=reset_data, timeout=10) as response:
                assert response.status == 200
            dc('exec', '-T', 'wordpress', 'php', '-r',
               'require "/opt/wordpress/wp-load.php"; $u=get_user_by("login","auditfixture"); '
               'exit(wp_check_password(stream_get_contents(STDIN),$u->user_pass,$u->ID) ? 0 : 1);',
               input=new_password)
            audit_before = private_php('echo hash_file("sha256", "/var/lib/wordpress-security/privileged.jsonl");')

            state_before = private_php(f'echo file_get_contents({php_login_bucket});')
            dc('up', '-d', '--no-deps', '--force-recreate', 'wordpress')
            for attempt in range(45):
                if dc('exec', '-T', 'wordpress', 'php', '/opt/security/healthcheck.php', check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError('WordPress unavailable after security-state persistence check')
            assert private_php(f'echo file_get_contents({php_login_bucket});') == state_before, 'Recreate reset login budgets'
            assert private_php('echo hash_file("sha256", "/var/lib/wordpress-security/privileged.jsonl");') == audit_before, 'Recreate lost retained audit'

            private_php(f'file_put_contents({php_login_bucket}, "{{broken");')
            unavailable = login_attempt('fixtureadmin', supplied_password=admin_password)
            assert unavailable[0] == 503 and b'Login is temporarily unavailable' in unavailable[2], 'Broken state did not refuse authentication'
            assert token.encode() not in unavailable[2] and password.encode() not in unavailable[2]
            # Only this disposable test's state is aged; production has no clock
            # override or reset endpoint. Verify real HTTP recovery after expiry.
            saved_state = json.loads(state_before)
            saved_state['window'] = int(time.time()) - 61
            dc('exec', '-T', 'wordpress', 'php', '-r',
               f'file_put_contents({php_login_bucket}, stream_get_contents(STDIN));',
               input=json.dumps(saved_state, separators=(',', ':')))
            cookies.clear()
            request('/wp-login.php')
            with opener.open('https://localhost:8443/wp-login.php', data=login_data, timeout=10):
                pass
            assert b'wp-admin-bar-logout' in request('/wp-admin/')[1], 'Login did not recover after expiry'
            protected = private_php('echo file_get_contents("/var/lib/wordpress-security/privileged.jsonl");')
            assert 'role_definitions_changed' in protected and 'login_success' in protected
            assert 'login_failure' not in protected and 'login_rate_limited' not in protected
            assert token not in protected and admin_password not in protected and password not in protected
            private_php('foreach (["/var/lib/wordpress-security"=>0700, '
                        f'{php_login_bucket}=>0600, '
                        '"/var/lib/wordpress-security/privileged.jsonl"=>0600] as $path=>$mode) '
                        '{ if ((fileperms($path)&0777)!==$mode || fileowner($path)!==33) exit(1); }')
            marker = 'route-fixture-' + secrets.token_hex(8)
            for path in ('/wp-login.php?fixture=' + marker,
                         '/wp-admin/user-new.php?fixture=' + marker,
                         '/wp-admin/user-edit.php?fixture=' + marker,
                         '/wp-json/wp/v2/users/42/application-passwords/' + marker,
                         '/index.php?rest_route=/wp/v2/' + marker, '/' + marker):
                request(path)
            proxy_output = dc('logs', '--no-color', '--no-log-prefix', 'proxy').stdout
            assert marker not in proxy_output, 'Access logs retained a private query or path segment'
            entries = [json.loads(line) for line in proxy_output.splitlines() if line.startswith('{')]
            access = [entry for entry in entries if entry.get('logger', '').startswith('http.log.access')]
            routes = {entry.get('route') for entry in access}
            assert {'/wp-login.php', '/wp-admin/user-new.php', '/wp-admin/user-edit.php',
                    '/wp-json/wp/v2/users/:id/application-passwords/*', 'other'} <= routes
            assert any(entry.get('route') == '/index.php' and entry.get('rest_via_query') for entry in access)
            final_logs = dc('logs', '--no-color', 'wordpress').stdout
            assert 'login_throttle_summary' in final_logs and 'audit_storage_unavailable' not in final_logs
            print('Installation, reconnect, HTTPS, immutable code, uploads, audit redaction and loopback binding passed.', flush=True)
            print('Web DB audit, role definitions, proxy attribution, symlinks and live session revocation passed.', flush=True)
            print('Concurrent HTTP login limits, source spoofing, expiry, fail-closed storage and independent audit retention passed.', flush=True)
        except BaseException:
            print(dc('ps', '--all', check=False).stdout, flush=True)
            print(dc('logs', '--no-color', '--tail', '80', 'proxy', 'tidb', 'db-relay', 'database-gateway', check=False).stdout, flush=True)
            raise
        finally:
            # This project and its volumes were created exclusively for this test.
            dc('down', '--volumes', '--remove-orphans', check=False)


if __name__ == '__main__':
    main()
