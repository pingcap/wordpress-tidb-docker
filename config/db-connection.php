<?php
function deployment_verify_grants(iterable $grants, string $database): void {
    $allowed = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER', 'INDEX', 'REFERENCES'];
    // SHOW GRANTS quotes the account and host separately. TiDB can render the schema unquoted.
    $accountPart = "(?:`[^`\\r\\n]+`|'[^'\\r\\n]+')";
    $scope = '(\*|`[a-zA-Z][a-zA-Z0-9]*`|[a-zA-Z][a-zA-Z0-9]*)';
    $pattern = '~\AGRANT ([a-z ,]+) ON ' . $scope . '\.\* TO ' . $accountPart . '@' . $accountPart . '\z~i';
    $count = 0;
    foreach ($grants as $grant) {
        ++$count;
        if (!preg_match($pattern, $grant, $match)) {
            throw new RuntimeException('Database privileges exceed the dedicated application schema');
        }
        if ($match[2] === '*' && strtoupper($match[1]) === 'USAGE') {
            continue;
        }
        $privileges = array_map('trim', explode(',', strtoupper($match[1])));
        if (trim($match[2], '`') !== $database || array_diff($privileges, $allowed)) {
            throw new RuntimeException('Database privileges exceed the dedicated application schema');
        }
    }
    if ($count === 0) {
        throw new RuntimeException('Unable to verify database privileges');
    }
}

/** Connect with verified TLS and reject credentials with broader privileges. */
function deployment_database(array $settings): mysqli {
    if (!extension_loaded('mysqlnd') || !defined('MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT')) {
        throw new RuntimeException('The verified mysqlnd TLS driver is required');
    }
    mysqli_report(MYSQLI_REPORT_OFF);
    $connection = mysqli_init();
    if (!$connection->options(MYSQLI_OPT_CONNECT_TIMEOUT, 5)
        || !$connection->options(MYSQLI_OPT_READ_TIMEOUT, 10)
        || !$connection->ssl_set(null, null, '/etc/ssl/certs/ca-certificates.crt', null, null)) {
        throw new RuntimeException('Database driver cannot enforce the required TLS policy');
    }
    if (!@$connection->real_connect($settings['host'], $settings['user'], $settings['password'],
        $settings['database'], (int)$settings['port'], null,
        MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT)) {
        throw new RuntimeException('Verified TLS database connection failed');
    }
    $cipher = $connection->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
    $cipher_row = $cipher ? $cipher->fetch_row() : null;
    if (!$cipher_row || empty($cipher_row[1])) {
        $connection->close();
        throw new RuntimeException('Database connection must use TLS');
    }
    $grants = $connection->query('SHOW GRANTS FOR CURRENT_USER()');
    if (!$grants) {
        $connection->close();
        throw new RuntimeException('Unable to verify database privileges');
    }
    try {
        // TiDB may omit identifier quotes. Validate every row, rejecting empty
        // results, global/role grants, GRANT OPTION and other schemas.
        $rows = (function () use ($grants) {
            while ($row = $grants->fetch_row()) {
                yield $row[0];
            }
        })();
        deployment_verify_grants($rows, $settings['database']);
    } catch (Throwable $error) {
        $connection->close();
        throw $error;
    }
    return $connection;
}
