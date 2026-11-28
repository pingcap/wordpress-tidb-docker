<?php
require_once '/opt/security/security-storage.php';

function deployment_read_login_state($handle, int $now, int $account_limit = 5): ?array {
    $raw = stream_get_contents($handle, 65537);
    if ($raw === false || strlen($raw) > 65536) {
        throw new RuntimeException('Invalid login admission state');
    }
    $state = $raw === '' ? null : json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
    if ($raw !== '' && !is_array($state)) {
        throw new RuntimeException('Invalid login admission state');
    }
    if ($state !== null) {
        if (!is_array($state) || array_keys($state) !== ['window', 'total', 'sources', 'accounts', 'denied']
            || !is_int($state['window']) || $state['window'] < 0 || $state['window'] > $now
            || !is_int($state['total']) || $state['total'] < 0 || $state['total'] > 60
            || !is_int($state['denied']) || $state['denied'] < 0 || $state['denied'] > 1000000000) {
            throw new RuntimeException('Invalid login admission state');
        }
        foreach (['sources' => 20, 'accounts' => $account_limit] as $field => $limit) {
            if (!is_array($state[$field]) || count($state[$field]) > 60 || array_sum($state[$field]) !== $state['total']) {
                throw new RuntimeException('Invalid login admission state');
            }
            foreach ($state[$field] as $key => $count) {
                if (!preg_match('/\A[0-9a-f]{32}\z/', $key) || !is_int($count) || $count < 1 || $count > $limit) {
                    throw new RuntimeException('Invalid login admission state');
                }
            }
        }
    }
    return $state;
}

function deployment_write_login_state($handle, array $state): void {
    $encoded = json_encode($state, JSON_THROW_ON_ERROR);
    rewind($handle);
    if (fwrite($handle, $encoded) !== strlen($encoded) || !ftruncate($handle, strlen($encoded)) || !fflush($handle)) {
        throw new RuntimeException('Login admission write failed');
    }
}

function deployment_admit_login(string $source, string $account, int $now, string $path, int $account_limit = 5): array {
    if (!preg_match('/\A[0-9a-f]{32}\z/', $source) || !preg_match('/\A[0-9a-f]{32}\z/', $account) || $now < 0) {
        throw new RuntimeException('Invalid login admission context');
    }
    return deployment_locked($path, function ($handle) use ($source, $account, $now, $account_limit) {
        $state = deployment_read_login_state($handle, $now, $account_limit);
        $summary = 0;
        if ($state === null || $now - $state['window'] >= 60) {
            $summary = $state['denied'] ?? 0;
            $state = ['window' => $now, 'total' => 0, 'sources' => [], 'accounts' => [], 'denied' => 0];
        }
        $allowed = $state['total'] < 60 && ($state['sources'][$source] ?? 0) < 20
            && ($state['accounts'][$account] ?? 0) < $account_limit;
        $first_denial = !$allowed && $state['denied'] === 0;
        if ($allowed) {
            ++$state['total'];
            $state['sources'][$source] = ($state['sources'][$source] ?? 0) + 1;
            $state['accounts'][$account] = ($state['accounts'][$account] ?? 0) + 1;
        } else {
            $state['denied'] = min(1000000000, $state['denied'] + 1);
        }
        deployment_write_login_state($handle, $state);
        return ['allowed' => $allowed, 'window' => $state['window'], 'retry_after' => max(1, 60 - ($now - $state['window'])),
            'first_denial' => $first_denial, 'summary' => $summary];
    });
}

// A successful API call releases only its own in-flight charge, in its original window.
function deployment_release_application_login(string $path, string $source, string $account, int $window): void {
    deployment_locked($path, function ($handle) use ($source, $account, $window) {
        $state = deployment_read_login_state($handle, time());
        if ($state === null || $state['window'] !== $window) {
            return;
        }
        if (empty($state['sources'][$source]) || empty($state['accounts'][$account])) {
            throw new RuntimeException('Missing application login reservation');
        }
        if (--$state['sources'][$source] === 0) {
            unset($state['sources'][$source]);
        }
        if (--$state['accounts'][$account] === 0) {
            unset($state['accounts'][$account]);
        }
        --$state['total'];
        deployment_write_login_state($handle, $state);
    });
}

function deployment_browser_login_flow(string $action): string {
    return match ($action) {
        'retrievepassword', 'lostpassword' => 'recovery',
        'resetpass', 'rp' => 'reset',
        default => 'login',
    };
}

function deployment_login_bucket(string $flow, string $source, string $account): array {
    if (!in_array($flow, ['login', 'recovery', 'reset', 'application'], true)
        || !preg_match('/\A[0-9a-f]{32}\z/', $source) || !preg_match('/\A[0-9a-f]{32}\z/', $account)) {
        throw new RuntimeException('Invalid login admission context');
    }
    // The source is the keyed tag of the address observed by the trusted proxy.
    return [
        'path' => '/var/lib/wordpress-security/' . $flow . '-' . substr($source, 0, 2) . '.json',
        'account' => substr(hash('sha256', $source . ':' . $account), 0, 32),
    ];
}

function deployment_guard_login(): void {
    if (PHP_SAPI === 'cli' || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        return;
    }
    // Core normalizes the action before login_init and uses it for dispatch.
    $flow = deployment_browser_login_flow($GLOBALS['action'] ?? '');
    $name = $flow === 'reset' ? '' : ($_POST['log'] ?? $_POST['user_login'] ?? '');
    deployment_guard_credentials($name, $flow);
}

function deployment_guard_application_login(bool $is_api_request): bool {
    static $checked = false;
    if ($is_api_request && !$checked && PHP_SAPI !== 'cli' && isset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'])) {
        $checked = true;
        deployment_guard_credentials($_SERVER['PHP_AUTH_USER'], 'application');
    }
    return $is_api_request;
}

function deployment_guard_credentials($name, string $flow): void {
    $application = $flow === 'application';
    try {
        if (!is_string($name) || strlen($name) > 256) {
            nocache_headers();
            status_header(400);
            exit('Invalid login request.');
        }
        $context = deployment_login_context($application ? $name : sanitize_user(wp_unslash($name)));
        $bucket = deployment_login_bucket($flow, $context['source_tag'] ?? '', $context['account_tag']);
        // Core authenticates reset completion with its reset cookie and key.
        // At this point only the proxy source is established for that flow.
        $result = deployment_admit_login($context['source_tag'], $bucket['account'], time(), $bucket['path'],
            $flow === 'reset' ? 20 : 5);
        if ($result['summary']) {
            deployment_audit($application ? 'application_login_throttle_summary' : 'login_throttle_summary', 0, ['attempt_count' => $result['summary']]);
        }
        if ($result['allowed']) {
            if ($application) {
                $released = false;
                add_action('application_password_did_authenticate', function ($user) use (&$released, $name, $context, $bucket, $result) {
                    if ($released || (strcasecmp($name, $user->user_login) !== 0 && strcasecmp($name, $user->user_email) !== 0)) {
                        return;
                    }
                    $released = true;
                    try {
                        deployment_release_application_login($bucket['path'], $context['source_tag'], $bucket['account'], $result['window']);
                    } catch (Throwable $error) {
                        deployment_audit('application_login_release_unavailable');
                    }
                });
            }
            return;
        }
        if ($result['first_denial']) {
            deployment_audit($application ? 'application_login_rate_limited' : 'login_rate_limited', 0, $context);
        }
        nocache_headers();
        header('Retry-After: ' . $result['retry_after']);
        status_header(429);
        exit('Too many login requests. Please try again shortly.');
    } catch (Throwable $error) {
        deployment_audit($application ? 'application_login_admission_unavailable' : 'login_admission_unavailable');
        nocache_headers();
        header('Retry-After: 60');
        status_header(503);
        exit('Login is temporarily unavailable. Please try again shortly.');
    }
}
