<?php
$context = stream_context_create([
    'http' => ['timeout' => 3],
    'ssl' => [
        'cafile' => '/run/secrets/wp_origin_ca',
        'peer_name' => 'wordpress',
        'verify_peer' => true,
        'verify_peer_name' => true,
    ],
]);
exit(@file_get_contents('https://127.0.0.1:8080/healthz.txt', false, $context) === "ok\n" ? 0 : 1);
