<?php
declare(strict_types=1);

function app_log(string $event, array $context = []): void {
    $ts = date('c');
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $user = $_SESSION['user'] ?? 'guest';

    $line = [
        'ts' => $ts,
        'ip' => $ip,
        'user' => $user,
        'event' => $event,
        'context' => $context,
    ];

    $path = __DIR__ . '/../storage/app.log';
    @file_put_contents($path, json_encode($line, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);
}
