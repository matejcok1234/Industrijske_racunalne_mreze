<?php
declare(strict_types=1);

function rate_limit_or_die(int $min_interval_ms = 1000): void {
    $now = (int) floor(microtime(true) * 1000);
    $last = $_SESSION['last_action_ms'] ?? 0;
    $delta = $now - (int)$last;

    if ($delta < $min_interval_ms) {
        http_response_code(429);
        echo "Too many requests. Wait " . ($min_interval_ms - $delta) . " ms.";
        exit;
    }
    $_SESSION['last_action_ms'] = $now;
}