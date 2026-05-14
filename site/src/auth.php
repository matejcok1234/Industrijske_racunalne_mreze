<?php
declare(strict_types=1);

require_once __DIR__ . '/logger.php';

const SESSION_TIMEOUT_SECONDS = 600; // 10 min

function start_secure_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    session_start();
}

function users(): array {
    return [
        'admin' => '$2y$12$twq9Y893Xp9ldbSs/S2j1OcG6PyIdJ.px3h7vgvQBY8No84R4tgQa'
    ];
}

function is_logged_in(): bool {
    start_secure_session();

    if (!isset($_SESSION['user'])) return false;

    $now = time();
    $last = (int)($_SESSION['last_activity'] ?? $now);

    if (($now - $last) > SESSION_TIMEOUT_SECONDS) {
        app_log('session_timeout');
        logout();
        return false;
    }

    $_SESSION['last_activity'] = $now;
    return true;
}

function require_login(): void {
    if (!is_logged_in()) {
        header('Location: /login.php');
        exit;
    }
}

function login_user(string $username, string $password): bool {
    start_secure_session();

    $db = users();
    if (!isset($db[$username])) return false;
    if (!password_verify($password, $db[$username])) return false;

    session_regenerate_id(true);

    $_SESSION['user'] = $username;
    $_SESSION['last_activity'] = time();
    $_SESSION['last_action_ms'] = 0;

    app_log('login_success');
    return true;
}

function logout(): void {
    start_secure_session();
    app_log('logout');

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 3600, $p['path'], '', $p['secure'], $p['httponly']);
    }

    session_destroy();
}
