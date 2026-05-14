<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/auth.php';
require_once __DIR__ . '/../src/rate_limit.php';
require_once __DIR__ . '/../src/logger.php';

require_login();

$msg = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    rate_limit_or_die(500);

    $action = (string)($_POST['action'] ?? '');
    $allowed = ['demo_ping'];

    if (!in_array($action, $allowed, true)) {
        http_response_code(400);
        $msg = "Nedozvoljena akcija.";
        app_log('invalid_action', ['action' => $action]);
    } else {
        $msg = "OK: demo_ping izvršen.";
        app_log('action', ['action' => $action]);
    }
}
?>
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Dashboard</title>
</head>
<body style="font-family:system-ui;margin:40px;max-width:720px">
  <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
    <h1 style="margin:0">Dashboard</h1>
    <div style="margin-left:auto;color:#666">
      User: <?= htmlspecialchars((string)$_SESSION['user']) ?> |
      <a href="/logout.php">Logout</a>
    </div>
  </div>

  <div style="border:1px solid #ddd;border-radius:12px;padding:20px;margin-top:16px">
    <p style="color:#666">HTTPS + login + timeout + rate-limit + logging (demo).</p>

    <form method="POST">
      <input type="hidden" name="action" value="demo_ping">
      <button type="submit" style="padding:10px 14px;border:0;border-radius:10px;cursor:pointer">Pošalji demo_ping</button>
    </form>

    <?php if ($msg): ?>
      <p><strong><?= htmlspecialchars($msg) ?></strong></p>
    <?php endif; ?>
  </div>

  <div style="border:1px solid #ddd;border-radius:12px;padding:20px;margin-top:16px">
    <p style="color:#666">Log file: <code>site/storage/app.log</code></p>
  </div>
</body>
</html>
