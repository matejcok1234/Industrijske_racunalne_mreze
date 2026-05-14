<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/auth.php';

start_secure_session();
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        $error = "Unesi korisničko ime i lozinku.";
    } else {
        if (login_user($username, $password)) {
            header('Location: /robot.php');
            exit;
        }
        $error = "Neispravan login.";
        app_log('login_failed', ['username' => $username]);
    }
}
?>
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Login</title>
</head>
<body style="font-family:system-ui;margin:40px;max-width:520px">
  <h1>Secure Login</h1>
  <div style="border:1px solid #ddd;border-radius:12px;padding:20px">
    <form method="POST" autocomplete="off">
      <label style="display:block;margin-top:12px">Korisničko ime</label>
      <input name="username" required style="width:100%;padding:10px;border:1px solid #ccc;border-radius:8px">
      <label style="display:block;margin-top:12px">Lozinka</label>
      <input name="password" type="password" required style="width:100%;padding:10px;border:1px solid #ccc;border-radius:8px">
      <button type="submit" style="margin-top:16px;padding:10px 14px;border:0;border-radius:10px;cursor:pointer">Prijava</button>
      <?php if ($error): ?>
        <div style="color:#b00020;margin-top:12px"><?= htmlspecialchars($error) ?></div>
      <?php endif; ?>
    </form>
  </div>
</body>
</html>
