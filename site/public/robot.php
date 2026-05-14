<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

require_once __DIR__ . '/../src/auth.php';
require_once __DIR__ . '/../src/rate_limit.php';
require_once __DIR__ . '/../src/logger.php';

require_login();

$urscript_port   = 30002;
$dashboard_port  = 29999;
$realtime_port   = 30003;

$default_robot_ip = '192.168.40.27';

$ssh_port_default  = 22;
$ssh_user_default  = 'root';
$ssh_path_programs = '/programs';

const CMD_MIN_INTERVAL_MS = 350;
const CMD_MAX_PER_SEC     = 3;

const JOINT_DEG_MIN = -360;
const JOINT_DEG_MAX =  360;

const TOOL_DXYZ_MM_MIN = -200.0;
const TOOL_DXYZ_MM_MAX =  200.0;

const ABS_XY_MM_MIN = -2000.0;
const ABS_XY_MM_MAX =  2000.0;
const ABS_Z_MM_MIN  =   0.0;
const ABS_Z_MM_MAX  = 2000.0;

const TOOL_DROT_DEG_MIN = -90.0;
const TOOL_DROT_DEG_MAX =  90.0;

const ABS_ROT_DEG_MIN   = -183.35;
const ABS_ROT_DEG_MAX   =  183.35;

const PROGRAM_NAME_MAXLEN = 120;

const ROT_STEP_DEG   = 3.0;
const JOINT_STEP_DEG = 3.0;

function activity_log(string $event, array $data = []): void {
    $logFile = __DIR__ . '/../src/app.log';
    $dir = dirname($logFile);

    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }

    $user = (string)($_SESSION['username'] ?? 'unknown');
    $ts = (new DateTimeImmutable('now'))->format(DateTimeInterface::ATOM);

    $line = [
        'ts'    => $ts,
        'user'  => $user,
        'event' => $event,
        'data'  => $data,
    ];

    $json = json_encode($line, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) return;

    @file_put_contents($logFile, $json . PHP_EOL, FILE_APPEND | LOCK_EX);
}

function now_ms(): int {
    return (int)floor(microtime(true) * 1000);
}

function robot_cmd_rate_limit_ok(string $bucket = 'robot_cmd', bool $consume = true): array {
    $now = now_ms();

    if (!isset($_SESSION['_cmd_rl'])) $_SESSION['_cmd_rl'] = [];
    if (!isset($_SESSION['_cmd_rl'][$bucket])) {
        $_SESSION['_cmd_rl'][$bucket] = [
            'last_ms' => 0,
            'times'   => [],
        ];
    }

    $state = &$_SESSION['_cmd_rl'][$bucket];

    $last = (int)($state['last_ms'] ?? 0);
    if ($last > 0 && ($now - $last) < CMD_MIN_INTERVAL_MS) {
        return [
            'ok' => false,
            'error' => 'Prebrzo slanje naredbi. Pričekaj kratko pa pokušaj ponovno.',
            'meta' => ['type' => 'min_interval', 'delta_ms' => ($now - $last)]
        ];
    }

    $times = is_array($state['times'] ?? null) ? $state['times'] : [];
    $times = array_values(array_filter($times, fn($t) => is_int($t) && ($now - $t) <= 1000));

    if (count($times) >= CMD_MAX_PER_SEC) {
        $state['times'] = $times;
        return [
            'ok' => false,
            'error' => 'Previše naredbi u kratkom vremenu. Uspori slanje (rate limit).',
            'meta' => ['type' => 'burst', 'count_1s' => count($times)]
        ];
    }

    if ($consume) {
        $times[] = $now;
        $state['times'] = $times;
        $state['last_ms'] = $now;
    }

    return ['ok' => true, 'error' => '', 'meta' => []];
}

function validate_float_range(float $v, float $min, float $max): bool {
    return is_finite($v) && ($v >= $min) && ($v <= $max);
}

function cleanRobotText(string $s): string {
    $s = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $s) ?? $s;

    if (function_exists('iconv')) {
        $fixed = @iconv('UTF-8', 'UTF-8//IGNORE', $s);
        if ($fixed !== false) {
            $s = $fixed;
        } else {
            $s = preg_replace('/[^\x09\x0A\x0D\x20-\x7E]/', '', $s) ?? $s;
        }
    } else {
        $s = preg_replace('/[^\x09\x0A\x0D\x20-\x7E]/', '', $s) ?? $s;
    }

    return trim($s);
}

function validate_robot_payload(string $payload, int $port): array {
    $p = trim($payload);

    if ($p === '') return ['ok' => false, 'error' => 'Prazna naredba je odbijena.'];
    if (strlen($p) > 4096) return ['ok' => false, 'error' => 'Naredba je preduga i odbijena.'];

    if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $payload)) {
        return ['ok' => false, 'error' => 'Naredba sadrži nedozvoljene kontrolne znakove.'];
    }

    if ($port === 29999) {
        $lines = preg_split('/\r\n|\r|\n/', $p);
        $allowed = [
            'stop',
            'play',
            'pause',
            'robotmode',
            'safetymode',
            'programState',
            'running',
            'get loaded program',
        ];

        foreach ($lines as $ln) {
            $ln = trim($ln);
            if ($ln === '') continue;

            if (preg_match('/^load\s+"[^"]+"$/', $ln)) {
                continue;
            }

            if (!in_array($ln, $allowed, true)) {
                return ['ok' => false, 'error' => 'Dashboard naredba nije dopuštena (blokirano).'];
            }
        }

        return ['ok' => true, 'error' => ''];
    }

    if ($port === 30002) {
        $ok = false;

        if (preg_match('/^\s*def\s+[a-zA-Z0-9_]+\s*\(\)\s*:/', $p) && str_contains($p, "\nend")) {
            $deny = [
                'socket_open', 'socket_send', 'socket_read', 'socket_close',
                'run ', 'rpc_', 'modbus_', 'textmsg(', 'popup(',
                'set_payload', 'set_tcp', 'set_tool_voltage', 'set_digital_out',
                'powerdown', 'shutdown'
            ];
            foreach ($deny as $bad) {
                if (stripos($p, $bad) !== false) {
                    return ['ok' => false, 'error' => 'URScript sadrži nedozvoljene operacije (blokirano).'];
                }
            }
            if (stripos($p, 'movel(') !== false || stripos($p, 'movej(') !== false) {
                $ok = true;
            }
        } elseif (preg_match('/^\s*(stopj|stopl)\s*\(\s*[0-9.]+\s*\)\s*$/', $p)) {
            $ok = true;
        } elseif (preg_match('/^\s*movej\s*\(\s*\[.*\]\s*,\s*a\s*=\s*[0-9.]+\s*,\s*v\s*=\s*[0-9.]+.*\)\s*$/s', $p)) {
            $ok = true;
        }

        if (!$ok) return ['ok' => false, 'error' => 'URScript naredba nije dopuštena (blokirano).'];
        return ['ok' => true, 'error' => ''];
    }

    return ['ok' => false, 'error' => 'Slanje na ovaj port nije dopušteno.'];
}

function sendTcp(string $payload, string $ip, int $port, bool $bypassRateLimit = false): string {
    if (!$bypassRateLimit) {
        $rl = robot_cmd_rate_limit_ok('robot_cmd', true);
        if (!$rl['ok']) {
            activity_log('robot_blocked_rate_limit', [
                'ip' => $ip, 'port' => $port,
                'payload' => trim($payload),
                'reason' => $rl['meta'] ?? [],
            ]);
            if (function_exists('app_log')) {
                app_log('robot_blocked_rate_limit', ['ip' => $ip, 'port' => $port, 'reason' => $rl['meta'] ?? []]);
            }
            return $rl['error'];
        }
    }

    $val = validate_robot_payload($payload, $port);
    if (!$val['ok']) {
        activity_log('robot_blocked_validation', [
            'ip' => $ip, 'port' => $port,
            'payload' => trim($payload),
            'error' => $val['error'],
        ]);
        if (function_exists('app_log')) {
            app_log('robot_blocked_validation', ['ip' => $ip, 'port' => $port, 'error' => $val['error']]);
        }
        return $val['error'];
    }

    $sock = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
    if (!$sock) {
        activity_log('tcp_error', ['reason' => 'socket_create_failed', 'port' => $port]);
        if (function_exists('app_log')) {
            app_log('tcp_error', ['reason' => 'socket_create_failed', 'port' => $port]);
        }
        return "Greška kod socket-a.";
    }
    socket_set_option($sock, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 2, 'usec' => 0]);
    socket_set_option($sock, SOL_SOCKET, SO_SNDTIMEO, ['sec' => 2, 'usec' => 0]);

    if (!@socket_connect($sock, $ip, $port)) {
        activity_log('tcp_error', ['reason' => 'connect_failed', 'port' => $port, 'ip' => $ip]);
        if (function_exists('app_log')) {
            app_log('tcp_error', ['reason' => 'connect_failed', 'port' => $port, 'ip' => $ip]);
        }
        return "Ne mogu se spojiti na robota/VM ($ip:$port).";
    }

    socket_write($sock, $payload, strlen($payload));
    $response = '';
    @socket_recv($sock, $response, 4096, 0);
    socket_close($sock);

    $response = cleanRobotText($response);

    if (function_exists('app_log')) {
        app_log('robot_send', [
            'port' => $port,
            'payload' => trim($payload),
            'resp' => $response
        ]);
    }

    activity_log('robot_send', [
        'ip' => $ip,
        'port' => $port,
        'payload' => trim($payload),
        'resp' => $response,
    ]);

    return $response !== '' ? $response : "Naredba poslana ($ip:$port).";
}

function rad2deg_custom(float $rad): float { return $rad * 180.0 / M_PI; }
function deg2rad_custom(float $deg): float { return $deg * M_PI / 180.0; }

function programTranslacija(int $index, bool $plus): string {
    $value = $plus ? "+0.05" : "-0.05";
    return "def program_pozicija():\n poz_tcp=get_actual_tcp_pose()\n poz_tcp2=poz_tcp\n poz_tcp2[$index]=poz_tcp2[$index]$value\n movel(poz_tcp2,a=1,v=1,t=0,r=0)\nend\n";
}

function programRotacija(int $index, bool $plus): string {
    $stepRad = deg2rad_custom(ROT_STEP_DEG);
    $value = $plus ? sprintf("+%.6f", $stepRad) : sprintf("-%.6f", $stepRad);
    return "def program_rotacija():\n poz_tcp=get_actual_tcp_pose()\n poz_tcp2=poz_tcp\n poz_tcp2[$index]=poz_tcp2[$index]$value\n movel(poz_tcp2,a=1,v=1,t=0,r=0)\nend\n";
}

function programZglob(int $joint, bool $plus): string {
    $stepRad = deg2rad_custom(JOINT_STEP_DEG);
    $value = $plus ? sprintf("+%.6f", $stepRad) : sprintf("-%.6f", $stepRad);
    return "def program_zglob():\n poz_j=get_actual_joint_positions()\n poz_2j=poz_j\n poz_2j[$joint]=poz_2j[$joint]$value\n movej(poz_2j,a=1,v=1,t=0,r=0)\nend\n";
}

function readNum(string $key): ?float {
    if (!isset($_POST[$key])) return null;
    $raw = trim((string)$_POST[$key]);
    return ($raw === '' || !is_numeric($raw)) ? null : (float)$raw;
}

function postVal(string $key, string $default = ''): string {
    if (!isset($_POST[$key])) return $default;
    return (string)$_POST[$key];
}

function dashboardQuery(string $ip, int $port, string $cmd): array {
    $cmd = rtrim($cmd, "\r\n") . "\n";
    $errno = 0; $errstr = '';
    $fp = @fsockopen($ip, $port, $errno, $errstr, 1.5);
    if ($fp === false) return ['ok' => false, 'error' => "Ne mogu se spojiti na Dashboard ($ip:$port). $errstr ($errno)"];

    stream_set_timeout($fp, 2);
    @fgets($fp, 1024);
    $written = @fwrite($fp, $cmd);
    if ($written === false) { fclose($fp); return ['ok' => false, 'error' => 'Greška pri slanju.']; }
    $resp = (string)@fgets($fp, 2048);
    fclose($fp);

    $resp = cleanRobotText($resp);
    return ['ok' => true, 'resp' => $resp];
}

function softEstop(string $ip, int $ur_port, int $dash_port): array {
    $msgs = [];
    $msgs[] = "URScript stopj: " . sendTcp("stopj(2.0)\n", $ip, $ur_port, true);
    $msgs[] = "URScript stopl: " . sendTcp("stopl(2.0)\n", $ip, $ur_port, true);
    $msgs[] = "Dashboard stop: " . sendTcp("stop\n", $ip, $dash_port, true);

    activity_log('soft_estop', ['ip' => $ip]);

    $_SESSION['flash_estop'] = "Robot je zaustavljen.";

    return ['ok' => true, 'msg' => implode("\n", $msgs)];
}

function sshListPrograms(string $ip, int $port, string $user, string $pass, string $path = '/programs'): array {
    if (!function_exists('ssh2_connect')) return ['ok' => false, 'error' => 'PHP ssh2 ekstenzija nije dostupna.'];
    if ($path !== '/programs') return ['ok' => false, 'error' => 'Zabranjen path.'];

    $conn = @ssh2_connect($ip, $port, ['hostkey' => 'ssh-rsa,ssh-ed25519,ecdsa-sha2-nistp256']);
    if ($conn === false) return ['ok' => false, 'error' => "SSH veza nije uspjela ($ip:$port)."];
    if (!@ssh2_auth_password($conn, $user, $pass)) return ['ok' => false, 'error' => 'SSH autentikacija nije uspjela.'];

    $cmd = 'ls -1 ' . escapeshellarg($path) . ' 2>/dev/null';
    $stream = @ssh2_exec($conn, $cmd);
    if ($stream === false) return ['ok' => false, 'error' => 'SSH exec error.'];

    stream_set_blocking($stream, true);
    $out = stream_get_contents($stream);
    fclose($stream);

    $lines = [];
    foreach (preg_split('/\r\n|\r|\n/', (string)$out) as $ln) {
        $ln = trim($ln);
        if ($ln !== '') $lines[] = $ln;
    }
    sort($lines, SORT_NATURAL | SORT_FLAG_CASE);
    return ['ok' => true, 'programs' => $lines];
}

function getRealtimeStateOverRealtime(string $ip, int $port = 30003): array {
    $fp = @fsockopen($ip, $port, $errno, $errstr, 1.5);
    if ($fp === false) return ['ok' => false, 'error' => "RealTime ($ip:$port) nedostupan."];
    stream_set_timeout($fp, 2);

    $hdr = fread($fp, 4);
    if (!$hdr || strlen($hdr) !== 4) { fclose($fp); return ['ok' => false, 'error' => 'Greška zaglavlja.']; }
    $un = unpack('Nsize', $hdr);
    $size = (int)($un['size'] ?? 0);

    $remaining = $size - 4;
    $buf = '';
    while (strlen($buf) < $remaining) {
        $chunk = fread($fp, $remaining - strlen($buf));
        if (!$chunk) break;
        $buf .= $chunk;
    }
    fclose($fp);

    $actual_q_offset = 252;
    $actual_tcp_pose_offset = 444;

    $joints_deg = [];
    for ($i = 0; $i < 6; $i++) {
        $slice = substr($buf, $actual_q_offset - 4 + ($i * 8), 8);
        $d = unpack('Eval', $slice);
        $joints_deg[$i] = rad2deg_custom((float)($d['val'] ?? 0.0));
    }

    $tcp_pose = [];
    for ($i = 0; $i < 6; $i++) {
        $slice = substr($buf, $actual_tcp_pose_offset - 4 + ($i * 8), 8);
        $d = unpack('Eval', $slice);
        $tcp_pose[$i] = (float)($d['val'] ?? 0.0);
    }

    return ['ok' => true, 'joints_deg' => $joints_deg, 'tcp_pose' => $tcp_pose];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (isset($_POST['SET_ROBOT_IP'])) {
        $candidate = trim((string)($_POST['robot_ip'] ?? ''));
        if ($candidate === '') {
            $_SESSION['robot_ip_error'] = 'IP adresa ne smije biti prazna.';
        } elseif (!filter_var($candidate, FILTER_VALIDATE_IP)) {
            $_SESSION['robot_ip_error'] = 'Neispravna IP adresa.';
            if (function_exists('app_log')) app_log('invalid_robot_ip', ['ip' => $candidate]);
            activity_log('invalid_robot_ip', ['ip' => $candidate]);
        } else {
            $_SESSION['robot_ip'] = $candidate;
            $_SESSION['robot_ip_error'] = '';
            activity_log('robot_ip_set', ['ip' => $candidate]);
        }
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    if (isset($_POST['RESET_ROBOT_IP'])) {
        unset($_SESSION['robot_ip']);
        $_SESSION['robot_ip_error'] = '';
        activity_log('robot_ip_reset', []);
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    if (isset($_POST['SAVE_SSH'])) {
        $u = trim((string)($_POST['ssh_user'] ?? ''));
        $p = (string)($_POST['ssh_pass'] ?? '');
        $port = trim((string)($_POST['ssh_port'] ?? ''));

        if ($u === '') {
            $_SESSION['ssh_error'] = 'SSH korisničko ime ne smije biti prazna.';
            activity_log('ssh_save_failed', ['reason' => 'empty_user']);
        } elseif ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) {
            $_SESSION['ssh_error'] = 'Neispravan SSH port.';
            activity_log('ssh_save_failed', ['reason' => 'invalid_port', 'port' => $port]);
        } else {
            $_SESSION['ssh_user'] = $u;
            $_SESSION['ssh_pass'] = $p;
            $_SESSION['ssh_port'] = ($port === '') ? $ssh_port_default : (int)$port;
            $_SESSION['ssh_error'] = '';
            activity_log('ssh_saved', ['user' => $u, 'port' => ($port === '' ? $ssh_port_default : (int)$port)]);
        }
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    if (isset($_POST['RESET_SSH'])) {
        unset($_SESSION['ssh_user'], $_SESSION['ssh_pass'], $_SESSION['ssh_port']);
        $_SESSION['ssh_error'] = '';
        activity_log('ssh_reset', []);
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }
}

$robot_ip  = (string)($_SESSION['robot_ip'] ?? $default_robot_ip);
$ssh_user  = (string)($_SESSION['ssh_user'] ?? $ssh_user_default);
$ssh_pass  = (string)($_SESSION['ssh_pass'] ?? '');
$ssh_port  = (int)($_SESSION['ssh_port'] ?? $ssh_port_default);
$ssh_error = (string)($_SESSION['ssh_error'] ?? '');

$status = [
    'dashboard_ok' => false, 'dashboard_error' => '', 'robotmode' => '', 'safetymode' => '',
    'program_state' => '', 'running' => '', 'loaded_program' => '', 'realtime_ok' => false,
    'realtime_error' => '', 'joints_deg' => null, 'tcp_pose' => null,
];

$rmode  = dashboardQuery($robot_ip, $dashboard_port, 'robotmode');
$smode  = dashboardQuery($robot_ip, $dashboard_port, 'safetymode');
$pState = dashboardQuery($robot_ip, $dashboard_port, 'programState');
$run    = dashboardQuery($robot_ip, $dashboard_port, 'running');
$lod    = dashboardQuery($robot_ip, $dashboard_port, 'get loaded program');

if ($rmode['ok'] || $pState['ok']) {
    $status['dashboard_ok']   = true;
    $status['robotmode']      = $rmode['resp'] ?? '';
    $status['safetymode']     = $smode['resp'] ?? '';
    $status['program_state']  = $pState['resp'] ?? '';
    $status['running']        = $run['resp'] ?? '';
    $status['loaded_program'] = $lod['resp'] ?? '';
} else {
    $status['dashboard_error'] = $rmode['error'] ?? 'Dashboard error.';
}

$rt = getRealtimeStateOverRealtime($robot_ip, $realtime_port);
if ($rt['ok']) {
    $status['realtime_ok'] = true;
    $status['joints_deg']  = $rt['joints_deg'];
    $status['tcp_pose']    = $rt['tcp_pose'];
} else {
    $status['realtime_error'] = $rt['error'];
}

$poruka = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    if (isset($_POST["SOFT_ESTOP"])) {
        $r = softEstop($robot_ip, $urscript_port, $dashboard_port);
        $_SESSION['flash_estop_details'] = $r['msg'];
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    $map = [
        "X_PLUS" => [0, true, 't'], "X_MINUS" => [0, false, 't'],
        "Y_PLUS" => [1, true, 't'], "Y_MINUS" => [1, false, 't'],
        "Z_PLUS" => [2, true, 't'], "Z_MINUS" => [2, false, 't'],
        "RX_PLUS" => [3, true, 'r'], "RX_MINUS" => [3, false, 'r'],
        "RY_PLUS" => [4, true, 'r'], "RY_MINUS" => [4, false, 'r'],
        "RZ_PLUS" => [5, true, 'r'], "RZ_MINUS" => [5, false, 'r'],
        "J1_PLUS" => [0, true, 'j'], "J1_MINUS" => [0, false, 'j'],
        "J2_PLUS" => [1, true, 'j'], "J2_MINUS" => [1, false, 'j'],
        "J3_PLUS" => [2, true, 'j'], "J3_MINUS" => [2, false, 'j'],
        "J4_PLUS" => [3, true, 'j'], "J4_MINUS" => [3, false, 'j'],
        "J5_PLUS" => [4, true, 'j'], "J5_MINUS" => [4, false, 'j'],
        "J6_PLUS" => [5, true, 'j'], "J6_MINUS" => [5, false, 'j'],
    ];

    foreach ($map as $key => $val) {
        if (isset($_POST[$key])) {
            if ($val[2] === 't') $script = programTranslacija($val[0], $val[1]);
            elseif ($val[2] === 'r') $script = programRotacija($val[0], $val[1]);
            else $script = programZglob($val[0], $val[1]);

            activity_log('ui_command', ['type' => 'button', 'key' => $key, 'ip' => $robot_ip]);
            $poruka = sendTcp($script, $robot_ip, $urscript_port);
        }
    }

    if (isset($_POST["SET_JOINTS_DEG"])) {
        $valsRad = [];
        $valid = true;
        $bad = [];

        for ($i=1; $i<=6; $i++) {
            $vDeg = readNum("j{$i}_deg");
            if ($vDeg === null) { $valid = false; $bad[] = "J{$i}"; continue; }
            if (!validate_float_range($vDeg, JOINT_DEG_MIN, JOINT_DEG_MAX)) {
                $valid = false; $bad[] = "J{$i}";
                continue;
            }
            $vRad = deg2rad_custom($vDeg);
            $valsRad[] = sprintf('%.6f', $vRad);
        }

        if ($valid) {
            $skripta = "movej([" . implode(',', $valsRad) . "], a=1.2, v=0.25)\n";
            activity_log('ui_command', ['type' => 'movej_set', 'ip' => $robot_ip, 'joints_deg' => array_map('floatval', array_map(fn($s)=>rad2deg_custom((float)$s), $valsRad))]);
            $poruka = sendTcp($skripta, $robot_ip, $urscript_port);
        } else {
            $poruka = "Neispravne ili nedostajuće vrijednosti: " . implode(', ', $bad) .
                ". Dozvoljeni raspon: [" . JOINT_DEG_MIN . ", " . JOINT_DEG_MAX . "] deg.";
            activity_log('robot_blocked_validation', [
                'ip' => $robot_ip,
                'reason' => 'joint_input_out_of_range_or_missing',
                'bad' => $bad
            ]);
        }
    }

    if (isset($_POST["SET_TCP_MOVE"])) {
        $mode = (string)($_POST["coord_mode"] ?? "tool");

        $x_mm = readNum("xyz_x_mm");
        $y_mm = readNum("xyz_y_mm");
        $z_mm = readNum("xyz_z_mm");

        $rx_deg = readNum("rpy_rx_deg");
        $ry_deg = readNum("rpy_ry_deg");
        $rz_deg = readNum("rpy_rz_deg");

        $keep = isset($_POST["abs_keep_rot"]);

        if ($x_mm === null || $y_mm === null || $z_mm === null) {
            $poruka = "Molim unesi X, Y i Z (mm).";
            activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'missing_xyz']);
        } else {
            if ($mode === "tool") {
                if (!validate_float_range($x_mm, TOOL_DXYZ_MM_MIN, TOOL_DXYZ_MM_MAX) ||
                    !validate_float_range($y_mm, TOOL_DXYZ_MM_MIN, TOOL_DXYZ_MM_MAX) ||
                    !validate_float_range($z_mm, TOOL_DXYZ_MM_MIN, TOOL_DXYZ_MM_MAX)) {
                    $poruka = "Tool pomak XYZ je izvan raspona. Dozvoljeno: [" . TOOL_DXYZ_MM_MIN . ", " . TOOL_DXYZ_MM_MAX . "] mm.";
                    activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'tool_xyz_out_of_range', 'xyz_mm' => [$x_mm,$y_mm,$z_mm]]);
                } else {
                    $drx_deg = ($rx_deg === null) ? 0.0 : $rx_deg;
                    $dry_deg = ($ry_deg === null) ? 0.0 : $ry_deg;
                    $drz_deg = ($rz_deg === null) ? 0.0 : $rz_deg;

                    if (!validate_float_range($drx_deg, TOOL_DROT_DEG_MIN, TOOL_DROT_DEG_MAX) ||
                        !validate_float_range($dry_deg, TOOL_DROT_DEG_MIN, TOOL_DROT_DEG_MAX) ||
                        !validate_float_range($drz_deg, TOOL_DROT_DEG_MIN, TOOL_DROT_DEG_MAX)) {
                        $poruka = "Tool rotacija je izvan raspona. Dozvoljeno: [" . TOOL_DROT_DEG_MIN . ", " . TOOL_DROT_DEG_MAX . "] deg.";
                        activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'tool_rot_out_of_range', 'rot_deg' => [$drx_deg,$dry_deg,$drz_deg]]);
                    } else {
                        $vals = [
                            sprintf('%.6f', $x_mm/1000),
                            sprintf('%.6f', $y_mm/1000),
                            sprintf('%.6f', $z_mm/1000),
                            sprintf('%.6f', deg2rad_custom($drx_deg)),
                            sprintf('%.6f', deg2rad_custom($dry_deg)),
                            sprintf('%.6f', deg2rad_custom($drz_deg))
                        ];

                        $skripta = "def tool_move():\n p0=get_actual_tcp_pose()\n off=p[" . implode(',', $vals) . "]\n p1=pose_trans(p0,off)\n movel(p1,a=1.2,v=0.25)\nend\n";
                        activity_log('ui_command', ['type' => 'tcp_tool_move', 'ip' => $robot_ip, 'vals' => $vals]);
                        $poruka = sendTcp($skripta, $robot_ip, $urscript_port);
                    }
                }

            } else {
                if (!validate_float_range($x_mm, ABS_XY_MM_MIN, ABS_XY_MM_MAX) ||
                    !validate_float_range($y_mm, ABS_XY_MM_MIN, ABS_XY_MM_MAX) ||
                    !validate_float_range($z_mm, ABS_Z_MM_MIN,  ABS_Z_MM_MAX)) {
                    $poruka = "Base XYZ je izvan raspona. X/Y: [" . ABS_XY_MM_MIN . ", " . ABS_XY_MM_MAX . "] mm, Z: [" . ABS_Z_MM_MIN . ", " . ABS_Z_MM_MAX . "] mm.";
                    activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'abs_xyz_out_of_range', 'xyz_mm' => [$x_mm,$y_mm,$z_mm]]);
                } else {
                    $xm = $x_mm/1000; $ym = $y_mm/1000; $zm = $z_mm/1000;

                    if ($keep) {
                        $skripta = "def abs_move():\n p0=get_actual_tcp_pose()\n p1=p[$xm,$ym,$zm,p0[3],p0[4],p0[5]]\n movel(p1,a=1.2,v=0.25)\nend\n";
                        activity_log('ui_command', ['type' => 'tcp_abs_move_keep', 'ip' => $robot_ip, 'xyz_mm' => [$x_mm,$y_mm,$z_mm]]);
                        $poruka = sendTcp($skripta, $robot_ip, $urscript_port);
                    } else {
                        if ($rx_deg === null || $ry_deg === null || $rz_deg === null) {
                            $poruka = "Molim unesi Rx, Ry i Rz (deg) ili označi 'Zadrži orijentaciju'.";
                            activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'missing_abs_rot']);
                        } else {
                            if (!validate_float_range($rx_deg, ABS_ROT_DEG_MIN, ABS_ROT_DEG_MAX) ||
                                !validate_float_range($ry_deg, ABS_ROT_DEG_MIN, ABS_ROT_DEG_MAX) ||
                                !validate_float_range($rz_deg, ABS_ROT_DEG_MIN, ABS_ROT_DEG_MAX)) {
                                $poruka = "Apsolutna orijentacija je izvan raspona. Dozvoljeno: [" . ABS_ROT_DEG_MIN . ", " . ABS_ROT_DEG_MAX . "] deg.";
                                activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'abs_rot_out_of_range', 'rot_deg' => [$rx_deg,$ry_deg,$rz_deg]]);
                            } else {
                                $rx = deg2rad_custom($rx_deg);
                                $ry = deg2rad_custom($ry_deg);
                                $rz = deg2rad_custom($rz_deg);
                                $skripta = "def abs_move():\n p1=p[$xm,$ym,$zm,$rx,$ry,$rz]\n movel(p1,a=1.2,v=0.25)\nend\n";
                                activity_log('ui_command', ['type' => 'tcp_abs_move', 'ip' => $robot_ip, 'xyz_mm' => [$x_mm,$y_mm,$z_mm], 'rot_deg' => [$rx_deg,$ry_deg,$rz_deg]]);
                                $poruka = sendTcp($skripta, $robot_ip, $urscript_port);
                            }
                        }
                    }
                }
            }
        }
    }

    if (isset($_POST["START_PROGRAM"])) {
        $name = trim((string)($_POST["naziv_programa"] ?? ''));

        $ok = true;
        if ($name === '') $ok = false;
        if (strlen($name) > PROGRAM_NAME_MAXLEN) $ok = false;
        if (!preg_match('/^[a-zA-Z0-9_\.\- ]+$/', $name)) $ok = false;
        if (str_contains($name, '..')) $ok = false;
        if (str_contains($name, '/') || str_contains($name, '\\')) $ok = false;

        if ($ok) {
            activity_log('ui_command', ['type' => 'start_program', 'ip' => $robot_ip, 'program' => $name]);
            $poruka = sendTcp("load \"$name\"\nplay\n", $robot_ip, $dashboard_port);
        } else {
            $poruka = "Neispravan naziv programa. Dopušteno: slova/brojevi/._- razmak, bez putanja i bez \"..\".";
            activity_log('robot_blocked_validation', ['ip' => $robot_ip, 'reason' => 'invalid_program_name', 'program' => $name]);
        }
    }

    if (isset($_POST["STOP_PROGRAM"])) {
        activity_log('ui_command', ['type' => 'stop_program', 'ip' => $robot_ip]);
        $poruka = sendTcp("stop\n", $robot_ip, $dashboard_port);
    }
}

$program_list = []; $ssh_list_err = '';
if (isset($_POST['LIST_PROGRAMS']) && $ssh_user !== '') {
    activity_log('ui_command', ['type' => 'ssh_list_programs', 'ip' => $robot_ip, 'ssh_user' => $ssh_user, 'ssh_port' => $ssh_port]);

    $res = sshListPrograms($robot_ip, $ssh_port, $ssh_user, $ssh_pass, $ssh_path_programs);
    if ($res['ok']) $program_list = $res['programs'];
    else $ssh_list_err = $res['error'];
}

function jointInputValueDeg(string $key, ?array $currentDeg, int $idx): string {
    if (isset($_POST[$key]) && $_POST[$key] !== '') return (string)$_POST[$key];
    return $currentDeg ? sprintf('%.3f', $currentDeg[$idx]) : '';
}
function fmtDeg(?array $j, int $idx): string { return ($j && isset($j[$idx])) ? sprintf('%.2f', $j[$idx]) : '-'; }
function fmtTcp(?array $t, int $idx): string {
    if (!$t || !isset($t[$idx])) return '-';
    if ($idx <= 2) return sprintf('%.2f', $t[$idx] * 1000);
    return sprintf('%.2f', rad2deg_custom((float)$t[$idx]));
}

$coord_mode_ui = (string)($_POST['coord_mode'] ?? 'tool');
$abs_keep_ui = true;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $abs_keep_ui = isset($_POST['abs_keep_rot']);
}

$flashEstop = (string)($_SESSION['flash_estop'] ?? '');
$flashEstopDetails = (string)($_SESSION['flash_estop_details'] ?? '');
unset($_SESSION['flash_estop'], $_SESSION['flash_estop_details']);
?>
<!doctype html>
<html lang="hr">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">

    <title>Upravljanje Robotom</title>
    <style>
        :root { --primary: #2f66ff; --danger: #d32f2f; --success: #18a957; --bg: #f0f2f5; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0056b3; margin: 0; padding: 20px; color: #333; }
        .okvir { max-width: 850px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 25px; box-shadow: 0 10px 30px rgba(0,0,0,0.2); }
        .topbar { display: flex; justify-content: space-between; border-bottom: 1px solid #eee; padding-bottom: 15px; margin-bottom: 20px; }
        .sekcija-naslov { margin: 25px 0 10px; font-size: 1.1em; border-left: 4px solid var(--primary); padding-left: 10px; color: #1a1a1a; }
        .statusbox { background: #f8faff; border: 1px solid #dbe3f0; border-radius: 8px; padding: 15px; margin-bottom: 20px; }
        .statusgrid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 15px; margin-top: 15px; }
        .statuscard { background: #fff; border: 1px solid #edf2f7; padding: 12px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.02); }
        .badge { padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: bold; }
        .badge-ok { background: #e6f4ea; color: #1e7e34; }
        .badge-bad { background: #fce8e6; color: #c5221f; }
        .ipbox { background: #f1f3f4; padding: 15px; border-radius: 8px; margin-bottom: 15px; }
        input[type="text"], input[type="number"], input[type="password"] { border: 1px solid #ddd; padding: 8px; border-radius: 6px; margin: 5px 0; font-size: 16px; }
        input[type="submit"], button { background: var(--primary); color: #fff; border: none; padding: 10px 15px; border-radius: 6px; cursor: pointer; transition: 0.2s; font-size: 16px; }
        input[type="submit"]:hover { opacity: 0.9; transform: translateY(-1px); }
        .gumb-stop { background: var(--danger) !important; }
        .gumb-start { background: var(--success) !important; }
        .mono { font-family: 'Consolas', monospace; color: #0056b3; font-weight: bold; }
        .poruka { background: #333; color: #fff; padding: 15px; border-radius: 8px; margin: 15px 0; white-space: pre-wrap; font-size: 13px; }
        .estop-wrap { position: fixed; right: 30px; top: 50%; transform: translateY(-50%); text-align: center; z-index: 1000; }
        .estop-btn { width: 100px; height: 100px; border-radius: 50%; background: var(--danger); border: 4px solid #fff; color: #fff; font-weight: bold; font-size: 20px; cursor: pointer; box-shadow: 0 5px 20px rgba(0,0,0,0.4); }
        .estop-btn:active { transform: scale(0.95); }
        .proglist { border: 1px solid #eee; border-radius: 6px; max-height: 150px; overflow-y: auto; background: #fff; margin-top: 10px; }
        .progitem { padding: 8px; border-bottom: 1px solid #f9f9f9; display: flex; justify-content: space-between; align-items: center; }
        .info { font-size: 11px; color: #666; margin-top: 5px; }
        .row6 { display:grid; grid-template-columns: repeat(3, 1fr); gap:10px; }
    </style>
</head>
<body>

<?php if ($flashEstop !== ''): ?>
<div id="estopModal" style="position:fixed; inset:0; background:rgba(0,0,0,0.6); display:flex; align-items:center; justify-content:center; z-index:2000;">
  <div style="width:min(520px, 92vw); background:#fff; border-radius:12px; box-shadow:0 10px 30px rgba(0,0,0,0.35); padding:18px;">
    <div style="font-size:18px; font-weight:700; margin-bottom:10px;"><?= htmlspecialchars($flashEstop) ?></div>

    <?php if ($flashEstopDetails !== ''): ?>
      <div style="background:#f6f7f9; border:1px solid #e6e8ec; border-radius:8px; padding:10px; font-size:12px; white-space:pre-wrap;">
        <?= htmlspecialchars(cleanRobotText($flashEstopDetails)) ?>
      </div>
    <?php endif; ?>

    <div style="margin-top:10px; font-size:12px; color:#666;">
        Refreshajte stranicu za nastavak.
    </div>
  </div>
</div>

<script>
(function(){
  setTimeout(function(){
    window.location.reload();
  }, 3000);
})();
</script>
<?php endif; ?>

<div class="estop-wrap">
    <form method="post" onsubmit="return confirm('SOFT E-STOP: Zaustavi sve?');">
        <button type="submit" name="SOFT_ESTOP" class="estop-btn">STOP</button>
    </form>
    <div style="color:#fff; font-size:12px; margin-top:5px; text-shadow: 1px 1px 2px #000;">E-STOP</div>
</div>

<div class="okvir">
    <div class="topbar">
        <div>Korisnik: <strong><?= htmlspecialchars($_SESSION['username'] ?? 'Admin') ?></strong></div>
        <a href="/logout.php" style="color:var(--danger); text-decoration:none; font-weight:bold;">Odjava</a>
    </div>

    <div class="statusbox">
        <strong>Stanje Robota:</strong>
        <span class="badge <?= $status['dashboard_ok'] ? 'badge-ok' : 'badge-bad' ?>">Dash: <?= $status['dashboard_ok'] ? 'OK' : 'OFF' ?></span>
        <span class="badge <?= $status['realtime_ok'] ? 'badge-ok' : 'badge-bad' ?>">30002: <?= $status['realtime_ok'] ? 'OK' : 'OFF' ?></span>

        <div class="statusgrid">
            <div class="statuscard">
                <small>Program Info</small>
                <div>Mode: <span class="mono"><?= htmlspecialchars($status['robotmode'] ?: '-') ?></span></div>
                <div>Safety: <span class="mono"><?= htmlspecialchars($status['safetymode'] ?: '-') ?></span></div>
                <div>State: <span class="mono"><?= htmlspecialchars($status['program_state'] ?: '-') ?></span></div>
                <div>Running: <span class="mono"><?= htmlspecialchars($status['running'] ?: '-') ?></span></div>
                <div>Loaded: <span class="mono"><?= htmlspecialchars($status['loaded_program'] ?: '-') ?></span></div>
            </div>
            <div class="statuscard">
                <small>Zglobovi (deg)</small>
                <div style="font-size:12px;">
                    J1-J3: <span class="mono"><?= fmtDeg($status['joints_deg'],0) ?>, <?= fmtDeg($status['joints_deg'],1) ?>, <?= fmtDeg($status['joints_deg'],2) ?></span><br>
                    J4-J6: <span class="mono"><?= fmtDeg($status['joints_deg'],3) ?>, <?= fmtDeg($status['joints_deg'],4) ?>, <?= fmtDeg($status['joints_deg'],5) ?></span>
                </div>
            </div>
            <div class="statuscard" style="grid-column: span 2;">
                <small>TCP Pose</small>
                <div>XYZ: <span class="mono"><?= fmtTcp($status['tcp_pose'],0) ?>, <?= fmtTcp($status['tcp_pose'],1) ?>, <?= fmtTcp($status['tcp_pose'],2) ?> mm</span></div>
                <div>Ori: <span class="mono"><?= fmtTcp($status['tcp_pose'],3) ?>, <?= fmtTcp($status['tcp_pose'],4) ?>, <?= fmtTcp($status['tcp_pose'],5) ?> deg</span></div>
            </div>
        </div>
    </div>

    <?php if ($poruka): ?>
        <div id="porukaBox" class="poruka"><?= htmlspecialchars(cleanRobotText($poruka)) ?></div>
    <?php endif; ?>

    <div class="ipbox">
        <form method="post">
            IP: <input type="text" name="robot_ip" value="<?= htmlspecialchars($robot_ip) ?>" style="width:150px">
            <button type="submit" name="SET_ROBOT_IP">Spremi</button>
            <button type="submit" name="RESET_ROBOT_IP" style="background:#666">Reset</button>
        </form>
    </div>

    <div class="ipbox">
        <strong>SSH Programi</strong>
        <form method="post" style="display:grid; grid-template-columns: 1fr 1fr; gap:10px; margin-top:10px;">
            <input type="text" name="ssh_user" placeholder="User" value="<?= htmlspecialchars($ssh_user) ?>">
            <input type="password" name="ssh_pass" placeholder="Pass" value="<?= htmlspecialchars($ssh_pass) ?>">
            <button type="submit" name="SAVE_SSH">Spremi SSH</button>
            <button type="submit" name="LIST_PROGRAMS" class="gumb-start">Osvježi listu</button>
        </form>

        <?php if ($ssh_list_err !== ''): ?>
            <div class="info" style="color:#b00020;"><?= htmlspecialchars($ssh_list_err) ?></div>
        <?php endif; ?>

        <?php if ($program_list): ?>
            <div class="proglist">
                <?php foreach ($program_list as $p): ?>
                    <div class="progitem">
                        <span class="mono"><?= htmlspecialchars($p) ?></span>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

    <form method="post">
        <div class="statusgrid">
            <div class="statuscard">
                <div class="sekcija-naslov">TCP Translacija)</div>
                <input type="submit" name="X_PLUS" value="X+"> <input type="submit" name="X_MINUS" value="X-"> |
                <input type="submit" name="Y_PLUS" value="Y+"> <input type="submit" name="Y_MINUS" value="Y-"> |
                <input type="submit" name="Z_PLUS" value="Z+"> <input type="submit" name="Z_MINUS" value="Z-">
                <div class="info">Napomena: pomak 50mm</div>
            </div>
            <div class="statuscard">
                <div class="sekcija-naslov">TCP Rotacija (deg)</div>
                <input type="submit" name="RX_PLUS" value="Rx+"> <input type="submit" name="RX_MINUS" value="Rx-"> |
                <input type="submit" name="RY_PLUS" value="Ry+"> <input type="submit" name="RY_MINUS" value="Ry-"> |
                <input type="submit" name="RZ_PLUS" value="Rz+"> <input type="submit" name="RZ_MINUS" value="Rz-">
                <div class="info">Napomena: korak: <?= ROT_STEP_DEG ?>°</div>
            </div>
        </div>

        <div class="sekcija-naslov">Kontrola Zglobova (deg)</div>
        <div style="display:flex; flex-wrap:wrap; gap:5px;">
            <?php for($i=1; $i<=6; $i++): ?>
                <div style="border:1px solid #eee; padding:5px; border-radius:5px;">
                    J<?= $i ?>:
                    <input type="submit" name="J<?= $i ?>_PLUS" value="+">
                    <input type="submit" name="J<?= $i ?>_MINUS" value="-">
                    <input type="number" name="j<?= $i ?>_deg" step="0.001" style="width:90px"
                           value="<?= jointInputValueDeg("j{$i}_deg", $status['joints_deg'], $i-1) ?>">
                </div>
            <?php endfor; ?>
        </div>
        <div class="info">Validacija zglobova: raspon [<?= JOINT_DEG_MIN ?>, <?= JOINT_DEG_MAX ?>] deg. Korak gumba: <?= JOINT_STEP_DEG ?>°</div>
        <input type="submit" name="SET_JOINTS_DEG" value="MoveJ (Zglobovi)" class="gumb-start" style="margin-top:10px;">

        <div class="sekcija-naslov">TCP Pomak / Pozicija</div>
        <div class="statuscard">
            <input type="radio" name="coord_mode" value="tool" <?= ($coord_mode_ui === 'tool') ? 'checked' : '' ?>> Tool (Relativno)
            <input type="radio" name="coord_mode" value="abs"  <?= ($coord_mode_ui === 'abs') ? 'checked' : '' ?>> Base (Apsolutno)

            <div class="row6" style="margin-top:10px;">
                <input id="xyz_x_mm" type="number" name="xyz_x_mm" placeholder="X mm" value="<?= htmlspecialchars(postVal('xyz_x_mm')) ?>">
                <input id="xyz_y_mm" type="number" name="xyz_y_mm" placeholder="Y mm" value="<?= htmlspecialchars(postVal('xyz_y_mm')) ?>">
                <input id="xyz_z_mm" type="number" name="xyz_z_mm" placeholder="Z mm" value="<?= htmlspecialchars(postVal('xyz_z_mm')) ?>">

                <input id="rpy_rx_deg" type="number" step="0.001" name="rpy_rx_deg" placeholder="Rx deg" value="<?= htmlspecialchars(postVal('rpy_rx_deg')) ?>">
                <input id="rpy_ry_deg" type="number" step="0.001" name="rpy_ry_deg" placeholder="Ry deg" value="<?= htmlspecialchars(postVal('rpy_ry_deg')) ?>">
                <input id="rpy_rz_deg" type="number" step="0.001" name="rpy_rz_deg" placeholder="Rz deg" value="<?= htmlspecialchars(postVal('rpy_rz_deg')) ?>">
            </div>

            <label>
                <input type="checkbox" name="abs_keep_rot" <?= $abs_keep_ui ? 'checked' : '' ?>>
                Zadrži orijentaciju (vrijedi za Base/Apsolutno)
            </label><br>

            <div id="modeHelp" class="info"></div>

            <input type="submit" name="SET_TCP_MOVE" value="Izvrši TCP pomak" class="gumb-start" style="margin-top:10px;">
        </div>

        <div class="sekcija-naslov">Program</div>
        <input type="text" name="naziv_programa" placeholder="naziv programa" style="width:60%;">
        <input type="submit" name="START_PROGRAM" value="START" class="gumb-start">
        <input type="submit" name="STOP_PROGRAM" value="STOP" class="gumb-stop">
        <div class="info">Validacija programa: dopušteno: slova/brojevi/._- razmak, bez putanja i bez "..".</div>
    </form>
</div>

<script>
(function () {
    document.addEventListener('submit', function () {
        try { sessionStorage.setItem('scrollY', String(window.scrollY || 0)); } catch (e) {}
    }, true);

    window.addEventListener('load', function () {
        try {
            const y = sessionStorage.getItem('scrollY');
            if (y !== null) {
                const n = parseInt(y, 10);
                if (!Number.isNaN(n)) window.scrollTo(0, n);
                sessionStorage.removeItem('scrollY');
            }
        } catch (e) {}
    });
})();
</script>

<script>
(function(){
    const toolRadio = document.querySelector('input[name="coord_mode"][value="tool"]');
    const absRadio  = document.querySelector('input[name="coord_mode"][value="abs"]');

    const x = document.getElementById('xyz_x_mm');
    const y = document.getElementById('xyz_y_mm');
    const z = document.getElementById('xyz_z_mm');

    const rx = document.getElementById('rpy_rx_deg');
    const ry = document.getElementById('rpy_ry_deg');
    const rz = document.getElementById('rpy_rz_deg');

    const keep = document.querySelector('input[name="abs_keep_rot"]');
    const help = document.getElementById('modeHelp');

    function refresh() {
        const isTool = toolRadio && toolRadio.checked;

        if (isTool) {
            x.placeholder  = "Tool dX (mm)";
            y.placeholder  = "Tool dY (mm)";
            z.placeholder  = "Tool dZ (mm)";
            rx.placeholder = "Tool dRx (deg)";
            ry.placeholder = "Tool dRy (deg)";
            rz.placeholder = "Tool dRz (deg)";
            help.textContent = "Tool mod: X/Y/Z su relativni pomaci (mm). Rx/Ry/Rz su relativne rotacije (deg) i mogu biti prazne (tada su 0).";
            if (keep) keep.disabled = true;
        } else {
            x.placeholder  = "Base X (mm)";
            y.placeholder  = "Base Y (mm)";
            z.placeholder  = "Base Z (mm)";
            rx.placeholder = "Base Rx (deg)";
            ry.placeholder = "Base Ry (deg)";
            rz.placeholder = "Base Rz (deg)";
            help.textContent = "Base mod: X/Y/Z su apsolutne koordinate (mm). Ako 'Zadrži orijentaciju' nije označeno, Rx/Ry/Rz moraju biti uneseni (deg).";
            if (keep) keep.disabled = false;
        }
    }

    if (toolRadio) toolRadio.addEventListener('change', refresh);
    if (absRadio)  absRadio.addEventListener('change', refresh);
    if (keep)      keep.addEventListener('change', refresh);

    refresh();
})();
</script>

</body>
</html>
