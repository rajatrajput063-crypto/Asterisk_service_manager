<?php
/*
 * Standalone PHP Asterisk Server Manager.
 * Put this file beside the project's data/ directory, or set ASM_DB_PATH.
 * Requires PHP 7.4+, PDO_SQLITE, OpenSSL, and the PHP SSH2 extension.
 */

if (php_sapi_name() !== 'cli') {
    session_name('asm_php_session');
    session_set_cookie_params(0, '/', '', (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'), true);
    session_start();
} else { $_SESSION = array(); }

function h($value) { return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
function av($array, $key, $default = null) { return isset($array[$key]) ? $array[$key] : $default; }
function postv($key, $default = '') { return isset($_POST[$key]) ? $_POST[$key] : $default; }
function getv($key, $default = '') { return isset($_GET[$key]) ? $_GET[$key] : $default; }
function envv($name, $default = null) {
    $v = getenv($name);
    if ($v !== false) return $v;
    static $fileEnv = null;
    if ($fileEnv === null) {
        $fileEnv = [];
        $envFile = __DIR__ . '/.env';
        if (is_readable($envFile)) {
            foreach (file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                if (preg_match('/^\s*#/', $line) || strpos($line, '=') === false) continue;
                list($k, $value) = explode('=', $line, 2);
                $fileEnv[trim($k)] = trim(trim($value), "\\\"'");
            }
        }
    }
    return isset($fileEnv[$name]) ? $fileEnv[$name] : $default;
}
function fail($message, $code = 400) { http_response_code($code); throw new Exception($message); }
function randbytes_compat($length) { $strong = false; $bytes = openssl_random_pseudo_bytes($length, $strong); if ($bytes === false || !$strong) fail('Secure random generator unavailable.', 500); return $bytes; }
function password_hash_compat($password) { $salt = substr(strtr(base64_encode(randbytes_compat(18)), '+', '.'), 0, 22); return crypt($password, '$2y$12$' . $salt); }
function password_verify_compat($password, $hash) { return crypt($password, $hash) === $hash; }
function constant_time_equal($a, $b) { if (strlen($a) !== strlen($b)) return false; $result = 0; for ($i=0; $i<strlen($a); $i++) $result |= ord($a[$i]) ^ ord($b[$i]); return $result === 0; }

date_default_timezone_set(envv('ASM_TZ', 'Asia/Kolkata'));
$secretText = envv('APP_SECRET', '');
$secret = base64_decode($secretText, true);
if ($secret === false || strlen($secret) !== 32) {
    http_response_code(500);
    exit('APP_SECRET must be base64 for exactly 32 random bytes.');
}
if (!extension_loaded('pdo_sqlite') || !extension_loaded('openssl')) {
    http_response_code(500);
    exit('Required PHP extensions are missing: pdo_sqlite and openssl.');
}

$dbPath = envv('ASM_DB_PATH', __DIR__ . '/data/manager.db');
if (!is_dir(dirname($dbPath)) && !mkdir(dirname($dbPath), 0700, true) && !is_dir(dirname($dbPath))) {
    http_response_code(500); exit('Cannot create database directory.');
}
$dataDir = dirname($dbPath);
if (!is_file($dataDir . '/.htaccess')) { @file_put_contents($dataDir . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n"); }
if (!is_file($dataDir . '/index.html')) { @file_put_contents($dataDir . '/index.html', ''); }
$db = new PDO('sqlite:' . $dbPath, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$db->exec('PRAGMA journal_mode=WAL');
$db->exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'operator', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS servers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 22, ssh_user TEXT NOT NULL, auth_type TEXT NOT NULL, credential TEXT NOT NULL, restart_profile TEXT NOT NULL DEFAULT 'systemd', created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS operations (id INTEGER PRIMARY KEY, server_id INTEGER, server_name TEXT NOT NULL, server_host TEXT NOT NULL, initiated_by TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, error TEXT, transcript TEXT NOT NULL DEFAULT '[]')");

$hasNotesCol = false;
foreach ($db->query('PRAGMA table_info(servers)')->fetchAll(PDO::FETCH_ASSOC) as $col) { if ($col['name'] === 'notes') $hasNotesCol = true; }
if (!$hasNotesCol) $db->exec('ALTER TABLE servers ADD COLUMN notes TEXT');
$hasActionCol = false;
foreach ($db->query('PRAGMA table_info(operations)')->fetchAll(PDO::FETCH_ASSOC) as $col) { if ($col['name'] === 'action') $hasActionCol = true; }
if (!$hasActionCol) $db->exec('ALTER TABLE operations ADD COLUMN action TEXT');
$db->exec("CREATE TABLE IF NOT EXISTS schedules (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, action TEXT NOT NULL, weekday TEXT NOT NULL, run_time TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last_run_date TEXT, last_status TEXT, created_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS alert_state (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS login_attempts (id INTEGER PRIMARY KEY, ip TEXT NOT NULL, at INTEGER NOT NULL)");

if ((int)$db->query('SELECT COUNT(*) FROM users')->fetchColumn() === 0) {
    $bootstrapUser = envv('BOOTSTRAP_ADMIN_USERNAME', 'admin');
    $bootstrapPass = envv('BOOTSTRAP_ADMIN_PASSWORD', '');
    if ($bootstrapPass === '') {
        http_response_code(500);
        exit('No users exist. Set BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD before first use.');
    }
    $q = $db->prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')");
    $q->execute([$bootstrapUser, password_hash_compat($bootstrapPass)]);
}

function csrf_token() {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(randbytes_compat(24));
    return $_SESSION['csrf'];
}
function require_csrf() {
    if (empty($_POST['csrf']) || !constant_time_equal(csrf_token(), (string)$_POST['csrf'])) fail('Invalid request token.', 403);
}
function is_admin() { return isset($_SESSION['role']) && $_SESSION['role'] === 'admin'; }
function logged_in() { return isset($_SESSION['user']); }
function secret_key() {
    $key = base64_decode((string)envv('APP_SECRET', ''), true);
    if ($key === false || strlen($key) !== 32) fail('Invalid APP_SECRET.', 500);
    return $key;
}
function seal_credential($plain) {
    // PHP 5.4 OpenSSL lacks the GCM tag API. Use authenticated AES-256-CBC for PHP-created rows.
    $iv = randbytes_compat(16);
    $data = openssl_encrypt($plain, 'aes-256-cbc', secret_key(), OPENSSL_RAW_DATA, $iv);
    if ($data === false) fail('Could not encrypt SSH credentials.', 500);
    $mac = hash_hmac('sha256', $iv . $data, secret_key(), true);
    return implode('.', ['cbc1', base64_encode($iv), base64_encode($mac), base64_encode($data)]);
}
function open_credential($sealed) {
    $parts = explode('.', $sealed);
    if (count($parts) !== 4 || $parts[0] !== 'cbc1') fail('Credential format is not supported by PHP 5.4. Re-enter this server credential in the PHP dashboard.');
    $iv = base64_decode($parts[1], true); $mac = base64_decode($parts[2], true); $data = base64_decode($parts[3], true);
    if ($iv === false || $mac === false || $data === false || !constant_time_equal(hash_hmac('sha256', $iv . $data, secret_key(), true), $mac)) fail('Stored SSH credential failed integrity verification.', 500);
    $plain = openssl_decrypt($data, 'aes-256-cbc', secret_key(), OPENSSL_RAW_DATA, $iv);
    if ($plain === false) fail('Cannot decrypt SSH credential. Check that APP_SECRET matches the one used to save it.', 500);
    return $plain;
}
function get_server(PDO $db, $id) {
    $q = $db->prepare('SELECT * FROM servers WHERE id=?'); $q->execute([$id]); $s = $q->fetch(PDO::FETCH_ASSOC);
    if (!$s) fail('Server not found.', 404);
    return $s;
}
function ssh_connect_server(array $s) {
    $cred = json_decode(open_credential($s['credential']), true);
    if (!is_array($cred)) fail('Stored SSH credential is invalid.', 500);
    if (!extension_loaded('ssh2')) {
        if ($s['auth_type'] !== 'key' || empty($cred['privateKey'])) fail('This PHP server has no SSH2 extension. Select Private key authentication and save a private key; password authentication needs PHP SSH2.');
        if (!empty($cred['passphrase'])) fail('OpenSSH fallback needs an unencrypted private key because this PHP server has no SSH2 extension.');
        $ssh = is_executable('/usr/bin/ssh') ? '/usr/bin/ssh' : (is_executable('/bin/ssh') ? '/bin/ssh' : '');
        if ($ssh === '') fail('OpenSSH client was not found on this server.');
        $keyFile = tempnam(sys_get_temp_dir(), 'asm-key-');
        if ($keyFile === false) fail('Cannot create temporary SSH key file.', 500);
        chmod($keyFile, 0600);
        if (file_put_contents($keyFile, $cred['privateKey']) === false) { @unlink($keyFile); fail('Cannot write temporary SSH key file.', 500); }
        $knownHosts = envv('ASM_KNOWN_HOSTS', __DIR__ . '/data/php-dashboard/known_hosts');
        if (!is_readable($knownHosts)) { @unlink($keyFile); fail('SSH host key is not pinned. Add and verify this host in the ASM_KNOWN_HOSTS file first.'); }
        return ['backend'=>'openssh', 'ssh'=>$ssh, 'keyFile'=>$keyFile, 'knownHosts'=>$knownHosts, 'server'=>$s];
    }
    $conn = @ssh2_connect($s['host'], (int)$s['port']);
    if (!$conn) fail('Could not connect to SSH host/port.');
    $ok = false;
    if ($s['auth_type'] === 'password' && !empty($cred['password'])) {
        $ok = @ssh2_auth_password($conn, $s['ssh_user'], $cred['password']);
    } elseif ($s['auth_type'] === 'key' && !empty($cred['privateKey']) && !empty($cred['publicKey'])) {
        $tmp = tempnam(sys_get_temp_dir(), 'asm-key-');
        if ($tmp === false) fail('Cannot create a temporary SSH key file.', 500);
        chmod($tmp, 0600); file_put_contents($tmp, $cred['privateKey']);
        $pub = $tmp . '.pub';
        if (!function_exists('ssh2_auth_pubkey_file')) fail('PHP SSH2 public-key authentication is unavailable.', 500);
        file_put_contents($pub, $cred['publicKey']);
        $passphrase = isset($cred['passphrase']) ? $cred['passphrase'] : '';
        $ok = @ssh2_auth_pubkey_file($conn, $s['ssh_user'], $pub, $tmp, $passphrase);
        @unlink($tmp); @unlink($pub);
    }
    if (!$ok) fail('SSH authentication failed.');
    return ['backend'=>'php-ssh2', 'conn'=>$conn];
}
function ssh_run($conn, $command) {
    if (is_array($conn) && $conn['backend'] === 'openssh') {
        $s = $conn['server'];
        $remote = $s['ssh_user'] . '@' . $s['host'];
        $cmd = escapeshellarg($conn['ssh']) . ' -p ' . (int)$s['port'] . ' -i ' . escapeshellarg($conn['keyFile']) .
            ' -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=' . escapeshellarg($conn['knownHosts']) .
            ' -o ConnectTimeout=15 ' . escapeshellarg($remote) . ' ' . escapeshellarg($command) . ' 2>&1';
        $pipes = array();
        $process = proc_open($cmd, array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('pipe','w')), $pipes);
        if (!is_resource($process)) fail('Could not start the OpenSSH client.');
        fclose($pipes[0]); stream_set_blocking($pipes[1], true); stream_set_blocking($pipes[2], true);
        $out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]); fclose($pipes[2]); $status = proc_close($process);
        if ($status !== 0) fail(trim($err . $out));
        return trim($out . $err);
    }
    $stream = @ssh2_exec($conn['conn'], $command);
    if (!$stream) fail('SSH command could not be started.');
    $err = ssh2_fetch_stream($stream, SSH2_STREAM_STDERR);
    stream_set_blocking($stream, true); stream_set_blocking($err, true);
    $outText = stream_get_contents($stream); $errText = stream_get_contents($err);
    fclose($stream); fclose($err);
    // SSH2 does not expose a portable exit code through all supported extension versions.
    if ($errText !== '') fail(trim($errText));
    return trim((string)$outText);
}
function ssh_close_server($conn) {
    if (is_array($conn) && isset($conn['backend']) && $conn['backend'] === 'openssh') { @unlink($conn['keyFile']); return; }
    if (is_array($conn) && isset($conn['conn']) && function_exists('ssh2_disconnect')) @ssh2_disconnect($conn['conn']);
}
function run_asterisk_test($server) {
    $c = ssh_connect_server($server);
    try { $result = ssh_run($c, 'asterisk -rx "core show version"'); }
    catch (Exception $e) { ssh_close_server($c); throw $e; }
    ssh_close_server($c);
    return $result;
}
function restart_asterisk(PDO $db, $s, $user, $kind = 'restart') {
    $started = gmdate('Y-m-d\TH:i:s\Z'); $start = microtime(true); $events = [];
    $log = function($stage, $detail) use (&$events) { $events[] = ['at'=>gmdate('c'), 'stage'=>$stage, 'detail'=>$detail]; };
    $q = $db->prepare("INSERT INTO operations(server_id,server_name,server_host,initiated_by,status,started_at,action) VALUES(?,?,?,?,?,?,?)");
    $q->execute([$s['id'], $s['name'], $s['host'], $user, 'running', $started, $kind]); $opId = (int)$db->lastInsertId();
    $conn = null;
    try {
        $log('Connecting to server', $s['host']); $conn = ssh_connect_server($s);
        $log('SSH authentication successful', 'Connected');
        $profiles = [
            'systemd' => ['sudo -n systemctl restart asterisk || sudo -n service asterisk restart','sleep 2','asterisk -rx "core show uptime"','asterisk -rx "sip reload" || asterisk -rx "pjsip reload"','asterisk -rx "dialplan reload"','asterisk -rx "core reload"'],
            'core_restart' => ['asterisk -rx "core restart now" || true','sleep 8','asterisk -rx "core show uptime"'],
            'core_restart_convenient' => ['asterisk -rx "core restart when convenient"','echo "Restart scheduled: Asterisk will restart when there are no active calls."'],
            'safe_asterisk' => ['sudo -n pkill -TERM asterisk || true','sleep 2','nohup safe_asterisk >/dev/null 2>&1 &','sleep 4','asterisk -rx "core show uptime"','asterisk -rx "sip reload" || asterisk -rx "pjsip reload"','asterisk -rx "dialplan reload"'],
        ];
        $actions = [
            // 1) Kill: asterisk (aur safe_asterisk) ko turant maar do
            'kill'   => ['pkill -9 asterisk || echo "No asterisk process was running"', 'sleep 1', 'pgrep -l asterisk || echo "Asterisk is stopped"'],
            // 2) Start: safe_asterisk se start (agar pehle se chal raha ho toh dusri copy nahi chalata)
            'start'  => ['if pgrep -x safe_asterisk >/dev/null || pgrep -x asterisk >/dev/null; then echo "Asterisk/safe_asterisk is already running - not starting another copy"; else setsid nohup safe_asterisk >/dev/null 2>&1 </dev/null & echo "safe_asterisk command sent"; fi', 'sleep 10', 'asterisk -rx "core show uptime" || { echo "Asterisk start NAHI hua (control socket nahi mila)"; exit 1; }'],
            // 3) Reload: restart ke bina configuration reload
            'reload' => ['asterisk -rnx "core reload"'],
        ];
        // Force restart = Kill (pkill -9) + Start (safe_asterisk) ek saath
        $actions['force_restart'] = array_merge($actions['kill'], ['sleep 2'], $actions['start']);
        if ($kind !== 'restart' && isset($actions[$kind])) $profile = $actions[$kind];
        elseif ($kind === 'restart' && $s['restart_profile'] === 'force_restart') $profile = $actions['force_restart'];
        else $profile = isset($profiles[$s['restart_profile']]) ? $profiles[$s['restart_profile']] : $profiles['systemd'];
        if ($kind === 'restart' || $kind === 'reload') {
            // Config backup (keeps the newest 10 archives)
            array_unshift($profile, '(mkdir -p /var/backups/asterisk-config && tar czf /var/backups/asterisk-config/etc-asterisk-$(date +%Y%m%d_%H%M%S).tgz -C /etc asterisk && ls -1t /var/backups/asterisk-config/*.tgz | tail -n +11 | xargs -r rm -f && echo "Config backup saved in /var/backups/asterisk-config") 2>&1 || echo "Config backup skipped"');
        }
        foreach ($profile as $command) { $log('Executing', $command); $out = ssh_run($conn, $command); if ($out !== '') $log('Output', substr($out, 0, 1000)); }
        if ($kind !== 'kill') { $log('Check', asterisk_check($conn)); }
        ssh_close_server($conn);
        $conn = null;
        $log(ucfirst($kind) . ' completed successfully', $s['name']);
        $q = $db->prepare("UPDATE operations SET status='success',completed_at=?,duration_ms=?,transcript=? WHERE id=?");
        $q->execute([gmdate('Y-m-d\TH:i:s\Z'), (int)((microtime(true)-$start)*1000), json_encode($events), $opId]);
        return $events;
    } catch (Exception $e) {
        if ($conn !== null) ssh_close_server($conn);
        $log(ucfirst($kind) . ' failed', $e->getMessage());
        $q = $db->prepare("UPDATE operations SET status='failed',completed_at=?,duration_ms=?,error=?,transcript=? WHERE id=?");
        $q->execute([gmdate('Y-m-d\TH:i:s\Z'), (int)((microtime(true)-$start)*1000), $e->getMessage(), json_encode($events), $opId]);
        throw $e;
    }
}

function asterisk_check($conn) {
    try { $up = ssh_run($conn, 'asterisk -rx "core show uptime" 2>&1 || true'); } catch (Exception $e) { return 'Check skipped: ' . $e->getMessage(); }
    if ($up === '' || stripos($up, 'Unable to connect') !== false) return 'WARNING: Asterisk is NOT running';
    $msg = 'Asterisk is running';
    try {
        $p = ssh_run($conn, 'asterisk -rx "sip show peers" 2>&1 | tail -1 || true');
        if (preg_match('/(\d+) sip peers \[Monitored: (\d+) online, (\d+) offline/i', $p, $m)) $msg .= ' - SIP peers: ' . $m[2] . ' online / ' . $m[3] . ' offline (of ' . $m[1] . ')';
    } catch (Exception $e) { }
    return $msg;
}
function server_metrics($s) {
    $c = ssh_connect_server($s);
    try { $out = ssh_run($c, "export LC_ALL=C; uptime; top -bn1 | grep -i 'cpu(s)'; free -m | head -2; df -P / | tail -1; asterisk -rx 'core show channels count' 2>&1 || true"); }
    catch (Exception $e) { ssh_close_server($c); throw $e; }
    ssh_close_server($c);
    $r = array('load'=>'N/A','cpu'=>'N/A','uptime'=>'N/A','ram_pct'=>null,'disk_pct'=>null,'calls'=>null,'channels'=>null,'asterisk'=>false);
    if (preg_match('/load averages?:\s*([\d.]+)/', $out, $m)) $r['load'] = $m[1];
    if (preg_match('/\bup\s+(.*?),\s+\d+\s+users?/', $out, $m)) $r['uptime'] = trim($m[1]);
    elseif (preg_match('/\bup\s+([^,\n]+(?:,[^,\n]+)?)/', $out, $m)) $r['uptime'] = trim($m[1]);
    if (preg_match('/cpu\(s\).*?(\d+(?:\.\d+)?)\s*%?\s*id/i', $out, $m)) $r['cpu'] = round(100 - (float)$m[1], 1) . '%';
    if (preg_match('/^Mem:\s*(.*)$/m', $out, $m)) {
        $n = preg_split('/\s+/', trim($m[1]));
        if (count($n) >= 2 && (float)$n[0] > 0) {
            $total = (float)$n[0]; $used = (float)$n[1];
            if (stripos($out, 'available') !== false && isset($n[5])) $used = $total - (float)$n[5];
            elseif (isset($n[4]) && isset($n[5])) $used = $used - (float)$n[4] - (float)$n[5];
            $r['ram_pct'] = (int)round(max(0, $used) * 100 / $total);
        }
    }
    if (preg_match('/(\d+)%\s+\/\s*$/m', $out, $m)) $r['disk_pct'] = (int)$m[1];
    if (preg_match('/(\d+) active calls?/i', $out, $m)) { $r['calls'] = (int)$m[1]; $r['asterisk'] = true; }
    if (preg_match('/(\d+) active channels?/i', $out, $m)) { $r['channels'] = (int)$m[1]; $r['asterisk'] = true; }
    return $r;
}
function send_alert($text) {
    $tok = envv('TELEGRAM_BOT_TOKEN', ''); $chat = envv('TELEGRAM_CHAT_ID', '');
    if ($tok !== '' && $chat !== '') {
        $ctx = stream_context_create(array('http'=>array('method'=>'POST','header'=>"Content-type: application/x-www-form-urlencoded\r\n",'content'=>http_build_query(array('chat_id'=>$chat,'text'=>$text)),'timeout'=>10)));
        @file_get_contents('https://api.telegram.org/bot' . $tok . '/sendMessage', false, $ctx);
    }
    $mail = envv('ALERT_EMAIL', '');
    if ($mail !== '') @mail($mail, 'Asterisk Control Room alert', $text);
}
function redirect_flash($notice, $page) { $_SESSION['flash'] = $notice; header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . '?page=' . $page); exit; }

// ---------- command line mode (for cron) ----------
if (php_sapi_name() === 'cli') {
    $arg = isset($argv[1]) ? $argv[1] : '';
    if ($arg === '--run-schedules') {
        $now = time(); $today = date('Y-m-d'); $dow = strtolower(date('D'));
        $rows = $db->query('SELECT * FROM schedules WHERE enabled=1')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $r) {
            if ($r['weekday'] !== 'daily' && $r['weekday'] !== $dow) continue;
            if ($r['last_run_date'] === $today) continue;
            $due = strtotime($today . ' ' . $r['run_time'] . ':00');
            if ($now < $due || $now - $due > 600) continue;
            $db->prepare('UPDATE schedules SET last_run_date=? WHERE id=?')->execute(array($today, $r['id']));
            try { $srv = get_server($db, (int)$r['server_id']); restart_asterisk($db, $srv, 'scheduler', $r['action']); $st = 'success'; }
            catch (Exception $e) { $st = 'failed: ' . substr($e->getMessage(), 0, 150); }
            $db->prepare('UPDATE schedules SET last_status=? WHERE id=?')->execute(array($st, $r['id']));
            echo date('c') . ' schedule #' . $r['id'] . ' ' . $r['action'] . ' -> ' . $st . "\n";
        }
        exit(0);
    }
    if ($arg === '--check-alerts') {
        $rows = $db->query('SELECT * FROM servers ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $srv) {
            $issues = array();
            try {
                $m = server_metrics($srv);
                if (!$m['asterisk']) $issues[] = 'Asterisk is not running';
                if ($m['disk_pct'] !== null && $m['disk_pct'] >= 85) $issues[] = 'Disk ' . $m['disk_pct'] . '%';
                if ($m['ram_pct'] !== null && $m['ram_pct'] >= 85) $issues[] = 'RAM ' . $m['ram_pct'] . '%';
            } catch (Exception $e) { $issues[] = 'Server unreachable: ' . substr($e->getMessage(), 0, 80); }
            $sig = implode('; ', $issues); $key = 'srv_' . $srv['id'];
            $q = $db->prepare('SELECT v FROM alert_state WHERE k=?'); $q->execute(array($key)); $prev = (string)$q->fetchColumn();
            if ($sig !== $prev) {
                if ($sig !== '') { $msg = 'ALERT ' . $srv['name'] . ' (' . $srv['host'] . '): ' . $sig; }
                else { $msg = 'RECOVERED ' . $srv['name'] . ' (' . $srv['host'] . '): all checks OK'; }
                send_alert($msg); echo date('c') . ' ' . $msg . "\n";
                $db->prepare('REPLACE INTO alert_state(k,v) VALUES(?,?)')->execute(array($key, $sig));
            }
        }
        exit(0);
    }
    if ($arg === '--set-password') {
        $un = isset($argv[2]) ? trim($argv[2]) : '';
        if (!preg_match('/^[A-Za-z0-9_.-]{3,40}$/', $un)) { echo "Usage: php asterisk_manager.php --set-password USERNAME [NEWPASSWORD]\n"; exit(1); }
        $pw = isset($argv[3]) ? $argv[3] : '';
        if ($pw === '') { fwrite(STDOUT, 'New password for ' . $un . ': '); $pw = rtrim((string)fgets(STDIN), "\r\n"); }
        if (strlen($pw) < 8) { echo "Password must be at least 8 characters.\n"; exit(1); }
        $q = $db->prepare('SELECT COUNT(*) FROM users WHERE username=?'); $q->execute(array($un));
        if ((int)$q->fetchColumn() > 0) { $db->prepare('UPDATE users SET password_hash=? WHERE username=?')->execute(array(password_hash_compat($pw), $un)); echo "Password updated for $un.\n"; }
        else { $db->prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,'admin')")->execute(array($un, password_hash_compat($pw))); echo "User $un created as admin.\n"; }
        $db->prepare('DELETE FROM login_attempts')->execute();
        exit(0);
    }
    echo "Usage: php asterisk_manager.php --run-schedules | --check-alerts | --set-password USER [PASS]\n"; exit(1);
}

if (logged_in()) {
    if (isset($_SESSION['last']) && time() - $_SESSION['last'] > 8 * 3600) { $_SESSION = array(); session_destroy(); header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?')); exit; }
    $_SESSION['last'] = time();
}
$notice = ''; $error = '';
try {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        require_csrf();
        $action = (string)postv('action', '');
        if ($action === 'login') {
            $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '0.0.0.0';
            $db->prepare('DELETE FROM login_attempts WHERE at < ?')->execute([time() - 600]);
            $lc = $db->prepare('SELECT COUNT(*) FROM login_attempts WHERE ip=?'); $lc->execute([$ip]);
            if ((int)$lc->fetchColumn() >= 5) fail('Too many failed attempts. Try again in 10 minutes.', 429);
            // .env is the source of truth for the main admin: keep the stored hash in sync with BOOTSTRAP_ADMIN_PASSWORD
            $envUser = envv('BOOTSTRAP_ADMIN_USERNAME', 'admin'); $envPass = envv('BOOTSTRAP_ADMIN_PASSWORD', '');
            if ($envPass !== '' && trim((string)postv('username', '')) === $envUser) {
                $eq = $db->prepare('SELECT * FROM users WHERE username=?'); $eq->execute([$envUser]); $er = $eq->fetch(PDO::FETCH_ASSOC);
                if (!$er) { $db->prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')")->execute([$envUser, password_hash_compat($envPass)]); }
                elseif (!password_verify_compat($envPass, $er['password_hash']) || $er['role'] !== 'admin') { $db->prepare("UPDATE users SET password_hash=?, role='admin' WHERE username=?")->execute([password_hash_compat($envPass), $envUser]); }
            }
            $q = $db->prepare('SELECT * FROM users WHERE username=?'); $q->execute([trim((string)postv('username', ''))]); $u = $q->fetch(PDO::FETCH_ASSOC);
            if (!$u || !password_verify_compat((string)postv('password', ''), $u['password_hash'])) { $db->prepare('INSERT INTO login_attempts(ip,at) VALUES(?,?)')->execute([$ip, time()]); fail('Username or password is incorrect.', 401); }
            $db->prepare('DELETE FROM login_attempts WHERE ip=?')->execute([$ip]);
            session_regenerate_id(true); $_SESSION['user']=$u['username']; $_SESSION['role']=$u['role']; $_SESSION['last']=time(); $_SESSION['csrf']=bin2hex(randbytes_compat(24));
            header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?')); exit;
        }
        if ($action === 'logout') { $_SESSION=[]; session_destroy(); header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?')); exit; }
        if (!logged_in()) fail('Please log in first.', 401);
        if ($action === 'top' || $action === 'peers') {
            session_write_close();
            header('Cache-Control: no-store');
            header('Content-Type: application/json; charset=utf-8');
            $res = array('ok'=>false,'error'=>'Unknown error');
            try {
                $server = get_server($db, (int)postv('id', 0));
                if ($action === 'top') {
                    $m = server_metrics($server);
                    $res = array('ok'=>true,'load'=>$m['load'],'cpu'=>$m['cpu'],'uptime'=>$m['uptime'],'ram'=>$m['ram_pct'],'disk'=>$m['disk_pct'],'calls'=>$m['calls'],'asterisk'=>$m['asterisk']);
                } else {
                    $c = ssh_connect_server($server);
                    try { $out = ssh_run($c, 'export LC_ALL=C; asterisk -rx "sip show peers" 2>&1 || true'); } catch (Exception $e) { ssh_close_server($c); throw $e; }
                    ssh_close_server($c);
                    $peers = array();
                    foreach (preg_split('/\r?\n/', $out) as $ln) {
                        if (!preg_match('/^(\S+)\s+(\S+)\s+(D|N|\s)?\s*(D|N|\s)?\s*(\d+|\S*)\s+(?:(?:A|a|\s)\s+)?(OK \(\d+ ms\)|LAGGED \(\d+ ms\)|UNREACHABLE|UNKNOWN|Unmonitored)\s*$/i', trim($ln), $mm) && !preg_match('/^(\S+)\s+(\S+).*\s(OK \(\d+ ms\)|LAGGED \(\d+ ms\)|UNREACHABLE|UNKNOWN|Unmonitored)\s*$/i', trim($ln), $mm)) continue;
                        if (stripos($ln, 'Name/username') === 0) continue;
                        $st = $mm[count($mm)-1];
                        $peers[] = array('name'=>$mm[1],'host'=>$mm[2],'status'=>$st);
                    }
                    $res = array('ok'=>true,'peers'=>$peers,'down'=>stripos($out,'Unable to connect')!==false);
                }
            } catch (Exception $e) { $res = array('ok'=>false,'error'=>substr($e->getMessage(), 0, 300)); }
            $j = @json_encode($res); echo $j !== false ? $j : '{"ok":false,"error":"Bad output"}';
            exit;
        }
        if ($action === 'monitor') {
            session_write_close();
            header('Cache-Control: no-store');
            header('Content-Type: application/json; charset=utf-8');
            $res = array('ok'=>false,'error'=>'Unknown error');
            $conn = null;
            try {
                $server = get_server($db, (int)postv('id', 0));
                $conn = ssh_connect_server($server);
                $commands = array(
                    'uptime' => 'export LC_ALL=C; uptime',
                    'memory' => 'export LC_ALL=C; free -m',
                    'disk' => 'export LC_ALL=C; df -P /',
                    'version' => 'asterisk -rx "core show version" 2>&1',
                    'os' => 'if [ -r /etc/centos-release ]; then cat /etc/centos-release; elif [ -r /etc/redhat-release ]; then cat /etc/redhat-release; elif [ -r /etc/os-release ]; then . /etc/os-release; echo \"${PRETTY_NAME:-Linux}\"; else uname -s; fi'
                );
                $out = array();
                foreach ($commands as $key=>$cmd) {
                    try { $out[$key] = substr(ssh_run($conn, $cmd), 0, 12000); }
                    catch (Exception $ce) { $out[$key] = 'Unavailable: ' . $ce->getMessage(); }
                }
                ssh_close_server($conn); $conn = null;
                $ram = 'N/A'; $ramPct = null;
                if (preg_match('/Mem:\s+(\d+)\s+(\d+)\s+(\d+)/', $out['memory'], $m)) { $ramPct = (int)$m[1] > 0 ? round(((int)$m[2] / (int)$m[1]) * 100, 1) : 0; $ram = number_format(((int)$m[2]) / 1024, 2).' GB / '.number_format(((int)$m[1]) / 1024, 2).' GB'; }
                $disk = 'N/A'; $diskPct = null;
                $diskLines = preg_split('/\r?\n/', trim($out['disk']));
                if (count($diskLines) > 1) { $parts = preg_split('/\s+/', trim($diskLines[count($diskLines)-1])); if (count($parts) >= 6) { $diskPct = (int)rtrim($parts[4], '%'); $disk = number_format(((float)$parts[2]) / 1048576, 2).' GB / '.number_format(((float)$parts[1]) / 1048576, 2).' GB'; } }
                $load = 'N/A'; if (preg_match('/load averages?:\s*([\d.]+)/i', $out['uptime'], $m)) $load=$m[1];
                $versionOutput = trim($out['version']);
                $version = 'Unavailable';
                if (preg_match('/\bAsterisk\s+([^\s]+)/i', $versionOutput, $vm)) $version = 'Asterisk ' . $vm[1];
                $osVersion = trim($out['os']);
                $osLines = preg_split('/\r?\n/', $osVersion);
                $osVersion = isset($osLines[0]) ? trim($osLines[0]) : '';
                if ($osVersion === '' || stripos($osVersion, 'Unavailable:') === 0) $osVersion = 'Unavailable';
                $res = array('ok'=>true,'ram'=>$ram,'ram_pct'=>$ramPct,'disk'=>$disk,'disk_pct'=>$diskPct,'load'=>$load,'version'=>$version,'os_version'=>$osVersion,'uptime'=>$out['uptime'],'alerts'=>array());
                if ($ramPct !== null && $ramPct >= 85) $res['alerts'][]='RAM usage is at or above 85%';
                if ($diskPct !== null && $diskPct >= 85) $res['alerts'][]='Root disk usage is at or above 85%';
            } catch (Exception $e) { if ($conn !== null) ssh_close_server($conn); $res = array('ok'=>false,'error'=>substr($e->getMessage(),0,300)); }
            $j = @json_encode($res); echo $j !== false ? $j : '{"ok":false,"error":"Bad output"}';
            exit;
        }
        if (!is_admin() && !in_array($action, array('test','reload','restart'), true)) fail('Administrator access required.', 403);
        if ($action === 'sched_add') {
            $sid = (int)postv('server_id', 0); get_server($db, $sid);
            $act = (string)postv('sact', ''); $wd = strtolower((string)postv('weekday', 'daily')); $tm = (string)postv('run_time', '');
            if (!in_array($act, array('restart','reload'), true)) fail('Choose Restart or Reload.');
            if (!in_array($wd, array('daily','mon','tue','wed','thu','fri','sat','sun'), true)) fail('Invalid day.');
            if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $tm)) fail('Enter time as HH:MM (24 hour).');
            $db->prepare('INSERT INTO schedules(server_id,action,weekday,run_time,created_by) VALUES(?,?,?,?,?)')->execute(array($sid,$act,$wd,$tm,$_SESSION['user']));
            redirect_flash('Schedule added.', 'schedule');
        }
        if ($action === 'sched_delete') { $db->prepare('DELETE FROM schedules WHERE id=?')->execute(array((int)postv('id',0))); redirect_flash('Schedule deleted.', 'schedule'); }
        if ($action === 'sched_toggle') { $db->prepare('UPDATE schedules SET enabled=1-enabled WHERE id=?')->execute(array((int)postv('id',0))); redirect_flash('Schedule updated.', 'schedule'); }
        if ($action === 'user_add') {
            $un = trim((string)postv('new_user','')); $pw = (string)postv('new_pass',''); $rl = (string)postv('new_role','operator');
            if (!preg_match('/^[A-Za-z0-9_.-]{3,40}$/', $un)) fail('Username: 3-40 letters, numbers, dot, dash or underscore.');
            if (strlen($pw) < 8) fail('Password must be at least 8 characters.');
            if (!in_array($rl, array('admin','operator'), true)) fail('Invalid role.');
            $ex = $db->prepare('SELECT COUNT(*) FROM users WHERE username=?'); $ex->execute(array($un)); if ((int)$ex->fetchColumn() > 0) fail('That username already exists.');
            $db->prepare('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)')->execute(array($un, password_hash_compat($pw), $rl));
            redirect_flash('User ' . $un . ' added.', 'users');
        }
        if ($action === 'user_delete') {
            $uid = (int)postv('id',0); $q = $db->prepare('SELECT username FROM users WHERE id=?'); $q->execute(array($uid)); $un = (string)$q->fetchColumn();
            if ($un === '') fail('User not found.'); if ($un === $_SESSION['user']) fail('You cannot delete your own account.');
            $db->prepare('DELETE FROM users WHERE id=?')->execute(array($uid)); redirect_flash('User deleted.', 'users');
        }
        if ($action === 'trust_host') {
            $server = get_server($db, (int)postv('id', 0));
            if (!function_exists('exec')) fail('PHP exec() is disabled. Add the host key to the known_hosts file manually.');
            $kh = envv('ASM_KNOWN_HOSTS', __DIR__ . '/data/php-dashboard/known_hosts');
            if (!is_dir(dirname($kh))) @mkdir(dirname($kh), 0700, true);
            $scan = array(); $rc = 0;
            exec('ssh-keyscan -T 6 -p ' . (int)$server['port'] . ' ' . escapeshellarg($server['host']) . ' 2>/dev/null', $scan, $rc);
            $keys = array(); foreach ($scan as $ln) { if ($ln !== '' && $ln[0] !== '#') $keys[] = $ln; }
            if (!$keys) fail('Could not read the host key from ' . $server['host'] . ':' . (int)$server['port'] . '. Check network/firewall and that ssh-keyscan is installed.');
            $cur = is_file($kh) ? file_get_contents($kh) : ''; $add = '';
            foreach ($keys as $k) { if (strpos($cur, $k) === false) $add .= $k . "\n"; }
            if ($add !== '' && file_put_contents($kh, $add, FILE_APPEND | LOCK_EX) === false) fail('Cannot write ' . $kh . '. Give the web-server user write access.');
            @chmod($kh, 0644);
            $notice = 'Host key for ' . $server['name'] . ' is now trusted. You can run Test SSH.';
        } elseif ($action === 'save_notes') {
            if (!is_admin()) fail('Administrator access required.', 403);
            $q=$db->prepare('UPDATE servers SET notes=? WHERE id=?'); $q->execute([substr(trim((string)postv('notes','')),0,5000),(int)postv('id',0)]); $notice='Notes saved.';
        } elseif ($action === 'save' || $action === 'delete') {
            if (!is_admin()) fail('Administrator access required.', 403);
            if ($action === 'delete') { $q=$db->prepare('DELETE FROM servers WHERE id=?'); $q->execute([(int)postv('id', 0)]); $notice='Server deleted.'; }
            else {
                $name=trim((string)postv('name','')); $host=trim((string)postv('host','')); $port=(int)postv('port',22); $sshUser=trim((string)postv('ssh_user',''));
                $auth=(string)postv('auth_type','password'); $profile=(string)postv('restart_profile','systemd'); $id=(int)postv('id',0); $notes=substr(trim((string)postv('notes','')),0,5000);
                if ($name==='' || !preg_match('/^[A-Za-z0-9.:-]+$/',$host) || $port<1 || $port>65535 || !preg_match('/^[a-z_][a-z0-9_-]*$/i',$sshUser)) fail('Check server name, host, port, and SSH username.');
                if (!in_array($auth,['password','key'],true) || !in_array($profile,['systemd','safe_asterisk','core_restart','core_restart_convenient','force_restart'],true)) fail('Invalid authentication or restart profile.');
                $credential = $auth==='password' ? ['password'=>(string)postv('password','')] : ['privateKey'=>(string)postv('private_key',''),'publicKey'=>(string)postv('public_key',''),'passphrase'=>(string)postv('passphrase','')];
                $blankCred = ($auth==='password' && $credential['password']==='') || ($auth==='key' && $credential['privateKey']==='' && $credential['publicKey']==='' && $credential['passphrase']==='');
                $sealed = null;
                if ($id && $blankCred) {
                    $q=$db->prepare('SELECT auth_type,credential FROM servers WHERE id=?'); $q->execute([$id]); $old=$q->fetch(PDO::FETCH_ASSOC);
                    if ($old && $old['auth_type']===$auth) $sealed=$old['credential'];
                }
                if ($sealed===null) {
                    if (($auth==='password' && $credential['password']==='') || ($auth==='key' && ($credential['privateKey']==='' || $credential['publicKey']===''))) fail('SSH password or both private and public key are required.');
                    $sealed=seal_credential(json_encode($credential));
                }
                if ($id) { $q=$db->prepare('UPDATE servers SET name=?,host=?,port=?,ssh_user=?,auth_type=?,credential=?,restart_profile=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=?'); $q->execute([$name,$host,$port,$sshUser,$auth,$sealed,$profile,$notes,$id]); $notice='Server updated.'; }
                else { $q=$db->prepare('INSERT INTO servers(name,host,port,ssh_user,auth_type,credential,restart_profile,notes) VALUES(?,?,?,?,?,?,?,?)'); $q->execute([$name,$host,$port,$sshUser,$auth,$sealed,$profile,$notes]); $notice='Server added.'; }
            }
        } elseif (in_array($action,['test','restart','kill','start','reload'],true)) {
            $server=get_server($db,(int)postv('id',0));
            if ($action==='test') $notice=run_asterisk_test($server);
            else {
                $events = restart_asterisk($db,$server,(string)$_SESSION['user'],$action);
                $outs = []; foreach ($events as $ev) { if ($ev['stage'] === 'Output' || $ev['stage'] === 'Check') $outs[] = $ev['detail']; }
                $labels = ['restart'=>'Restart','kill'=>'Kill','start'=>'Start','reload'=>'Reload'];
                $notice = $labels[$action] . ' completed.';
            }
        }
    }
} catch (Exception $e) { $error=$e->getMessage(); }

if (isset($_SESSION['flash'])) { if ($notice === '' && $error === '') $notice = (string)$_SESSION['flash']; unset($_SESSION['flash']); }
$servers=$db->query('SELECT id,name,host,port,ssh_user,auth_type,restart_profile,notes FROM servers ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
$page = (string)getv('page', 'home');
if (!in_array($page, ['home','add','history','servers','overview','trunks','schedule','users'], true)) $page = 'home';
$requestedPage = max(1, (int)getv('p', 1));
$perPage = 10;
$historyTotal = (int)$db->query('SELECT COUNT(*) FROM operations')->fetchColumn();
$historyPages = max(1, (int)ceil($historyTotal / $perPage));
$historyPageNum = min($requestedPage, $historyPages);
$offset = ($historyPageNum - 1) * $perPage;
$qHistory = $db->prepare('SELECT id,server_name,server_host,action,initiated_by,status,started_at,completed_at,duration_ms,error FROM operations ORDER BY id DESC LIMIT ? OFFSET ?');
$qHistory->bindValue(1, $perPage, PDO::PARAM_INT); $qHistory->bindValue(2, $offset, PDO::PARAM_INT); $qHistory->execute();
$history = $qHistory->fetchAll(PDO::FETCH_ASSOC);
$serverTotal = count($servers); $serverPages = max(1, (int)ceil($serverTotal / $perPage));
$serverPageNum = min($requestedPage, $serverPages);
$serverOffset = ($serverPageNum - 1) * $perPage;
$serverPageRows = array_slice($servers, $serverOffset, $perPage);
$last = $db->query('SELECT server_name,action,status FROM operations ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
$selected=(int)(isset($_POST['id']) && ctype_digit((string)$_POST['id']) ? $_POST['id'] : getv('server', isset($servers[0]['id']) ? $servers[0]['id'] : 0));
$fx = ($error === '' && $notice !== '' && isset($action) && in_array($action, ['test','restart','kill','start','reload'], true));
$edit=null; if(isset($_GET['edit']) && is_admin()) { $edit=get_server($db,(int)$_GET['edit']); }
// Optional: put wallpaper.jpg / .png / .webp beside this file to use your own picture
$wp=''; foreach(array('wallpaper.jpg','wallpaper.jpeg','wallpaper.png','wallpaper.webp') as $wf) { if(is_file(__DIR__.'/'.$wf)) { $wp=$wf; break; } }
?>
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Asterisk Control Room</title><script>try{var d=document.documentElement;d.setAttribute('data-theme',localStorage.getItem('asm_theme')||'dark');d.setAttribute('data-wp',localStorage.getItem('asm_wp')||'net');}catch(e){}</script>
<style>
:root{--bg:#0b0f1a;--s1:#121828;--s2:#182036;--line:#26314d;--txt:#e9eefc;--mut:#8b98b8;--acc:#6c8cff;--acc2:#22d3ee;--ok:#34d399;--bad:#fb7185;--warn:#fbbf24;--r:16px}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;color:var(--txt);font:15px/1.5 Inter,"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;background-color:#070b1a;min-height:100vh;
background-image:url("data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 1600 900%22 preserveAspectRatio=%22xMidYMid slice%22%3E%3Cline x1=%22518%22 y1=%22135%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22518%22 y1=%22135%22 x2=%22544%22 y2=%2247%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%221041%22 y1=%2265%22 x2=%22876%22 y2=%2256%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%221041%22 y1=%2265%22 x2=%221081%22 y2=%2248%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.22%22 stroke-width=%221%22/%3E%3Cline x1=%221041%22 y1=%2265%22 x2=%22982%22 y2=%22133%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.15%22 stroke-width=%221%22/%3E%3Cline x1=%22857%22 y1=%22329%22 x2=%22923%22 y2=%22357%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.17%22 stroke-width=%221%22/%3E%3Cline x1=%22857%22 y1=%22329%22 x2=%221022%22 y2=%22335%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22857%22 y1=%22329%22 x2=%22725%22 y2=%22269%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.07%22 stroke-width=%221%22/%3E%3Cline x1=%22857%22 y1=%22329%22 x2=%22927%22 y2=%22410%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%22857%22 y1=%22329%22 x2=%22942%22 y2=%22236%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%2259%22 y2=%22390%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.17%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%22243%22 y2=%22440%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%2262%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%2297%22 y2=%22631%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%2236%22 y2=%22415%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.18%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%22128%22 y2=%22404%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.19%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%226%22 y2=%22377%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%2292%22 y1=%22456%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%2259%22 y1=%22390%22 x2=%22243%22 y2=%22440%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%2259%22 y1=%22390%22 x2=%2236%22 y2=%22415%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.23%22 stroke-width=%221%22/%3E%3Cline x1=%2259%22 y1=%22390%22 x2=%22128%22 y2=%22404%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.18%22 stroke-width=%221%22/%3E%3Cline x1=%2259%22 y1=%22390%22 x2=%226%22 y2=%22377%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.20%22 stroke-width=%221%22/%3E%3Cline x1=%2259%22 y1=%22390%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%22198%22 y2=%22200%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%22230%22 y2=%22106%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%2295%22 y2=%22185%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%22268%22 y2=%22105%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%22206%22 y2=%22222%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%2299%22 y2=%2260%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.24%22 stroke-width=%221%22/%3E%3Cline x1=%22111%22 y1=%2281%22 x2=%220%22 y2=%22136%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22493%22 y2=%22734%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22840%22 y2=%22787%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22668%22 y2=%22681%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.19%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22758%22 y2=%22597%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22617%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22625%22 y2=%22784%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.18%22 stroke-width=%221%22/%3E%3Cline x1=%22679%22 y1=%22744%22 x2=%22574%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22230%22 y2=%22106%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%2295%22 y2=%22185%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22268%22 y2=%22105%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22206%22 y2=%22222%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.25%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22281%22 y2=%22208%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%2299%22 y2=%2260%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%22198%22 y1=%22200%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%221003%22 y1=%22852%22 x2=%22840%22 y2=%22787%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%221003%22 y1=%22852%22 x2=%221035%22 y2=%22893%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.20%22 stroke-width=%221%22/%3E%3Cline x1=%221003%22 y1=%22852%22 x2=%22879%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%22923%22 y1=%22357%22 x2=%221022%22 y2=%22335%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22923%22 y1=%22357%22 x2=%221088%22 y2=%22384%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22923%22 y1=%22357%22 x2=%22927%22 y2=%22410%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.20%22 stroke-width=%221%22/%3E%3Cline x1=%22923%22 y1=%22357%22 x2=%22942%22 y2=%22236%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%221562%22 y1=%2241%22 x2=%221568%22 y2=%22106%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.18%22 stroke-width=%221%22/%3E%3Cline x1=%221562%22 y1=%2241%22 x2=%221532%22 y2=%22135%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%221373%22 y1=%22260%22 x2=%221400%22 y2=%22282%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.23%22 stroke-width=%221%22/%3E%3Cline x1=%221373%22 y1=%22260%22 x2=%221315%22 y2=%22256%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.19%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%2295%22 y2=%22185%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%22268%22 y2=%22105%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.22%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%22206%22 y2=%22222%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%22281%22 y2=%22208%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%2299%22 y2=%2260%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%22230%22 y1=%22106%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%22493%22 y1=%22734%22 x2=%22668%22 y2=%22681%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22493%22 y1=%22734%22 x2=%22617%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22493%22 y1=%22734%22 x2=%22625%22 y2=%22784%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.07%22 stroke-width=%221%22/%3E%3Cline x1=%22493%22 y1=%22734%22 x2=%22574%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22289%22 y1=%22523%22 x2=%22390%22 y2=%22516%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22289%22 y1=%22523%22 x2=%22243%22 y2=%22440%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%22289%22 y1=%22523%22 x2=%22373%22 y2=%22436%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22289%22 y1=%22523%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%221022%22 y1=%22335%22 x2=%221088%22 y2=%22384%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%221022%22 y1=%22335%22 x2=%221167%22 y2=%22259%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%221022%22 y1=%22335%22 x2=%22927%22 y2=%22410%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%221022%22 y1=%22335%22 x2=%22942%22 y2=%22236%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%22876%22 y1=%2256%22 x2=%22982%22 y2=%22133%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%2295%22 y1=%22185%22 x2=%22206%22 y2=%22222%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%2295%22 y1=%22185%22 x2=%22281%22 y2=%22208%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%2295%22 y1=%22185%22 x2=%2299%22 y2=%2260%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%2295%22 y1=%22185%22 x2=%220%22 y2=%22136%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%2295%22 y1=%22185%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%221088%22 y1=%22384%22 x2=%221167%22 y2=%22259%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%221088%22 y1=%22384%22 x2=%221223%22 y2=%22515%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%221088%22 y1=%22384%22 x2=%221112%22 y2=%22534%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%221088%22 y1=%22384%22 x2=%22927%22 y2=%22410%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22502%22 y1=%22527%22 x2=%22390%22 y2=%22516%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%22502%22 y1=%22527%22 x2=%22617%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%22502%22 y1=%22527%22 x2=%22445%22 y2=%22373%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22502%22 y1=%22527%22 x2=%22373%22 y2=%22436%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22502%22 y1=%22527%22 x2=%22590%22 y2=%22509%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.15%22 stroke-width=%221%22/%3E%3Cline x1=%22725%22 y1=%22269%22 x2=%22627%22 y2=%22359%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%221271%22 y1=%22629%22 x2=%221223%22 y2=%22515%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%221271%22 y1=%22629%22 x2=%221112%22 y2=%22534%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%221271%22 y1=%22629%22 x2=%221310%22 y2=%22777%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%221271%22 y1=%22629%22 x2=%221439%22 y2=%22701%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%221271%22 y1=%22629%22 x2=%221399%22 y2=%22718%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22390%22 y1=%22516%22 x2=%22243%22 y2=%22440%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22390%22 y1=%22516%22 x2=%22445%22 y2=%22373%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22390%22 y1=%22516%22 x2=%22373%22 y2=%22436%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%22840%22 y1=%22787%22 x2=%22879%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.22%22 stroke-width=%221%22/%3E%3Cline x1=%221167%22 y1=%22259%22 x2=%221315%22 y2=%22256%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%221568%22 y1=%22106%22 x2=%221532%22 y2=%22135%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.21%22 stroke-width=%221%22/%3E%3Cline x1=%22668%22 y1=%22681%22 x2=%22758%22 y2=%22597%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22668%22 y1=%22681%22 x2=%22617%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%22668%22 y1=%22681%22 x2=%22625%22 y2=%22784%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%22668%22 y1=%22681%22 x2=%22574%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%22668%22 y1=%22681%22 x2=%22590%22 y2=%22509%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%22243%22 y1=%22440%22 x2=%22128%22 y2=%22404%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22243%22 y1=%22440%22 x2=%22373%22 y2=%22436%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%22243%22 y1=%22440%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%22243%22 y1=%22440%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%2262%22 y1=%22601%22 x2=%2297%22 y2=%22631%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.21%22 stroke-width=%221%22/%3E%3Cline x1=%2262%22 y1=%22601%22 x2=%2236%22 y2=%22415%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%2262%22 y1=%22601%22 x2=%2294%22 y2=%22691%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%2262%22 y1=%22601%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%2262%22 y1=%22601%22 x2=%2240%22 y2=%22786%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%221223%22 y1=%22515%22 x2=%221112%22 y2=%22534%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%221400%22 y1=%22282%22 x2=%221315%22 y2=%22256%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.15%22 stroke-width=%221%22/%3E%3Cline x1=%22927%22 y1=%22410%22 x2=%22942%22 y2=%22236%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%22927%22 y1=%22410%22 x2=%22824%22 y2=%22555%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%221343%22 y1=%22850%22 x2=%221310%22 y2=%22777%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%221343%22 y1=%22850%22 x2=%221439%22 y2=%22701%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%221343%22 y1=%22850%22 x2=%221399%22 y2=%22718%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.07%22 stroke-width=%221%22/%3E%3Cline x1=%22758%22 y1=%22597%22 x2=%22617%22 y2=%22601%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.07%22 stroke-width=%221%22/%3E%3Cline x1=%22758%22 y1=%22597%22 x2=%22590%22 y2=%22509%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.00%22 stroke-width=%221%22/%3E%3Cline x1=%22758%22 y1=%22597%22 x2=%22824%22 y2=%22555%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%2297%22 y1=%22631%22 x2=%2294%22 y2=%22691%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.19%22 stroke-width=%221%22/%3E%3Cline x1=%2297%22 y1=%22631%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.15%22 stroke-width=%221%22/%3E%3Cline x1=%2297%22 y1=%22631%22 x2=%2240%22 y2=%22786%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%221035%22 y1=%22893%22 x2=%22879%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22617%22 y1=%22601%22 x2=%22625%22 y2=%22784%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22617%22 y1=%22601%22 x2=%22590%22 y2=%22509%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%2236%22 y1=%22415%22 x2=%22128%22 y2=%22404%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%2236%22 y1=%22415%22 x2=%226%22 y2=%22377%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.21%22 stroke-width=%221%22/%3E%3Cline x1=%2236%22 y1=%22415%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%22268%22 y1=%22105%22 x2=%22206%22 y2=%22222%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.08%22 stroke-width=%221%22/%3E%3Cline x1=%22268%22 y1=%22105%22 x2=%22281%22 y2=%22208%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.13%22 stroke-width=%221%22/%3E%3Cline x1=%22268%22 y1=%22105%22 x2=%2299%22 y2=%2260%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.02%22 stroke-width=%221%22/%3E%3Cline x1=%22268%22 y1=%22105%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.17%22 stroke-width=%221%22/%3E%3Cline x1=%2294%22 y1=%22691%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.07%22 stroke-width=%221%22/%3E%3Cline x1=%2294%22 y1=%22691%22 x2=%2240%22 y2=%22786%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%22206%22 y1=%22222%22 x2=%22281%22 y2=%22208%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.17%22 stroke-width=%221%22/%3E%3Cline x1=%22206%22 y1=%22222%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%22206%22 y1=%22222%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%22625%22 y1=%22784%22 x2=%22574%22 y2=%22795%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.20%22 stroke-width=%221%22/%3E%3Cline x1=%22128%22 y1=%22404%22 x2=%226%22 y2=%22377%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22128%22 y1=%22404%22 x2=%22165%22 y2=%22570%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22128%22 y1=%22404%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%221310%22 y1=%22777%22 x2=%221439%22 y2=%22701%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.06%22 stroke-width=%221%22/%3E%3Cline x1=%221310%22 y1=%22777%22 x2=%221399%22 y2=%22718%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%22445%22 y1=%22373%22 x2=%22373%22 y2=%22436%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.14%22 stroke-width=%221%22/%3E%3Cline x1=%22445%22 y1=%22373%22 x2=%22627%22 y2=%22359%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Cline x1=%22445%22 y1=%22373%22 x2=%22403%22 y2=%22312%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.17%22 stroke-width=%221%22/%3E%3Cline x1=%22281%22 y1=%22208%22 x2=%22334%22 y2=%22146%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.16%22 stroke-width=%221%22/%3E%3Cline x1=%22281%22 y1=%22208%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.03%22 stroke-width=%221%22/%3E%3Cline x1=%22281%22 y1=%22208%22 x2=%22403%22 y2=%22312%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22373%22 y1=%22436%22 x2=%22403%22 y2=%22312%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%22942%22 y1=%22236%22 x2=%22982%22 y2=%22133%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.12%22 stroke-width=%221%22/%3E%3Cline x1=%226%22 y1=%22377%22 x2=%22162%22 y2=%22327%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.04%22 stroke-width=%221%22/%3E%3Cline x1=%22590%22 y1=%22509%22 x2=%22627%22 y2=%22359%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%221524%22 y1=%22621%22 x2=%221439%22 y2=%22701%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.11%22 stroke-width=%221%22/%3E%3Cline x1=%221524%22 y1=%22621%22 x2=%221399%22 y2=%22718%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.05%22 stroke-width=%221%22/%3E%3Cline x1=%221081%22 y1=%2248%22 x2=%22982%22 y2=%22133%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.09%22 stroke-width=%221%22/%3E%3Cline x1=%221439%22 y1=%22701%22 x2=%221399%22 y2=%22718%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.22%22 stroke-width=%221%22/%3E%3Cline x1=%2299%22 y1=%2260%22 x2=%220%22 y2=%22136%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.10%22 stroke-width=%221%22/%3E%3Cline x1=%22334%22 y1=%22146%22 x2=%22403%22 y2=%22312%22 stroke=%22%237aa2ff%22 stroke-opacity=%220.01%22 stroke-width=%221%22/%3E%3Ccircle cx=%22518%22 cy=%22135%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221041%22 cy=%2265%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22857%22 cy=%22329%22 r=%224%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22857%22 cy=%22329%22 r=%2212%22 fill=%22%2367e8f9%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%2292%22 cy=%22456%22 r=%224%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2292%22 cy=%22456%22 r=%2212%22 fill=%22%2367e8f9%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%2259%22 cy=%22390%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22111%22 cy=%2281%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22679%22 cy=%22744%22 r=%223%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22198%22 cy=%22200%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221003%22 cy=%22852%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22923%22 cy=%22357%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221562%22 cy=%2241%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221373%22 cy=%22260%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22230%22 cy=%22106%22 r=%223%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22493%22 cy=%22734%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22289%22 cy=%22523%22 r=%223%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221022%22 cy=%22335%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22876%22 cy=%2256%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2295%22 cy=%22185%22 r=%223%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221088%22 cy=%22384%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22502%22 cy=%22527%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22725%22 cy=%22269%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22725%22 cy=%22269%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%221271%22 cy=%22629%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22390%22 cy=%22516%22 r=%224%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22390%22 cy=%22516%22 r=%2212%22 fill=%22%2367e8f9%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%22840%22 cy=%22787%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221167%22 cy=%22259%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221568%22 cy=%22106%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22668%22 cy=%22681%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22243%22 cy=%22440%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2262%22 cy=%22601%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221223%22 cy=%22515%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221400%22 cy=%22282%22 r=%224%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221400%22 cy=%22282%22 r=%2212%22 fill=%22%238fb4ff%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%221112%22 cy=%22534%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22927%22 cy=%22410%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22927%22 cy=%22410%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%221343%22 cy=%22850%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22758%22 cy=%22597%22 r=%223%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2297%22 cy=%22631%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221035%22 cy=%22893%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221315%22 cy=%22256%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22617%22 cy=%22601%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2236%22 cy=%22415%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22268%22 cy=%22105%22 r=%224%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22268%22 cy=%22105%22 r=%2212%22 fill=%22%2367e8f9%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%2294%22 cy=%22691%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2294%22 cy=%22691%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%22206%22 cy=%22222%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22625%22 cy=%22784%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22128%22 cy=%22404%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22879%22 cy=%22795%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221310%22 cy=%22777%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221310%22 cy=%22777%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%22445%22 cy=%22373%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22574%22 cy=%22795%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22574%22 cy=%22795%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%221532%22 cy=%22135%22 r=%223%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22281%22 cy=%22208%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22373%22 cy=%22436%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22942%22 cy=%22236%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%226%22 cy=%22377%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22590%22 cy=%22509%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221524%22 cy=%22621%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22824%22 cy=%22555%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221081%22 cy=%2248%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221439%22 cy=%22701%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221399%22 cy=%22718%22 r=%224%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%221399%22 cy=%22718%22 r=%2212%22 fill=%22%238fb4ff%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%22627%22 cy=%22359%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22165%22 cy=%22570%22 r=%223%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2299%22 cy=%2260%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2299%22 cy=%2260%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3Ccircle cx=%22334%22 cy=%22146%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22544%22 cy=%2247%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%220%22 cy=%22136%22 r=%222%22 fill=%22%2367e8f9%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22162%22 cy=%22327%22 r=%222%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%2240%22 cy=%22786%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22982%22 cy=%22133%22 r=%222%22 fill=%22%238fb4ff%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22403%22 cy=%22312%22 r=%224%22 fill=%22%23c4b5fd%22 fill-opacity=%22.75%22/%3E%3Ccircle cx=%22403%22 cy=%22312%22 r=%2212%22 fill=%22%23c4b5fd%22 fill-opacity=%22.12%22/%3E%3C/svg%3E"),radial-gradient(1000px 600px at 12% 8%,rgba(99,102,241,.45),transparent 62%),radial-gradient(900px 620px at 92% 18%,rgba(34,211,238,.30),transparent 60%),radial-gradient(1100px 700px at 55% 105%,rgba(168,85,247,.38),transparent 62%),linear-gradient(160deg,#0a1130 0%,#0d0a2a 55%,#08101f 100%);
background-size:cover,auto,auto,auto,auto;background-attachment:fixed}
header{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;padding:14px 5%;background:rgba(8,12,30,.55);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-bottom:1px solid rgba(140,160,255,.22)}
.mark{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,var(--acc),var(--acc2));display:grid;place-items:center;box-shadow:0 6px 20px rgba(108,140,255,.4)}
.mark svg{width:18px;height:18px}
.brand{font-weight:700;font-size:17px;letter-spacing:.2px}.brand small{display:block;font-weight:500;font-size:12px;color:var(--mut)}
.sp{flex:1}.user{color:var(--mut);font-size:14px}.nav{display:flex;align-items:center;gap:7px;flex-wrap:wrap}.nav a{color:var(--mut);text-decoration:none;border:1px solid var(--line);border-radius:10px;padding:8px 11px;font-size:13px;font-weight:600}.nav a:hover,.nav a.active{color:#fff;border-color:var(--acc);background:rgba(108,140,255,.15)}.pager{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:16px}.pager .muted{font-size:13px}
.wrap{max-width:1120px;margin:28px auto;padding:0 18px}
.card{background:linear-gradient(180deg,rgba(24,32,60,.66),rgba(12,18,38,.60));-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);border:1px solid rgba(140,160,255,.22);border-radius:var(--r);padding:22px;margin-bottom:18px;box-shadow:0 10px 30px rgba(0,0,0,.28)}
.card h2{margin:0 0 4px;font-size:18px;letter-spacing:.2px}.sub{color:var(--mut);margin:0 0 16px;font-size:14px}
.cols{display:grid;grid-template-columns:1.25fr 1fr;gap:18px}.cols .card{margin-bottom:0}.cols{margin-bottom:18px}
label{display:block;color:var(--mut);font-size:12px;font-weight:600;letter-spacing:.5px;text-transform:uppercase;margin:12px 0}
input,select,textarea{display:block;width:100%;margin-top:7px;padding:12px 13px;border-radius:12px;border:1px solid rgba(140,160,255,.25);background:rgba(8,13,32,.72);color:var(--txt);font:inherit;text-transform:none;letter-spacing:0;font-weight:400;outline:none;transition:border .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(108,140,255,.22)}
select.pick{font-size:16px;padding:14px;border-color:#33447a}
textarea{min-height:96px;resize:vertical}
textarea.pad{min-height:210px;font:14px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#0d1322;background-image:repeating-linear-gradient(transparent,transparent 22px,rgba(255,255,255,.035) 22px,rgba(255,255,255,.035) 23px)}
button,.btn{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:12px;background:var(--s2);color:var(--txt);padding:11px 16px;font:inherit;font-weight:600;font-size:14px;text-decoration:none;cursor:pointer;margin:4px 8px 4px 0;transition:transform .12s,background .15s,border-color .15s,box-shadow .15s}
button:hover,.btn:hover{transform:translateY(-1px);border-color:#3b4d80;background:#1d2845}
button:active{transform:scale(.97)}
.dot{width:8px;height:8px;border-radius:50%;background:currentColor;display:inline-block}
.t-test{color:var(--acc2)}.t-start{color:var(--ok)}.t-reload{color:#a78bfa}.t-restart{color:var(--warn)}.t-kill{color:var(--bad)}
.primary{background:linear-gradient(135deg,var(--acc),#4f6df0);border-color:transparent;color:#fff;box-shadow:0 8px 22px rgba(108,140,255,.35)}
.primary:hover{background:linear-gradient(135deg,#7c99ff,#5b78f5);border-color:transparent}
.ghost{background:transparent}.danger{color:var(--bad)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 6px}
.chip{border:1px solid var(--line);background:#0c1220;border-radius:999px;padding:5px 12px;font-size:13px;color:var(--mut)}.chip b{color:var(--txt);font-weight:600}
.actions{display:flex;flex-wrap:wrap;margin-top:10px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px}
.stat{background:linear-gradient(180deg,var(--s1),#0f1524);border:1px solid var(--line);border-radius:var(--r);padding:16px 18px}
.stat .n{font-size:28px;font-weight:700}.stat .l{color:var(--mut);font-size:13px}
.table{overflow:auto}.table table{width:100%;border-collapse:collapse;min-width:680px}
.table th{color:var(--mut);font-size:12px;letter-spacing:.5px;text-transform:uppercase;text-align:left;padding:10px;font-weight:600}
.table td{padding:12px 10px;border-top:1px solid var(--line);vertical-align:top}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700}
.tag.success{background:rgba(52,211,153,.14);color:var(--ok)}.tag.failed{background:rgba(251,113,133,.14);color:var(--bad)}.tag.running{background:rgba(251,191,36,.14);color:var(--warn)}
.inline{display:inline}
.msg{display:flex;gap:12px;padding:14px 16px;border-radius:14px;margin-bottom:16px;overflow-wrap:anywhere;border:1px solid}
.msg.ok{background:rgba(52,211,153,.08);border-color:rgba(52,211,153,.4);animation:rise .4s}
.msg.err{background:rgba(251,113,133,.09);border-color:rgba(251,113,133,.45);animation:shake .45s}
.msg b{display:block}
.login{max-width:420px;margin:12vh auto}
.muted{color:var(--mut)}.note{font-size:13px;color:var(--mut);margin-top:12px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.shown{white-space:pre-wrap;color:#cdd7f2;font:13px/1.6 ui-monospace,Menlo,Consolas,monospace}
/* modal */
dialog{width:min(760px,94vw);max-height:92vh;overflow:auto;border:1px solid var(--line);border-radius:20px;background:#0f1524;color:var(--txt);padding:24px;box-shadow:0 30px 80px rgba(0,0,0,.6)}
dialog::backdrop{background:rgba(3,6,14,.72);backdrop-filter:blur(4px)}
.mh{display:flex;align-items:center;margin-bottom:6px}.mh h2{margin:0;flex:1}
.topout{background:#0a0f1d;border:1px solid var(--line);border-radius:12px;padding:12px;margin:12px 0 0;max-height:340px;overflow:auto;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#cdd7f2;white-space:pre}
label.auto{display:flex;align-items:center;gap:6px;margin:0 8px;text-transform:none;font-size:13px;letter-spacing:0;font-weight:500}label.auto input{width:auto;margin:0}
.led{display:inline-block;width:14px;height:14px;border-radius:50%;margin-right:9px;vertical-align:-2px;background:#6b7280}.led.on{background:#16a34a;box-shadow:0 0 8px rgba(22,163,74,.7)}.led.off{background:#ef4444}
.lt{min-width:0!important}.lt td{font-size:18px;font-weight:600;padding:16px 10px}
/* loading */
#ov{position:fixed;inset:0;display:none;align-items:center;justify-content:center;flex-direction:column;background:rgba(7,10,20,.86);backdrop-filter:blur(8px);z-index:60;text-align:center;padding:24px}
#ov.on{display:flex}
.ring{width:64px;height:64px;border-radius:50%;border:4px solid #25325a;border-top-color:var(--acc2);animation:spin 1s linear infinite}
#ov h2{margin:22px 0 4px}#ov p{color:var(--mut);margin:0}
#ov.success .ring{display:none}
#ov .done-mark{display:none;width:104px;height:104px;border-radius:50%;background:rgba(52,211,153,.14);border:3px solid var(--ok);align-items:center;justify-content:center;color:var(--ok);font-size:68px;font-weight:800;line-height:1;box-shadow:0 0 42px rgba(52,211,153,.22);animation:donePop .35s ease-out}
#ov.success .done-mark{display:flex}
#ov.success h2{font-size:36px;letter-spacing:2px;color:var(--ok);margin-top:22px}
@keyframes donePop{from{opacity:0;transform:scale(.65)}to{opacity:1;transform:scale(1)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes shake{0%,100%{transform:translateX(0)}25%{transform:translateX(-8px)}50%{transform:translateX(8px)}75%{transform:translateX(-5px)}}
@media(max-width:820px){.cols{grid-template-columns:1fr}.stats{grid-template-columns:1fr 1fr 1fr}.grid2{grid-template-columns:1fr}header{padding:12px}.wrap{margin-top:16px}}
@media(prefers-reduced-motion:reduce){#fx{display:none!important}}

.monitor-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:16px}.metric{background:rgba(12,18,40,.55);border:1px solid var(--line);border-radius:12px;padding:14px;min-width:0}.metric span,.metric small{display:block;color:var(--muted);font-size:12px}.metric b{display:block;font-size:19px;margin:7px 0;overflow-wrap:anywhere}.monitor-alerts{margin-top:14px;padding:10px 13px;border:1px solid #b7791f;border-radius:10px;color:var(--warn)}.monitor-details{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:14px}.monitor-details details{border:1px solid var(--line);border-radius:10px;padding:10px}.monitor-details summary{cursor:pointer;font-weight:600}.monitor-details pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:260px;overflow:auto;font-size:11px;color:var(--muted)}@media(max-width:800px){.monitor-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.monitor-details{grid-template-columns:1fr}}@media(max-width:480px){.monitor-grid{grid-template-columns:1fr}}
<?php if($wp): ?>body{background-image:linear-gradient(rgba(5,8,22,.50),rgba(5,8,22,.62)),url('<?=h($wp)?>')!important;background-size:cover!important;background-position:center!important;background-attachment:fixed!important}<?php endif ?>
html[data-wp=aurora] body{background-image:radial-gradient(ellipse at 20% 20%,rgba(34,211,153,.45),transparent 55%),radial-gradient(ellipse at 80% 30%,rgba(108,140,255,.5),transparent 55%),radial-gradient(ellipse at 50% 90%,rgba(190,80,255,.4),transparent 60%),linear-gradient(#050816,#0a1230)!important;background-attachment:fixed!important}
html[data-wp=space] body{background-image:linear-gradient(rgba(5,8,22,.35),rgba(5,8,22,.45)),url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1600 900' preserveAspectRatio='xMidYMid slice'%3E%3Cdefs%3E%3CradialGradient id='a' cx='70%25' cy='30%25' r='60%25'%3E%3Cstop offset='0' stop-color='%235b2a86'/%3E%3Cstop offset='.5' stop-color='%231a1b4b'/%3E%3Cstop offset='1' stop-color='%2303050f'/%3E%3C/radialGradient%3E%3C/defs%3E%3Crect width='1600' height='900' fill='url%28%23a%29'/%3E%3Ccircle cx='663' cy='154' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='98' cy='74' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='1193' cy='59' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='176' cy='444' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='492' cy='92' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1158' cy='126' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1284' cy='596' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='1199' cy='406' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='95' cy='570' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='858' cy='147' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='631' cy='573' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1191' cy='584' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='199' cy='560' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='122' cy='633' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='1393' cy='544' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='953' cy='599' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='613' cy='254' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1597' cy='249' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='614' cy='537' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1493' cy='459' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='149' cy='120' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1550' cy='350' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='863' cy='40' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='1173' cy='808' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='1423' cy='358' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='934' cy='70' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='970' cy='713' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='1497' cy='718' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='1183' cy='697' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1467' cy='395' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='945' cy='363' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='239' cy='505' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='1573' cy='294' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='507' cy='407' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='165' cy='170' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1125' cy='284' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='1126' cy='285' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1398' cy='389' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='169' cy='180' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1348' cy='238' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='1206' cy='186' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='8' cy='149' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='756' cy='624' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1414' cy='879' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='1597' cy='895' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='817' cy='403' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='1299' cy='410' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='137' cy='213' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='225' cy='348' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='0' cy='580' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='207' cy='372' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='425' cy='628' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1299' cy='258' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='745' cy='485' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='999' cy='477' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='638' cy='87' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1535' cy='350' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='1417' cy='165' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='1081' cy='370' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1112' cy='27' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='186' cy='712' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='751' cy='171' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1090' cy='554' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='456' cy='627' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='820' cy='757' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1060' cy='504' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='59' cy='28' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='530' cy='198' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='1480' cy='357' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='451' cy='104' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='402' cy='345' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='1278' cy='624' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='1337' cy='352' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='245' cy='397' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='365' cy='444' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1478' cy='405' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1522' cy='86' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='260' cy='28' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='953' cy='825' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1220' cy='485' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1123' cy='561' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='29' cy='818' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='1534' cy='142' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='432' cy='28' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='599' cy='513' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='667' cy='265' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='124' cy='757' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='1356' cy='597' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='267' cy='544' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1045' cy='19' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1246' cy='4' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='289' cy='484' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='126' cy='333' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1147' cy='58' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='567' cy='43' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='926' cy='575' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='907' cy='333' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='567' cy='463' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='507' cy='715' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='414' cy='860' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='853' cy='124' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='647' cy='74' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='149' cy='217' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1591' cy='158' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='518' cy='140' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1529' cy='96' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='333' cy='683' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1446' cy='441' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='862' cy='200' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='188' cy='739' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='692' cy='567' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1440' cy='18' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1059' cy='638' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='131' cy='115' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='172' cy='271' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1595' cy='185' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='864' cy='869' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='305' cy='549' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='669' cy='91' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='1409' cy='187' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='550' cy='17' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='171' cy='622' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='541' cy='883' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='23' cy='347' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1273' cy='132' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='1453' cy='244' r='0.6' fill='white' opacity='0.40'/%3E%3Ccircle cx='536' cy='51' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='638' cy='643' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='1555' cy='210' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='1024' cy='688' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='710' cy='822' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='75' cy='15' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='1035' cy='564' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='972' cy='251' r='1.8' fill='white' opacity='0.40'/%3E%3Ccircle cx='1348' cy='838' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='1013' cy='559' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='630' cy='704' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='701' cy='203' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='711' cy='55' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='144' cy='640' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='334' cy='56' r='0.6' fill='white' opacity='0.90'/%3E%3Ccircle cx='780' cy='891' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='496' cy='709' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='940' cy='189' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='913' cy='3' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='673' cy='560' r='1.3' fill='white' opacity='0.40'/%3E%3Ccircle cx='70' cy='316' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='374' cy='1' r='1.3' fill='white' opacity='0.70'/%3E%3Ccircle cx='171' cy='486' r='1.3' fill='white' opacity='0.90'/%3E%3Ccircle cx='1343' cy='205' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1589' cy='5' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='183' cy='147' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='85' cy='403' r='0.6' fill='white' opacity='0.70'/%3E%3Ccircle cx='623' cy='644' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1199' cy='541' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1466' cy='802' r='1.8' fill='white' opacity='0.70'/%3E%3Ccircle cx='1475' cy='506' r='0.9' fill='white' opacity='0.70'/%3E%3Ccircle cx='1483' cy='633' r='0.9' fill='white' opacity='0.40'/%3E%3Ccircle cx='1464' cy='525' r='1.8' fill='white' opacity='0.90'/%3E%3Ccircle cx='1435' cy='831' r='0.9' fill='white' opacity='0.90'/%3E%3Ccircle cx='1250' cy='230' r='90' fill='%237aa2ff' opacity='.18'/%3E%3C/svg%3E")!important;background-size:cover!important;background-attachment:fixed!important}
html[data-wp=city] body{background-image:linear-gradient(rgba(5,8,22,.25),rgba(5,8,22,.35)),url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1600 900' preserveAspectRatio='xMidYMid slice'%3E%3Cdefs%3E%3ClinearGradient id='a' x1='0' y1='0' x2='0' y2='1'%3E%3Cstop offset='0' stop-color='%231b1040'/%3E%3Cstop offset='.6' stop-color='%237b2d6b'/%3E%3Cstop offset='1' stop-color='%23f08a5d'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='1600' height='900' fill='url%28%23a%29'/%3E%3Crect x='0' y='522' width='98' height='378' fill='%230c1226'/%3E%3Crect x='80' y='879' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='11' y='598' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='63' y='815' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='8' y='850' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='39' y='531' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='107' y='745' width='101' height='155' fill='%230c1226'/%3E%3Crect x='173' y='817' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='211' y='645' width='104' height='255' fill='%230c1226'/%3E%3Crect x='243' y='712' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='265' y='672' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='253' y='849' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='297' y='817' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='293' y='690' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='300' y='843' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='321' y='490' width='89' height='410' fill='%230c1226'/%3E%3Crect x='388' y='529' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='339' y='852' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='389' y='646' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='386' y='736' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='337' y='740' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='385' y='537' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='361' y='696' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='415' y='673' width='108' height='227' fill='%230c1226'/%3E%3Crect x='432' y='717' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='467' y='714' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='435' y='861' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='484' y='805' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='531' y='699' width='51' height='201' fill='%230c1226'/%3E%3Crect x='568' y='881' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='556' y='743' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='561' y='787' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='558' y='707' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='558' y='808' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='549' y='710' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='588' y='590' width='66' height='310' fill='%230c1226'/%3E%3Crect x='618' y='637' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='621' y='738' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='597' y='744' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='611' y='821' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='617' y='817' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='666' y='497' width='75' height='403' fill='%230c1226'/%3E%3Crect x='718' y='715' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='720' y='575' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='675' y='786' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='702' y='717' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='691' y='635' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='713' y='627' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='707' y='847' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='682' y='834' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='745' y='674' width='54' height='226' fill='%230c1226'/%3E%3Crect x='772' y='876' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='759' y='822' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='756' y='726' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='756' y='763' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='804' y='648' width='73' height='252' fill='%230c1226'/%3E%3Crect x='811' y='847' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='857' y='790' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='827' y='742' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='846' y='748' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='842' y='791' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='889' y='670' width='100' height='230' fill='%230c1226'/%3E%3Crect x='926' y='776' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='952' y='788' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='899' y='786' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='998' y='530' width='87' height='370' fill='%230c1226'/%3E%3Crect x='1054' y='808' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1017' y='652' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1070' y='593' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1009' y='538' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1008' y='868' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1091' y='652' width='58' height='248' fill='%230c1226'/%3E%3Crect x='1104' y='685' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1130' y='809' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1113' y='717' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1131' y='737' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1117' y='825' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1154' y='511' width='80' height='389' fill='%230c1226'/%3E%3Crect x='1175' y='533' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1161' y='618' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1203' y='850' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1176' y='635' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1162' y='875' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1186' y='704' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1211' y='668' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1244' y='675' width='54' height='225' fill='%230c1226'/%3E%3Crect x='1262' y='762' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1279' y='739' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1268' y='710' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1261' y='740' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1253' y='835' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1302' y='579' width='109' height='321' fill='%230c1226'/%3E%3Crect x='1311' y='659' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1315' y='681' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1348' y='644' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1331' y='855' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1393' y='780' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1420' y='725' width='60' height='175' fill='%230c1226'/%3E%3Crect x='1443' y='753' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1433' y='876' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1448' y='812' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1488' y='755' width='55' height='145' fill='%230c1226'/%3E%3Crect x='1528' y='880' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1514' y='809' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1552' y='570' width='51' height='330' fill='%230c1226'/%3E%3Crect x='1583' y='598' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1587' y='610' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1570' y='610' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1575' y='749' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1578' y='719' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3Crect x='1562' y='590' width='6' height='9' fill='%23ffd166' opacity='.8'/%3E%3C/svg%3E")!important;background-size:cover!important;background-attachment:fixed!important}
.tools{display:inline-flex;gap:6px;align-items:center;margin-right:10px}.tools select{padding:7px 8px;border-radius:10px;width:auto}.tools button{padding:7px 11px}.user small{opacity:.7}
.ogrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px;margin-top:14px}.ocard{border:1px solid var(--line);border-radius:14px;padding:14px;background:rgba(10,16,34,.45)}.ocard.bad{border-color:var(--bad);box-shadow:0 0 0 1px var(--bad) inset}.ocard .oh{display:flex;align-items:center;margin-bottom:2px}.orow{display:flex;justify-content:space-between;font-size:13.5px;padding:3px 0;border-top:1px dashed rgba(140,160,255,.14)}.orow span{color:var(--mut)}
html[data-theme=light]{--bg:#eef2fb;--s1:#fff;--s2:#eef1fa;--line:#cdd5ea;--txt:#16203a;--mut:#56628a;--acc:#3b5bdb;--acc2:#0891b2;--ok:#15803d;--bad:#dc2626;--warn:#b45309}
html[data-theme=light] body{color:var(--txt);background-color:#e9eefb}
html[data-theme=light][data-wp=net] body,html[data-theme=light][data-wp=aurora] body{background-image:linear-gradient(rgba(255,255,255,.55),rgba(240,244,255,.7)),radial-gradient(ellipse at 20% 10%,#b8c8ff,transparent 55%),radial-gradient(ellipse at 85% 30%,#a5f3fc,transparent 55%)!important}
html[data-theme=light][data-wp=space] body,html[data-theme=light][data-wp=city] body{filter:none}
html[data-theme=light] .card{background:rgba(255,255,255,.78);border-color:rgba(60,80,160,.2)}
html[data-theme=light] .ocard{background:rgba(255,255,255,.7)}
html[data-theme=light] header{background:rgba(255,255,255,.75)!important}
html[data-theme=light] input,html[data-theme=light] select,html[data-theme=light] textarea{background:#fff;color:var(--txt);border-color:var(--line)}
html[data-theme=light] button,html[data-theme=light] .btn{background:#eef1fa;color:var(--txt)}
html[data-theme=light] button.primary,html[data-theme=light] .btn.primary{color:#fff}
html[data-theme=light] table th,html[data-theme=light] .muted,html[data-theme=light] .sub{color:var(--mut)}
html[data-theme=light] .chip{background:#eef1fa;color:var(--mut)}html[data-theme=light] .chip b{color:var(--txt)}
html[data-theme=light] .metric,html[data-theme=light] .stat{background:rgba(255,255,255,.75);color:var(--txt)}
html[data-theme=light] .msg.ok{background:rgba(22,163,74,.12);color:#14532d}html[data-theme=light] .msg.err{background:rgba(220,38,38,.1);color:#7f1d1d}
html[data-theme=light] code{background:#e3e8f7;color:#16203a;padding:1px 5px;border-radius:5px}
html[data-theme=light] .brand,html[data-theme=light] h2,html[data-theme=light] label{color:var(--txt)}
html[data-theme=light] .nav a{color:var(--txt)}html[data-theme=light] .nav a.active{color:#1e3a8a;font-weight:700;background:rgba(59,91,219,.16)}

/* ---- sidebar layout (design from asterisk_manager_24) ---- */
.layout{display:flex;min-height:100vh}
header.side{position:sticky;top:0;height:100vh;width:250px;flex:0 0 250px;flex-direction:column;align-items:stretch;gap:10px;padding:24px 16px;background:rgba(11,21,38,.82);border-bottom:0;border-right:1px solid var(--line);overflow-y:auto}
header.side .brand{font-size:19px;line-height:1.35;padding:4px 6px 6px}header.side .mark{margin:0 0 4px 6px}
header.side .nav{flex-direction:column;align-items:stretch;gap:4px;flex-wrap:nowrap}
header.side .nav a{border:0;border-radius:9px;padding:11px 13px;font-size:14px;color:#b8c7dc;background:transparent}
header.side .nav a:hover,header.side .nav a.active{background:#1b3151;color:#fff}
header.side .sp{flex:1}header.side .tools{display:flex;margin:0;flex-wrap:wrap}header.side .user{padding:2px 6px}
header.side form.inline button{width:100%}
.layout main.wrap{margin:0;max-width:none;flex:1;min-width:0;padding:26px 30px}
.ptop{display:flex;align-items:center;justify-content:space-between;margin-bottom:22px}.ptop h1{font-size:25px;margin:0}
.layout.nologin header.side{display:none}.layout.nologin main.wrap{max-width:520px;margin:60px auto}
@media(max-width:820px){.layout{display:block}header.side{position:static;height:auto;width:auto;flex-direction:column}.layout main.wrap{padding:18px}header.side .nav{flex-direction:row;flex-wrap:wrap}}
html[data-theme=light] header.side{background:rgba(255,255,255,.85)}html[data-theme=light] header.side .nav a:hover,html[data-theme=light] header.side .nav a.active{background:rgba(59,91,219,.16);color:#1e3a8a}
</style></head><body>
<div class="layout <?= logged_in() ? '' : 'nologin' ?>"><header class="side"><div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12a7 7 0 0 1 14 0"/><path d="M8 12a4 4 0 0 1 8 0"/><circle cx="12" cy="12.5" r="1.2" fill="#fff"/><path d="M12 14v6"/></svg></div><div class="brand">Asterisk Control Room<small>Manage and restart your voice servers</small></div><?php if(logged_in()): ?><nav class="nav"><a class="<?= $page==='home'?'active':'' ?>" href="?">Control Room</a><a class="<?= $page==='overview'?'active':'' ?>" href="?page=overview">Overview</a><a class="<?= $page==='trunks'?'active':'' ?>" href="?page=trunks">SIP Trunks</a><?php if(is_admin()): ?><a class="<?= $page==='add'?'active':'' ?>" href="?page=add">+ Add New Server</a><a class="<?= $page==='schedule'?'active':'' ?>" href="?page=schedule">Schedule</a><?php endif ?><a class="<?= $page==='history'?'active':'' ?>" href="?page=history">History</a><a class="<?= $page==='servers'?'active':'' ?>" href="?page=servers">Show All Configured</a><?php if(is_admin()): ?><a class="<?= $page==='users'?'active':'' ?>" href="?page=users">Users</a><?php endif ?></nav><span class="sp"></span><span class="tools"><button type="button" class="ghost" id="thBtn" title="Dark / light">&#9728;</button><select id="wpSel" title="Wallpaper"><option value="net">Network</option><option value="aurora">Aurora</option><option value="space">Space</option><option value="city">City</option></select><button type="button" class="ghost" id="sndBtn" title="Sound">&#128263;</button></span><span class="user"><?=h($_SESSION['user'])?> <small>(<?=is_admin()?'admin':'operator'?>)</small></span><form method="post" class="inline"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="logout"><button class="ghost">Sign out</button></form><?php endif ?></header>
<div id="ov"><div class="ring"></div><div class="done-mark" aria-hidden="true">✓</div><h2 id="ovt">Working...</h2><p id="ovp">Sending commands over SSH. Please keep this page open.</p></div>
<main class="wrap">
<?php if(logged_in()): $ptitles=array('home'=>'Asterisk Health & Voice Monitor','overview'=>'Overview','trunks'=>'SIP Trunks','schedule'=>'Scheduled Restarts','users'=>'Users','add'=>(isset($edit) && $edit)?'Configure Server':'Add New Server','history'=>'Operation History','servers'=>'All Configured Servers'); ?><div class="ptop"><h1><?=h(isset($ptitles[$page])?$ptitles[$page]:'')?></h1></div><?php endif ?>
<?php if($error!==''): ?><div class="msg err"><div><b>Something went wrong</b><?=h($error)?></div></div><?php endif ?>
<?php if($notice!==''): ?><div class="msg ok" id="okbox" data-fx="<?= $fx ? '1' : '0' ?>"><div><b>Done</b><?=h($notice)?></div></div><?php endif ?>
<?php if(!logged_in()): ?><section class="card login"><h2>Sign in</h2><p class="sub">Enter your credentials to open the control room.</p><form method="post"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="login"><label>Username<input name="username" required autofocus></label><label>Password<input type="password" name="password" required></label><button class="primary">Sign in</button></form></section>
<?php else:
  $cur=null; foreach($servers as $sv){ if((int)$sv['id']===$selected){ $cur=$sv; break; } } if(!$cur && $servers) $cur=$servers[0];
  $last=null; if($cur){ $qLast=$db->prepare('SELECT action,status FROM operations WHERE server_id=? ORDER BY id DESC LIMIT 1'); $qLast->execute([(int)$cur['id']]); $last=$qLast->fetch(PDO::FETCH_ASSOC); }
  $okCount=0; foreach($history as $op){ if($op['status']==='success') $okCount++; }
?>

<?php if($page==='home'): ?>
<div class="cols">
<section class="card"><h2>Control panel <span class="chip" style="font-size:12px;margin-left:8px;vertical-align:middle"><?=count($servers)?> server<?=count($servers)==1?'':'s'?> added</span></h2><p class="sub">Pick a server, then run an action on it. One server at a time.</p>
<?php if(!$servers): ?><p class="muted">No servers yet.</p><?php if(is_admin()): ?><a class="btn primary" href="?page=add">Add your first server</a><?php endif ?><?php else: ?>
<form method="post" id="ctl"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>">
<label>Server<select name="id" id="srv" class="pick"><?php foreach($servers as $sv): ?><option value="<?=h($sv['id'])?>" data-name="<?=h($sv['name'])?>" <?=((int)$sv['id']===$selected)?'selected':''?>><?=h($sv['name'])?> &nbsp;·&nbsp; <?=h($sv['host'])?></option><?php endforeach ?></select></label>
<div class="chips"><span class="chip">Address <b><?=h($cur['host'])?>:<?=h($cur['port'])?></b></span><span class="chip">User <b><?=h($cur['ssh_user'])?></b></span><span class="chip">Restart mode <b><?=h($cur['restart_profile'])?></b></span><?php if($last): ?><span class="chip">Last action <b><?=h(av($last,'action','restart'))?></b> <span class="tag <?=h($last['status'])?>"><?=h($last['status'])?></span></span><?php endif ?></div>
<div class="actions"><button name="action" value="test" class="t-test" data-msg="Testing SSH connection..."><span class="dot"></span>Test SSH</button><button name="action" value="reload" class="t-reload" data-confirm="Reload the Asterisk configuration (core reload)?" data-msg="Reloading configuration..."><span class="dot"></span>Reload</button><button name="action" value="restart" class="t-restart" data-confirm="Restart Asterisk? Active calls may be dropped." data-msg="Restarting Asterisk..."><span class="dot"></span>Restart</button><?php if(is_admin()): ?><button name="action" value="kill" class="t-kill" data-confirm="KILL Asterisk now (pkill -9)? All active calls will be dropped." data-msg="Killing Asterisk processes..."><span class="dot"></span>Kill</button><?php endif ?></div></form><?php endif ?></section>
<section class="card"><div class="mh"><div style="flex:1"><h2>Live load</h2><p class="sub" id="topsub" style="margin:0"><?= $cur ? 'Current status of '.h($cur['name']).' ('.h($cur['host']).')' : 'Add a server to see its load.' ?></p></div><label class="auto"><input type="checkbox" id="topAuto" checked> Auto refresh (5s)</label><button type="button" class="ghost" id="topBtn">Refresh</button></div><div class="table"><table class="lt"><thead><tr><th>Status</th><th>Load Avg</th><th>CPU Usage</th><th>Active Calls</th></tr></thead><tbody><tr><td><span class="led" id="ltLed"></span><span id="ltStatus">Checking...</span></td><td id="ltLoad">-</td><td id="ltCpu">-</td><td id="ltCalls">-</td></tr></tbody></table></div><p class="note" id="ltErr" style="display:none;color:var(--bad)"></p></section>
</div>
<section class="card" id="voiceMonitor"><div class="mh"><div style="flex:1"><h2>Asterisk Health &amp; Voice Monitor</h2><p class="sub" id="monSub" style="margin:0">RAM, disk, Asterisk version and OS version</p></div><label class="auto"><input type="checkbox" id="monAuto" checked> Auto refresh (30s)</label><button type="button" class="ghost" id="monBtn">Refresh now</button></div><div id="monAlerts" class="monitor-alerts" style="display:none"></div><div class="monitor-grid"><div class="metric"><span>RAM Usage</span><b id="mRam">-</b><small id="mRamPct">-</small></div><div class="metric"><span>Root Disk Usage</span><b id="mDisk">-</b><small id="mDiskPct">-</small></div><div class="metric"><span>Asterisk Version</span><b id="mVersion">-</b></div><div class="metric"><span>OS Version</span><b id="mOsVersion">-</b></div></div><div class="monitor-details"><details><summary>Server uptime and load</summary><pre id="mUptime">Waiting for monitor data...</pre></details></div><p class="note" id="monErr" style="display:none;color:var(--bad)"></p></section>
<?php elseif($page==='overview'): ?>
<section class="card"><div class="mh"><div style="flex:1"><h2>Overview</h2><p class="sub" style="margin:0" id="ovSub">All servers at a glance. Refreshes every 30 seconds.</p></div><button type="button" class="ghost" id="ovBtn">Refresh</button></div><div class="msg err" id="ovWarn" style="display:none"><div></div></div>
<div class="ogrid" id="ovGrid"><?php foreach($servers as $svr): ?><div class="ocard" data-id="<?=h($svr['id'])?>" data-name="<?=h($svr['name'])?>"><div class="oh"><span class="led"></span><b><?=h($svr['name'])?></b></div><div class="muted"><?=h($svr['host'])?></div><div class="orow"><span>Status</span><b class="v-st">Checking...</b></div><div class="orow"><span>Load</span><b class="v-load">-</b></div><div class="orow"><span>CPU</span><b class="v-cpu">-</b></div><div class="orow"><span>Calls</span><b class="v-calls">-</b></div><div class="orow"><span>RAM</span><b class="v-ram">-</b></div><div class="orow"><span>Disk</span><b class="v-disk">-</b></div><div class="orow"><span>Uptime</span><b class="v-up">-</b></div></div><?php endforeach ?></div><?php if(!$servers): ?><p class="muted">No servers yet.</p><?php endif ?></section>
<?php elseif($page==='trunks'): ?>
<section class="card"><div class="mh"><div style="flex:1"><h2>SIP Trunks / Peers</h2><p class="sub" style="margin:0" id="trSub">Pick a server to see its SIP peers.</p></div><select id="trSrv"><?php foreach($servers as $svr): ?><option value="<?=h($svr['id'])?>" <?=((int)$svr['id']===$selected)?'selected':''?>><?=h($svr['name'])?> (<?=h($svr['host'])?>)</option><?php endforeach ?></select><input id="trFilter" placeholder="Filter..." style="max-width:160px"><button type="button" class="ghost" id="trBtn">Refresh</button></div><p class="note" id="trErr" style="display:none;color:var(--bad)"></p>
<div class="table"><table><thead><tr><th>Name</th><th>Host</th><th>Status</th></tr></thead><tbody id="trBody"><tr><td colspan="3" class="muted">Loading...</td></tr></tbody></table></div></section>
<?php elseif($page==='schedule'): ?>
<?php if(is_admin()): $scheds=$db->query('SELECT s.*, v.name AS sname FROM schedules s LEFT JOIN servers v ON v.id=s.server_id ORDER BY s.id DESC')->fetchAll(PDO::FETCH_ASSOC); ?>
<section class="card"><h2>Scheduled restarts</h2><p class="sub">Run a Restart or Reload automatically at a fixed time (server time zone: <?=h(date_default_timezone_get())?>, now <?=h(date('H:i'))?>).</p>
<form method="post" class="inline" style="display:flex;gap:10px;flex-wrap:wrap;align-items:end"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="sched_add">
<label>Server<select name="server_id"><?php foreach($servers as $svr): ?><option value="<?=h($svr['id'])?>"><?=h($svr['name'])?></option><?php endforeach ?></select></label>
<label>Action<select name="sact"><option value="restart">Restart</option><option value="reload">Reload</option></select></label>
<label>Day<select name="weekday"><option value="daily">Every day</option><option value="mon">Monday</option><option value="tue">Tuesday</option><option value="wed">Wednesday</option><option value="thu">Thursday</option><option value="fri">Friday</option><option value="sat">Saturday</option><option value="sun">Sunday</option></select></label>
<label>Time (24h)<input name="run_time" placeholder="03:30" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" required style="width:100px"></label><button class="primary">Add schedule</button></form>
<?php if($scheds): ?><div class="table"><table><thead><tr><th>Server</th><th>Action</th><th>When</th><th>Last run</th><th>Enabled</th><th></th></tr></thead><tbody><?php foreach($scheds as $sc): ?><tr><td><?=h($sc['sname'])?></td><td><?=h($sc['action'])?></td><td><?=h($sc['weekday'])?> <?=h($sc['run_time'])?></td><td class="muted"><?=h($sc['last_run_date'])?> <?=h($sc['last_status'])?></td><td><form method="post" class="inline"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="sched_toggle"><input type="hidden" name="id" value="<?=h($sc['id'])?>"><button class="ghost"><?=$sc['enabled']?'On':'Off'?></button></form></td><td><form method="post" class="inline" onsubmit="return confirm('Delete this schedule?')"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="sched_delete"><input type="hidden" name="id" value="<?=h($sc['id'])?>"><button class="danger">Delete</button></form></td></tr><?php endforeach ?></tbody></table></div><?php else: ?><p class="muted">No schedules yet.</p><?php endif ?>
<p class="note">One-time setup on the panel server (add with <code>crontab -e</code> as root):<br><code>* * * * * php <?=h(__FILE__)?> --run-schedules &gt;&gt; /var/log/asm_schedule.log 2&gt;&amp;1</code><br><code>*/5 * * * * php <?=h(__FILE__)?> --check-alerts &gt;&gt; /var/log/asm_alerts.log 2&gt;&amp;1</code><br>Alerts go to Telegram / email when TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID or ALERT_EMAIL are set in .env (alerts fire for: Asterisk down, server unreachable, disk or RAM at 85%+). Cron must run as the same user that owns the data folder.</p></section>
<?php else: ?><section class="card">Administrator access required.</section><?php endif ?>
<?php elseif($page==='users'): ?>
<?php if(is_admin()): $ulist=$db->query('SELECT id,username,role,created_at FROM users ORDER BY username')->fetchAll(PDO::FETCH_ASSOC); ?>
<section class="card"><h2>Users</h2><p class="sub">Admin can do everything. Operator can view, test SSH, reload and restart (Kill, add/edit/delete servers, schedules and users are admin only).</p>
<form method="post" class="inline" style="display:flex;gap:10px;flex-wrap:wrap;align-items:end"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="user_add">
<label>Username<input name="new_user" required></label><label>Password (min 8)<input type="password" name="new_pass" required autocomplete="new-password"></label><label>Role<select name="new_role"><option value="operator">Operator</option><option value="admin">Admin</option></select></label><button class="primary">Add user</button></form>
<div class="table"><table><thead><tr><th>Username</th><th>Role</th><th>Created</th><th></th></tr></thead><tbody><?php foreach($ulist as $u): ?><tr><td><?=h($u['username'])?></td><td><?=h($u['role'])?></td><td class="muted"><?=h($u['created_at'])?></td><td><?php if($u['username']!==$_SESSION['user']): ?><form method="post" class="inline" onsubmit="return confirm('Delete this user?')"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="user_delete"><input type="hidden" name="id" value="<?=h($u['id'])?>"><button class="danger">Delete</button></form><?php endif ?></td></tr><?php endforeach ?></tbody></table></div></section>
<?php else: ?><section class="card">Administrator access required.</section><?php endif ?>
<?php elseif($page==='servers'): ?>
<section class="card"><div class="mh"><div style="flex:1"><h2>All Configured Asterisk Servers</h2><p class="sub" style="margin:0">Showing <?=count($serverPageRows)?> of <?=$serverTotal?> configured servers. 10 servers per page.</p></div><?php if(is_admin()): ?><a class="btn primary" href="?page=add">+ Add New Server</a><?php endif ?></div>
<?php if(!$servers): ?><p class="muted">No configured servers found.</p><?php else: ?><div class="table"><table><thead><tr><th>Name</th><th>Address</th><th>SSH user</th><th>Restart mode</th><th>Notes</th><?php if(is_admin()): ?><th>Actions</th><?php endif ?></tr></thead><tbody><?php foreach($serverPageRows as $svr): ?><tr><td><b><?=h($svr['name'])?></b></td><td><?=h($svr['host'])?>:<?=h($svr['port'])?></td><td><?=h($svr['ssh_user'])?></td><td><?=h($svr['restart_profile'])?></td><td class="muted"><?=h((strlen((string)av($svr,'notes',''))>40?substr((string)av($svr,'notes',''),0,40).'...':(string)av($svr,'notes','')))?></td><?php if(is_admin()): ?><td style="white-space:nowrap"><form method="post" class="inline"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="trust_host"><input type="hidden" name="id" value="<?=h($svr['id'])?>"><button class="ghost" title="Save this server's SSH host key (replaces manual ssh-keyscan)">Trust host key</button></form> <a class="btn" href="?page=add&amp;edit=<?=h($svr['id'])?>">Edit</a><form method="post" class="inline" onsubmit="return confirm('Delete this server from the manager?')"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="<?=h($svr['id'])?>"><button class="danger">Delete</button></form></td><?php endif ?></tr><?php endforeach ?></tbody></table></div><div class="pager"><span class="muted">Page <?=$serverPageNum?> of <?=$serverPages?></span><div><?php if($serverPageNum>1): ?><a class="btn" href="?page=servers&amp;p=<?=$serverPageNum-1?>">Previous</a><?php endif ?><?php if($serverPageNum<$serverPages): ?><a class="btn primary" href="?page=servers&amp;p=<?=$serverPageNum+1?>">Next</a><?php endif ?></div></div><?php endif ?></section>
<?php elseif($page==='history'): ?>
<section class="card"><h2>Operation History</h2><p class="sub">Showing <?=count($history)?> of <?=$historyTotal?> operations. 10 entries per page.</p><?php if(!$history): ?><p class="muted">No operation history found.</p><?php else: ?><div class="table"><table><thead><tr><th>Server</th><th>Action</th><th>By</th><th>Started</th><th>Status</th><th>Duration</th><th>Output / error</th></tr></thead><tbody><?php foreach($history as $op): ?><tr><td><?=h($op['server_name'])?><br><span class="muted"><?=h($op['server_host'])?></span></td><td><?=h(av($op,'action','restart'))?></td><td><?=h($op['initiated_by'])?></td><td><?=h($op['started_at'])?></td><td><span class="tag <?=h($op['status'])?>"><?=h($op['status'])?></span></td><td><?=h($op['duration_ms']===null?'-':number_format(((int)$op['duration_ms'])/1000,1).' s')?></td><td><?=h(av($op,'error',''))?></td></tr><?php endforeach ?></tbody></table></div><div class="pager"><span class="muted">Page <?=$historyPageNum?> of <?=$historyPages?></span><div><?php if($historyPageNum>1): ?><a class="btn" href="?page=history&amp;p=<?=$historyPageNum-1?>">Previous</a><?php endif ?><?php if($historyPageNum<$historyPages): ?><a class="btn primary" href="?page=history&amp;p=<?=$historyPageNum+1?>">Next</a><?php endif ?></div></div><?php endif ?></section>
<?php elseif($page==='add'): ?>
<?php if(is_admin()): ?><section class="card"><h2><?= $edit ? 'Edit Asterisk Server' : 'Add New Asterisk Server' ?></h2><p class="sub">Enter the SSH connection details for this server.</p>
<form method="post" action="<?=h(strtok($_SERVER['REQUEST_URI'],'?'))?>?page=add"><input type="hidden" name="csrf" value="<?=h(csrf_token())?>"><input type="hidden" name="action" value="save"><input type="hidden" name="id" value="<?=h(av($edit,'id',0))?>"><div class="grid2"><label>Server name<input name="name" required maxlength="80" placeholder="e.g. Mumbai-DC-1" value="<?=h(av($edit,'name',''))?>"></label><label>Hostname / IP<input name="host" required placeholder="192.168.x.x" value="<?=h(av($edit,'host',''))?>"></label><label>SSH port<input name="port" type="number" min="1" max="65535" value="<?=h(av($edit,'port',22))?>"></label><label>SSH username<input name="ssh_user" required value="<?=h(av($edit,'ssh_user','asterisk'))?>"></label><label>Authentication<select name="auth_type"><option value="password" <?=(av($edit,'auth_type','password'))==='password'?'selected':''?>>Password</option><option value="key" <?=(av($edit,'auth_type',''))==='key'?'selected':''?>>Private key</option></select></label><label>Restart mode<select name="restart_profile"><option value="systemd" <?=(av($edit,'restart_profile','systemd'))==='systemd'?'selected':''?>>systemd / service</option><option value="safe_asterisk" <?=(av($edit,'restart_profile',''))==='safe_asterisk'?'selected':''?>>safe_asterisk fallback</option><option value="core_restart" <?=(av($edit,'restart_profile',''))==='core_restart'?'selected':''?>>Asterisk CLI: core restart now</option><option value="core_restart_convenient" <?=(av($edit,'restart_profile',''))==='core_restart_convenient'?'selected':''?>>Asterisk CLI: restart when no active calls</option><option value="force_restart" <?=(av($edit,'restart_profile',''))==='force_restart'?'selected':''?>>Force restart: pkill -9 asterisk + safe_asterisk</option></select></label></div>
<label>SSH password<input type="password" name="password" autocomplete="new-password"></label><label>Private key<textarea name="private_key" placeholder="<?= $edit ? 'Leave empty to keep the saved key' : 'Paste the SSH private key (key authentication)' ?>"></textarea></label><label>Matching public key<textarea name="public_key" placeholder="<?= $edit ? 'Leave empty to keep the saved key' : 'Paste the matching .pub key' ?>"></textarea></label><label>Key passphrase<input type="password" name="passphrase"></label><label>Server notes (optional)<textarea name="notes" maxlength="5000" placeholder="Anything worth remembering about this server"><?=h(av($edit,'notes',''))?></textarea></label>
<button class="primary">Save server</button><a class="btn ghost" href="?">Cancel</a><p class="note">When editing, leave the password / key fields empty to keep the saved credentials. Fill them only to replace them. Credentials are stored encrypted with APP_SECRET.</p></form></section><?php else: ?><section class="card">Administrator access required.</section><?php endif ?>


<?php endif ?><?php endif ?></main></div>
<script>
function openAdd(){location.href='?page=add';}
function closeAdd(){location.href='?';}
(function(){
  var sel=document.getElementById('srv'), form=document.getElementById('ctl'), ov=document.getElementById('ov');
  try{ if(sel && !<?= json_encode(isset($_POST['id']) || isset($_GET['server']) || isset($_GET['edit'])) ?>){ var sv=localStorage.getItem('asm_srv'); if(sv && sv!==sel.value){ for(var i=0;i<sel.options.length;i++){ if(sel.options[i].value===sv){ location.replace('?server='+encodeURIComponent(sv)); return; } } } } }catch(e){}
  var ltLoad=document.getElementById('ltLoad');
  if(ltLoad && sel){
    var busy=false, tok=<?= json_encode(csrf_token()) ?>, auto=document.getElementById('topAuto'), led=document.getElementById('ltLed'), st=document.getElementById('ltStatus'), cpuEl=document.getElementById('ltCpu'), errEl=document.getElementById('ltErr');
    var loadTop=function(){ if(busy) return; busy=true; var fd=new FormData(); fd.append('csrf',tok); fd.append('action','top'); fd.append('id',sel.value);
      var x=new XMLHttpRequest(); x.open('POST',location.pathname); x.timeout=40000;
      x.onload=function(){ var r; try{ r=JSON.parse(x.responseText); }catch(e){ r={ok:false,error:'Unexpected response'}; }
        if(r.ok){ led.className='led on'; st.textContent='Online'; ltLoad.textContent=r.load; cpuEl.textContent=r.cpu; var ce=document.getElementById('ltCalls'); ce.textContent=(r.calls===null||r.calls===undefined)?(r.asterisk?'0':'Asterisk down'):r.calls; window.asmCalls=(r.calls===null||r.calls===undefined)?null:r.calls; errEl.style.display='none'; }
        else { led.className='led off'; st.textContent='Offline'; ltLoad.textContent='N/A'; cpuEl.textContent='N/A'; errEl.textContent=r.error||''; errEl.style.display=r.error?'block':'none'; }
        busy=false; };
      x.onerror=x.ontimeout=function(){ led.className='led off'; st.textContent='Offline'; ltLoad.textContent='N/A'; cpuEl.textContent='N/A'; busy=false; };
      x.send(fd); };
    loadTop();
    document.getElementById('topBtn').addEventListener('click',loadTop);
    setInterval(function(){ if(auto.checked && !document.hidden) loadTop(); },5000);
  }

  var mon=document.getElementById('voiceMonitor');
  if(mon && sel){
    var mbusy=false, mtok=<?= json_encode(csrf_token()) ?>, mauto=document.getElementById('monAuto');
    var put=function(id,val){var el=document.getElementById(id);if(el)el.textContent=(val===null||val===undefined||val==='')?'-':String(val);};
    var loadMonitor=function(){if(mbusy)return;mbusy=true;var fd=new FormData();fd.append('csrf',mtok);fd.append('action','monitor');fd.append('id',sel.value);var x=new XMLHttpRequest();x.open('POST',location.pathname);x.timeout=60000;x.onload=function(){var r;try{r=JSON.parse(x.responseText)}catch(e){r={ok:false,error:'Unexpected server response'};}if(!r.ok){put('monErr',r.error||'Monitor request failed');document.getElementById('monErr').style.display='block';mbusy=false;return;}document.getElementById('monErr').style.display='none';put('mRam',r.ram);put('mRamPct',r.ram_pct===null?'-':r.ram_pct+'% used');put('mDisk',r.disk);put('mDiskPct',r.disk_pct===null?'-':r.disk_pct+'% used');put('mVersion',r.version);put('mOsVersion',r.os_version);put('mUptime',r.uptime);var al=document.getElementById('monAlerts');al.innerHTML='';if(r.alerts&&r.alerts.length){al.style.display='block';r.alerts.forEach(function(a){var d=document.createElement('div');d.textContent='• '+a;al.appendChild(d);});}else{al.style.display='none';}put('monSub','Last updated: '+new Date().toLocaleTimeString());mbusy=false;};x.onerror=x.ontimeout=function(){put('monErr','Monitor request timed out or connection failed.');document.getElementById('monErr').style.display='block';mbusy=false;};x.send(fd);};
    document.getElementById('monBtn').addEventListener('click',loadMonitor);loadMonitor();setInterval(function(){if(mauto.checked&&!document.hidden)loadMonitor();},30000);
  }
  if(sel){ sel.addEventListener('change',function(){ try{localStorage.setItem('asm_srv',sel.value);}catch(e){} location.href='?server='+encodeURIComponent(sel.value); }); }
  if(form){
    var clicked=null;
    Array.prototype.forEach.call(form.querySelectorAll('button[name=action]'),function(b){
      b.addEventListener('click',function(e){
        var c=b.getAttribute('data-confirm'), nm=sel.options[sel.selectedIndex].getAttribute('data-name');
        var cn=(window.asmCalls!=null && /restart|kill/i.test(b.value))?'\n\nActive calls right now: '+window.asmCalls:''; if(c && !confirm('Server: '+nm+'\n\n'+c+cn)){ e.preventDefault(); clicked=null; return; }
        clicked=b;
      });
    });
    form.addEventListener('submit',function(){
      if(!clicked) return;
      document.getElementById('ovt').textContent=clicked.getAttribute('data-msg')||'Working...';
      ov.classList.add('on');
    });
  }
  var successBox=document.getElementById('okbox');
  if(successBox && successBox.getAttribute('data-fx')==='1'){
    var doneText=successBox.querySelector('div');
    ov.classList.add('success','on');
    document.getElementById('ovt').textContent='DONE';
    document.getElementById('ovp').textContent=doneText ? doneText.textContent.replace(/^Done\s*/, '') : 'Operation completed successfully.';
    window.setTimeout(function(){ov.classList.remove('on','success');},2600);
  }
})();

(function(){
  var tok=<?= json_encode(csrf_token()) ?>;
  function post(action,id,cb){var fd=new FormData();fd.append('csrf',tok);fd.append('action',action);fd.append('id',id);var x=new XMLHttpRequest();x.open('POST',location.pathname);x.timeout=45000;x.onload=function(){var r;try{r=JSON.parse(x.responseText)}catch(e){r={ok:false,error:'Unexpected response'}}cb(r)};x.onerror=x.ontimeout=function(){cb({ok:false,error:'Timed out'})};x.send(fd);}
  var grid=document.getElementById('ovGrid');
  if(grid){
    var cards=[].slice.call(grid.querySelectorAll('.ocard')), q=[], running=0, bad={};
    var q1=function(c,k){return c.querySelector('.'+k)};
    var warn=function(){var w=document.getElementById('ovWarn'),l=[];for(var k in bad)l.push(bad[k]);if(l.length){w.style.display='flex';w.firstChild.textContent=l.join('  |  ');}else w.style.display='none';};
    var one=function(c,done){var n=c.getAttribute('data-name');post('top',c.getAttribute('data-id'),function(r){var led=c.querySelector('.led'),pb=[];
      if(r.ok){led.className='led '+(r.asterisk?'on':'off');q1(c,'v-st').textContent=r.asterisk?'Asterisk running':'Asterisk DOWN';q1(c,'v-load').textContent=r.load;q1(c,'v-cpu').textContent=r.cpu;q1(c,'v-calls').textContent=r.calls===null?'-':r.calls;q1(c,'v-ram').textContent=r.ram===null?'-':r.ram+'%';q1(c,'v-disk').textContent=r.disk===null?'-':r.disk+'%';q1(c,'v-up').textContent=r.uptime;
        if(!r.asterisk)pb.push('Asterisk down');if(r.disk>=85)pb.push('disk '+r.disk+'%');if(r.ram>=85)pb.push('RAM '+r.ram+'%');}
      else{led.className='led off';q1(c,'v-st').textContent='Offline';pb.push('unreachable');}
      c.classList.toggle('bad',pb.length>0);if(pb.length)bad[n]=n+': '+pb.join(', ');else delete bad[n];warn();done();});};
    var pump=function(){while(running<3&&q.length){var c=q.shift();running++;one(c,function(){running--;pump();});}};
    var all=function(){if(running||q.length)return;q=cards.slice();pump();};
    all();document.getElementById('ovBtn').addEventListener('click',all);setInterval(function(){if(!document.hidden)all();},30000);
  }
  var tb=document.getElementById('trBody');
  if(tb){
    var rows=[],flt=document.getElementById('trFilter'),sel=document.getElementById('trSrv');
    var draw=function(){var f=flt.value.toLowerCase();tb.innerHTML='';var n=0;rows.forEach(function(p){if(f&&(p.name+p.host+p.status).toLowerCase().indexOf(f)<0)return;n++;var tr=document.createElement('tr');var ok=/^OK/.test(p.status);var td=[p.name,p.host,p.status];td.forEach(function(t,i){var d=document.createElement('td');if(i==2){var sp=document.createElement('span');sp.className='tag '+(ok?'success':'failed');sp.textContent=t;d.appendChild(sp);}else d.textContent=t;tr.appendChild(d);});tb.appendChild(tr);});if(!n){tb.innerHTML='<tr><td colspan="3" class="muted">No peers found.</td></tr>';}};
    var load=function(){document.getElementById('trSub').textContent='Loading...';post('peers',sel.value,function(r){var e=document.getElementById('trErr');if(!r.ok){e.textContent=r.error;e.style.display='block';rows=[];draw();document.getElementById('trSub').textContent='Failed';return;}e.style.display=r.down?'block':'none';e.textContent=r.down?'Asterisk is not running on this server.':'';rows=r.peers;draw();var ok=0;rows.forEach(function(p){if(/^OK/.test(p.status))ok++;});document.getElementById('trSub').textContent=ok+' of '+rows.length+' peers OK - updated '+new Date().toLocaleTimeString();});};
    flt.addEventListener('input',draw);sel.addEventListener('change',load);document.getElementById('trBtn').addEventListener('click',load);load();
  }
  // theme / wallpaper / sound
  var H=document.documentElement,g=function(k,d){try{return localStorage.getItem(k)||d}catch(e){return d}},st=function(k,v){try{localStorage.setItem(k,v)}catch(e){}};
  var thB=document.getElementById('thBtn'),wpS=document.getElementById('wpSel'),sB=document.getElementById('sndBtn');
  if(wpS)wpS.value=g('asm_wp','net');
  if(thB)thB.addEventListener('click',function(){var t=H.getAttribute('data-theme')==='light'?'dark':'light';H.setAttribute('data-theme',t);st('asm_theme',t);});
  if(wpS)wpS.addEventListener('change',function(){H.setAttribute('data-wp',wpS.value);st('asm_wp',wpS.value);});
  var snd=g('asm_snd','0')==='1',sb=function(){if(sB)sB.innerHTML=snd?'&#128266;':'&#128263;';};sb();
  if(sB)sB.addEventListener('click',function(){snd=!snd;st('asm_snd',snd?'1':'0');sb();if(snd)beep(880,.12);});
  function beep(f,d){try{var A=window.AudioContext||window.webkitAudioContext,c=new A(),o=c.createOscillator(),gn=c.createGain();o.frequency.value=f;gn.gain.value=.08;o.connect(gn);gn.connect(c.destination);o.start();o.stop(c.currentTime+d);}catch(e){}}
  if(snd){var ok=document.getElementById('okbox'),er=document.querySelector('.msg.err');if(ok&&ok.getAttribute('data-fx')==='1'){beep(660,.12);setTimeout(function(){beep(990,.18)},140);}else if(er&&er.id!=='ovWarn'){beep(220,.35);}}
})();
</script></body></html>
