<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();
sendNoCacheHeaders();
header('Content-Type: application/json; charset=UTF-8');

if (!isLoggedIn()) {
    http_response_code(403);
    echo json_encode([]);
    exit;
}

$pdo = require __DIR__ . '/../app/includes/database.php';

$stmt = $pdo->prepare("SELECT role, account_status FROM users WHERE id_number = :id LIMIT 1");
$stmt->execute(['id' => currentUserId()]);
$userRow = $stmt->fetch();

if (!is_array($userRow) || $userRow['account_status'] !== 'active' || ($userRow['role'] ?? 'user') !== 'admin') {
    logSecurityEvent($pdo, currentUserId(), 'ADMIN_ACCESS_DENIED', 'Non-admin requested admin_dashboard_data.php', (string) ($_SESSION['username'] ?? ''));
    http_response_code(403);
    echo json_encode([]);
    exit;
}

// Filters for recent events
$dateFrom  = isset($_GET['date_from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', (string) $_GET['date_from']) ? (string) $_GET['date_from'] : '';
$dateTo    = isset($_GET['date_to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', (string) $_GET['date_to']) ? (string) $_GET['date_to'] : '';
$eventType = isset($_GET['event_type']) ? trim((string) $_GET['event_type']) : '';
$username  = isset($_GET['username']) ? trim((string) $_GET['username']) : '';
$ipFilter  = isset($_GET['ip']) ? trim((string) $_GET['ip']) : '';

// 1. Today's summary cards
$summary = [
    'login_success' => 0,
    'login_failed'  => 0,
    'locked_now'    => 0,
    'ips_blocked'   => 0,
    'otp_sent'      => 0,
    'otp_failed'    => 0,
    'alerts_sent'   => 0,
];

$todayCounts = $pdo->query(
    "SELECT event_type, COUNT(*) AS total
     FROM security_logs
     WHERE DATE(created_at) = CURDATE()
     GROUP BY event_type"
)->fetchAll();

foreach ($todayCounts as $row) {
    $type  = strtoupper((string) $row['event_type']);
    $count = (int) $row['total'];
    if ($type === 'LOGIN_SUCCESS') $summary['login_success'] += $count;
    if ($type === 'LOGIN_FAILED')  $summary['login_failed']  += $count;
    if ($type === 'OTP_SENT')      $summary['otp_sent']      += $count;
    if ($type === 'OTP_FAILED')    $summary['otp_failed']    += $count;
    if ($type === 'ALERT_EMAIL_SENT') $summary['alerts_sent'] += $count;
}

$summary['locked_now'] = (int) $pdo->query(
    "SELECT COUNT(*) FROM account_login_security WHERE lockout_until > NOW()"
)->fetchColumn();

try {
    $summary['ips_blocked'] = (int) $pdo->query(
        "SELECT COUNT(DISTINCT ip_address) FROM ip_blocks WHERE blocked_until > NOW()"
    )->fetchColumn();
} catch (Throwable $ignored) {
    $summary['ips_blocked'] = 0;
}

// 2. Failed log-ins per hour (last 24 hours)
$hourlyMap = [];
for ($h = 23; $h >= 0; $h--) {
    $ts = time() - ($h * 3600);
    $key = date('Y-m-d H', $ts);
    $hourlyMap[$key] = ['label' => date('H:00', $ts), 'count' => 0];
}

$hourlyRows = $pdo->query(
    "SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H') AS hr, COUNT(*) AS total
     FROM security_logs
     WHERE event_type IN ('LOGIN_FAILED', 'login_failed')
       AND created_at >= (NOW() - INTERVAL 24 HOUR)
     GROUP BY hr"
)->fetchAll();

foreach ($hourlyRows as $row) {
    $k = (string) $row['hr'];
    if (isset($hourlyMap[$k])) {
        $hourlyMap[$k]['count'] = (int) $row['total'];
    }
}

// 3. Top 5 IP addresses by failures (24h)
$topIpsRaw = $pdo->query(
    "SELECT ip_address, COUNT(*) AS failures
     FROM security_logs
     WHERE event_type IN ('LOGIN_FAILED', 'login_failed')
       AND created_at >= (NOW() - INTERVAL 24 HOUR)
     GROUP BY ip_address
     ORDER BY failures DESC
     LIMIT 5"
)->fetchAll();

$blockedIps = [];
try {
    $blockedIps = array_flip(
        $pdo->query("SELECT ip_address FROM ip_blocks WHERE blocked_until > NOW()")->fetchAll(PDO::FETCH_COLUMN)
    );
} catch (Throwable $ignored) {
}

$topIps = [];
foreach ($topIpsRaw as $row) {
    $ip = (string) $row['ip_address'];
    $topIps[] = [
        'ip_address' => $ip,
        'failures'   => (int) $row['failures'],
        'blocked'    => isset($blockedIps[$ip]),
    ];
}

// 4. Flags from monitoring script
$flags = [];
try {
    $flags = $pdo->query(
        "SELECT pattern_type, severity, target, details, flagged_date, created_at
         FROM security_flags
         ORDER BY flag_id DESC
         LIMIT 20"
    )->fetchAll();
} catch (Throwable $ignored) {
}

// 5. Latest 50 events (with prepared filters)
$where  = [];
$params = [];

if ($dateFrom !== '') {
    $where[] = 'DATE(created_at) >= :date_from';
    $params['date_from'] = $dateFrom;
}
if ($dateTo !== '') {
    $where[] = 'DATE(created_at) <= :date_to';
    $params['date_to'] = $dateTo;
}
if ($eventType !== '' && $eventType !== 'ALL') {
    $where[] = 'event_type = :event_type';
    $params['event_type'] = $eventType;
}
if ($username !== '') {
    $where[] = 'username_typed LIKE :username';
    $params['username'] = '%' . $username . '%';
}
if ($ipFilter !== '') {
    $where[] = 'ip_address LIKE :ip';
    $params['ip'] = '%' . $ipFilter . '%';
}

$sql = "SELECT log_id, event_type, username_typed, id_number, ip_address, user_agent, details, created_at
        FROM security_logs";
if ($where) {
    $sql .= ' WHERE ' . implode(' AND ', $where);
}
$sql .= ' ORDER BY log_id DESC LIMIT 50';

$eventsStmt = $pdo->prepare($sql);
$eventsStmt->execute($params);
$events = $eventsStmt->fetchAll();

echo json_encode([
    'summary' => $summary,
    'hourly'  => array_values($hourlyMap),
    'top_ips' => $topIps,
    'flags'   => $flags,
    'events'  => $events,
]);
