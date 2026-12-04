<?php

declare(strict_types=1);

/**
 * scripts/monitor.php
 * CLI security log scanner (Section 14).
 * Run manually or via Task Scheduler / cron: php scripts/monitor.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit('Page Not Found');
}

date_default_timezone_set('Asia/Manila');

require_once dirname(__DIR__) . '/app/includes/settings.php';
require_once dirname(__DIR__) . '/app/includes/error_handler.php';

$pdo = require dirname(__DIR__) . '/app/includes/database.php';

$today = date('Y-m-d');
$now   = date('Y-m-d H:i PHT');

// Count total events in last 24 hours
$totalStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM security_logs WHERE created_at >= (NOW() - INTERVAL 24 HOUR)"
);
$totalStmt->execute();
$scannedCount = (int) $totalStmt->fetchColumn();

$findings = [];

// 1. IP over threshold (>= LOGIN_IP_MAX_FAILURES across any usernames in 24h)
$ipStmt = $pdo->prepare(
    "SELECT ip_address, COUNT(*) AS failures, COUNT(DISTINCT COALESCE(username_typed, id_number, 'unknown')) AS usernames
     FROM security_logs
     WHERE event_type IN ('LOGIN_FAILED', 'login_failed')
       AND created_at >= (NOW() - INTERVAL 24 HOUR)
     GROUP BY ip_address
     HAVING failures >= :threshold"
);
$ipStmt->execute(['threshold' => LOGIN_IP_MAX_FAILURES]);
foreach ($ipStmt->fetchAll() as $row) {
    $findings[] = [
        'pattern'  => 'IP over threshold',
        'severity' => 'HIGH',
        'target'   => (string) $row['ip_address'],
        'details'  => sprintf('%d failures, %d usernames', (int) $row['failures'], (int) $row['usernames']),
    ];
}

// 2. Account targeted (one username with failures from 3 or more different IPs)
$acctStmt = $pdo->prepare(
    "SELECT COALESCE(username_typed, id_number) AS target_user, COUNT(DISTINCT ip_address) AS ip_count
     FROM security_logs
     WHERE event_type IN ('LOGIN_FAILED', 'login_failed')
       AND COALESCE(username_typed, id_number) IS NOT NULL
       AND created_at >= (NOW() - INTERVAL 24 HOUR)
     GROUP BY target_user
     HAVING ip_count >= 3"
);
$acctStmt->execute();
foreach ($acctStmt->fetchAll() as $row) {
    $findings[] = [
        'pattern'  => 'Account targeted',
        'severity' => 'MED',
        'target'   => (string) $row['target_user'],
        'details'  => sprintf('failures from %d IPs', (int) $row['ip_count']),
    ];
}

// 3. OTP guessing (5 or more OTP_FAILED for one account within 10 minutes)
$otpStmt = $pdo->prepare(
    "SELECT COALESCE(username_typed, id_number, ip_address) AS target_user, COUNT(*) AS otp_fails
     FROM security_logs
     WHERE event_type IN ('OTP_FAILED', 'otp_failed')
       AND created_at >= (NOW() - INTERVAL 10 MINUTE)
     GROUP BY target_user
     HAVING otp_fails >= 5"
);
$otpStmt->execute();
foreach ($otpStmt->fetchAll() as $row) {
    $findings[] = [
        'pattern'  => 'OTP guessing',
        'severity' => 'MED',
        'target'   => (string) $row['target_user'],
        'details'  => sprintf('%d wrong OTPs in 10 min', (int) $row['otp_fails']),
    ];
}

// 4. Off-hours log-in (LOGIN_SUCCESS between 12:00 AM and 5:00 AM PHT)
$offStmt = $pdo->prepare(
    "SELECT COALESCE(username_typed, id_number, 'unknown') AS target_user, DATE_FORMAT(created_at, '%H:%i') AS login_time
     FROM security_logs
     WHERE event_type IN ('LOGIN_SUCCESS', 'login_success')
       AND created_at >= (NOW() - INTERVAL 24 HOUR)
       AND HOUR(created_at) >= 0 AND HOUR(created_at) < 5"
);
$offStmt->execute();
foreach ($offStmt->fetchAll() as $row) {
    $findings[] = [
        'pattern'  => 'Off-hours log-in',
        'severity' => 'LOW',
        'target'   => (string) $row['target_user'],
        'details'  => sprintf('LOGIN_SUCCESS at %s PHT', (string) $row['login_time']),
    ];
}

$insertFlag = $pdo->prepare(
    "INSERT IGNORE INTO security_flags (pattern_type, severity, target, details, flagged_date)
     VALUES (:pattern, :severity, :target, :details, :flagged_date)"
);

$newWritten    = 0;
$alreadyExists = 0;

echo "IT 107 Monitoring Report  -  {$now}\n";
echo sprintf("Scanned: %s events (last 24 hours)\n", number_format($scannedCount));

foreach ($findings as $f) {
    $insertFlag->execute([
        'pattern'      => $f['pattern'],
        'severity'     => $f['severity'],
        'target'       => $f['target'],
        'details'      => $f['details'],
        'flagged_date' => $today,
    ]);

    if ($insertFlag->rowCount() === 1) {
        $newWritten++;
    } else {
        $alreadyExists++;
    }

    echo sprintf("[%-4s] %-18s %-16s %s\n", $f['severity'], $f['pattern'], $f['target'], $f['details']);
}

if (empty($findings)) {
    echo "No suspicious patterns detected.\n";
}

echo sprintf("New flags written: %d      Already flagged today: %d\n", $newWritten, $alreadyExists);
