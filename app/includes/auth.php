<?php

declare(strict_types=1);

/**
 * app/includes/auth.php
 *
 * Security, encryption, logging, lockout, OTP, and alert helpers.
 */

require_once __DIR__ . '/settings.php';
require_once __DIR__ . '/error_handler.php';

// ==========================================================================
// Small request / session helpers
// ==========================================================================

/**
 * Read a POST value as a plain string (arrays and missing values become '').
 * Passwords must be read with $trim = false so spaces are kept.
 */
function postString(string $key, bool $trim = true): string
{
    $value = $_POST[$key] ?? null;

    if (!is_string($value)) {
        return '';
    }

    return $trim ? trim($value) : $value;
}

/** The visitor's IP address (REMOTE_ADDR only; proxy headers can be forged). */
function clientIp(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';

    return filter_var($ip, FILTER_VALIDATE_IP) !== false ? $ip : '0.0.0.0';
}

/** Remember a one-time message for the next page (e.g. "Account created"). */
function flash(string $key, string $message): void
{
    $_SESSION['flash'][$key] = $message;
}

/** Read and remove a one-time message. Returns '' when there is none. */
function pullFlash(string $key): string
{
    $message = $_SESSION['flash'][$key] ?? '';
    unset($_SESSION['flash'][$key]);

    return is_string($message) ? $message : '';
}

/** "maria@example.com" -> "m****@example.com" */
function maskEmail(string $email): string
{
    $parts = explode('@', $email, 2);

    if (count($parts) !== 2 || $parts[0] === '') {
        return $email;
    }

    return mb_substr($parts[0], 0, 1) . '****@' . $parts[1];
}

/** Build a base URL for links inside alert emails. */
function appBaseUrl(): string
{
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host   = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $dir    = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/public/login.php')), '/');
    return "{$scheme}://{$host}{$dir}";
}

// ==========================================================================
// Encryption at rest (AES-256-CBC with random IV)
// ==========================================================================

function getEncryptionKeyBytes(): string
{
    $config = require dirname(__DIR__, 2) . '/private/config.php';
    $raw = trim((string) ($config['encryption_key'] ?? ''));

    if ($raw === '' || $raw === 'REPLACE_WITH_YOUR_32_BYTE_SECRET_KEY') {
        // Fallback so local testing never crashes if config.php has not added encryption_key yet.
        $raw = (string) ($config['db_name'] ?? 'online_diary_db') . '|' . (string) ($config['smtp_username'] ?? '');
    }

    return hash('sha256', $raw, true);
}

/** Encrypt a sensitive string using AES-256-CBC with a fresh random IV. */
function encryptSensitiveValue(string $plaintext): string
{
    if ($plaintext === '') {
        return '';
    }

    $ivLen = openssl_cipher_iv_length(ENCRYPTION_CIPHER);
    $iv    = random_bytes($ivLen);
    $raw   = openssl_encrypt($plaintext, ENCRYPTION_CIPHER, getEncryptionKeyBytes(), OPENSSL_RAW_DATA, $iv);

    if ($raw === false) {
        throw new RuntimeException('Encryption failed.');
    }

    return 'enc:v1:' . base64_encode($iv . $raw);
}

/** Decrypt a stored value. Plain legacy values without the prefix are returned as-is. */
function decryptSensitiveValue(?string $stored): string
{
    if ($stored === null || $stored === '') {
        return '';
    }

    if (!str_starts_with($stored, 'enc:v1:')) {
        return $stored;
    }

    $decoded = base64_decode(substr($stored, 7), true);
    $ivLen   = openssl_cipher_iv_length(ENCRYPTION_CIPHER);

    if ($decoded === false || strlen($decoded) <= $ivLen) {
        return '';
    }

    $iv         = substr($decoded, 0, $ivLen);
    $ciphertext = substr($decoded, $ivLen);
    $plain      = openssl_decrypt($ciphertext, ENCRYPTION_CIPHER, getEncryptionKeyBytes(), OPENSSL_RAW_DATA, $iv);

    return $plain === false ? '' : $plain;
}

// ==========================================================================
// Activity logging & login throttling
// ==========================================================================

/** Write an append-only row to security_logs. */
function logSecurityEvent(
    PDO $pdo,
    ?string $idNumber,
    string $eventType,
    ?string $details = null,
    ?string $usernameTyped = null
): void {
    try {
        $agent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 500);
        $typed = $usernameTyped !== null && $usernameTyped !== '' ? mb_substr($usernameTyped, 0, 50) : null;

        try {
            $stmt = $pdo->prepare(
                "INSERT INTO security_logs
                    (id_number, username_typed, event_type, ip_address, user_agent, details)
                 VALUES
                    (:id_number, :username_typed, :event_type, :ip_address, :user_agent, :details)"
            );
            $stmt->execute([
                'id_number'      => $idNumber,
                'username_typed' => $typed,
                'event_type'     => $eventType,
                'ip_address'     => clientIp(),
                'user_agent'     => $agent !== '' ? $agent : null,
                'details'        => $details,
            ]);
        } catch (PDOException $columnError) {
            // Backwards compatibility if security_logs lacks username_typed column.
            if ($columnError->getCode() !== '42S22') {
                throw $columnError;
            }
            $stmt = $pdo->prepare(
                "INSERT INTO security_logs
                    (id_number, event_type, ip_address, user_agent, details)
                 VALUES
                    (:id_number, :event_type, :ip_address, :user_agent, :details)"
            );
            $stmt->execute([
                'id_number'  => $idNumber,
                'event_type' => $eventType,
                'ip_address' => clientIp(),
                'user_agent' => $agent !== '' ? $agent : null,
                'details'    => $details,
            ]);
        }
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not write security log');
    }
}

/** Write a row to login_attempts. */
function recordLoginAttempt(PDO $pdo, ?string $idNumber, string $username, bool $wasSuccessful): void
{
    try {
        $stmt = $pdo->prepare(
            "INSERT INTO login_attempts
                (id_number, attempted_username, ip_address, was_successful)
             VALUES
                (:id_number, :username, :ip_address, :was_successful)"
        );

        $stmt->execute([
            'id_number'      => $idNumber,
            'username'       => mb_substr($username, 0, USERNAME_MAX_LENGTH),
            'ip_address'     => clientIp(),
            'was_successful' => $wasSuccessful ? 1 : 0,
        ]);
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not record login attempt');
    }
}

/** True when this IP has active block or >= LOGIN_IP_MAX_FAILURES in the window. */
function isIpBlocked(PDO $pdo): bool
{
    $ip     = clientIp();
    $window = (int) LOGIN_WINDOW_MINUTES;

    try {
        $blockStmt = $pdo->prepare(
            "SELECT COUNT(*) FROM ip_blocks WHERE ip_address = :ip AND blocked_until > NOW()"
        );
        $blockStmt->execute(['ip' => $ip]);
        if ((int) $blockStmt->fetchColumn() > 0) {
            return true;
        }
    } catch (Throwable $ignored) {
        // Table may not exist before SQL migration; fall back to login_attempts check.
    }

    $stmt = $pdo->prepare(
        "SELECT COUNT(*) FROM login_attempts
         WHERE was_successful = 0 AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL {$window} MINUTE)"
    );
    $stmt->execute(['ip' => $ip]);

    return (int) $stmt->fetchColumn() >= LOGIN_IP_MAX_FAILURES;
}

/** Record an IP block in ip_blocks and security_logs when threshold is reached. */
function checkAndRecordIpBlock(PDO $pdo, string $usernameTyped): void
{
    $ip     = clientIp();
    $window = (int) LOGIN_WINDOW_MINUTES;

    $stmt = $pdo->prepare(
        "SELECT COUNT(*) FROM login_attempts
         WHERE was_successful = 0 AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL {$window} MINUTE)"
    );
    $stmt->execute(['ip' => $ip]);
    $failures = (int) $stmt->fetchColumn();

    if ($failures < LOGIN_IP_MAX_FAILURES) {
        return;
    }

    try {
        $exists = $pdo->prepare(
            "SELECT COUNT(*) FROM ip_blocks WHERE ip_address = :ip AND blocked_until > NOW()"
        );
        $exists->execute(['ip' => $ip]);
        if ((int) $exists->fetchColumn() === 0) {
            $minutes = (int) IP_BLOCK_MINUTES;
            $pdo->prepare(
                "INSERT INTO ip_blocks (ip_address, failure_count, blocked_until)
                 VALUES (:ip, :count, DATE_ADD(NOW(), INTERVAL {$minutes} MINUTE))"
            )->execute(['ip' => $ip, 'count' => $failures]);

            logSecurityEvent(
                $pdo,
                null,
                'IP_BLOCKED',
                "IP blocked for {$minutes} minutes after {$failures} failures",
                $usernameTyped
            );
        }
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not record IP block');
    }
}

/** Read the lockout record for a username. */
function getAccountLoginState(PDO $pdo, string $username): array
{
    $stmt = $pdo->prepare(
        "SELECT failed_attempts, lockout_level, lockout_until
         FROM account_login_security WHERE username_key = :username LIMIT 1"
    );
    $stmt->execute(['username' => mb_strtolower(mb_substr($username, 0, USERNAME_MAX_LENGTH))]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    return is_array($row) ? $row : ['failed_attempts' => 0, 'lockout_level' => 0, 'lockout_until' => null];
}

function accountLockoutRemaining(PDO $pdo, string $username): int
{
    $state = getAccountLoginState($pdo, $username);
    if (empty($state['lockout_until'])) {
        return 0;
    }
    $until = strtotime((string) $state['lockout_until']);
    return $until > time() ? $until - time() : 0;
}

/**
 * Record a failed auth attempt and apply progressive lockout tiers (15/30/60s).
 * Returns ['seconds' => int, 'level' => int, 'attempts' => int, 'new_tier' => bool].
 */
function recordAccountFailureDetailed(PDO $pdo, string $username): array
{
    $key = mb_strtolower(mb_substr($username, 0, USERNAME_MAX_LENGTH));
    $pdo->prepare(
        "INSERT INTO account_login_security (username_key, failed_attempts, lockout_level)
         VALUES (:username, 1, 0)
         ON DUPLICATE KEY UPDATE failed_attempts = failed_attempts + 1"
    )->execute(['username' => $key]);

    $state    = getAccountLoginState($pdo, $username);
    $failures = (int) $state['failed_attempts'];

    if ($failures >= 3 && $failures % 3 === 0) {
        $level   = min(3, intdiv($failures, 3));
        $seconds = [
            1 => LOCKOUT_TIER_1_SECONDS,
            2 => LOCKOUT_TIER_2_SECONDS,
            3 => LOCKOUT_TIER_3_SECONDS,
        ][$level];

        $pdo->prepare(
            "UPDATE account_login_security
             SET lockout_level = :level, lockout_until = DATE_ADD(NOW(), INTERVAL {$seconds} SECOND)
             WHERE username_key = :username"
        )->execute(['level' => $level, 'username' => $key]);

        $newTier = in_array($failures, [3, 6, 9], true);
        return ['seconds' => $seconds, 'level' => $level, 'attempts' => $failures, 'new_tier' => $newTier];
    }

    return ['seconds' => 0, 'level' => (int) $state['lockout_level'], 'attempts' => $failures, 'new_tier' => false];
}

/** Compatibility wrapper returning lockout seconds. */
function recordAccountLoginFailure(PDO $pdo, string $username): int
{
    $res = recordAccountFailureDetailed($pdo, $username);
    return $res['seconds'];
}

function resetAccountLoginFailures(PDO $pdo, string $username): void
{
    $pdo->prepare("DELETE FROM account_login_security WHERE username_key = :username")
        ->execute(['username' => mb_strtolower(mb_substr($username, 0, USERNAME_MAX_LENGTH))]);
}

function isLoginThrottled(PDO $pdo, string $username): bool
{
    return isIpBlocked($pdo) || accountLockoutRemaining($pdo, $username) > 0;
}

// ==========================================================================
// Passwords and security answers
// ==========================================================================

function passwordErrors(string $password, string $confirm, string $username = ''): array
{
    $errors = [];
    $length = mb_strlen($password);

    if ($length < PASSWORD_MIN_LENGTH || $length > PASSWORD_MAX_LENGTH || strlen($password) > 72) {
        $errors[] = 'Your password must be between ' . PASSWORD_MIN_LENGTH . ' and ' . PASSWORD_MAX_LENGTH . ' characters.';
    } elseif (!preg_match('/\p{L}/u', $password) || !preg_match('/\d/', $password)) {
        $errors[] = 'Your password must contain at least one letter and one number.';
    } elseif ($username !== '' && mb_strtolower($password) === mb_strtolower($username)) {
        $errors[] = 'Your password cannot be the same as your username.';
    }

    if (!hash_equals($password, $confirm)) {
        $errors[] = 'The two passwords do not match.';
    }

    return $errors;
}

/** True if the password equals the current one or one of the last few used. */
function passwordWasUsedBefore(PDO $pdo, string $idNumber, string $password): bool
{
    $limit = (int) PASSWORD_HISTORY_LIMIT;

    $stmt = $pdo->prepare("SELECT password FROM users WHERE id_number = :id_number LIMIT 1");
    $stmt->execute(['id_number' => $idNumber]);
    $current = $stmt->fetchColumn();

    if (is_string($current) && password_verify($password, $current)) {
        return true;
    }

    $stmt = $pdo->prepare(
        "SELECT password_hash
         FROM password_history
         WHERE id_number = :id_number
         ORDER BY history_id DESC
         LIMIT {$limit}"
    );
    $stmt->execute(['id_number' => $idNumber]);

    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $oldHash) {
        if (is_string($oldHash) && password_verify($password, $oldHash)) {
            return true;
        }
    }

    return false;
}

/** Make security answers case- and spacing-insensitive before hashing. */
function normalizeAnswer(string $answer): string
{
    return mb_strtolower(trim((string) preg_replace('/\s+/u', ' ', $answer)));
}

// ==========================================================================
// One-time codes sent by e-mail (table: email_otps)
// ==========================================================================

/** Remaining seconds until a resend is allowed (0 if ready now). */
function otpResendCooldownRemaining(PDO $pdo, string $email, string $purpose): int
{
    $stmt = $pdo->prepare(
        "SELECT TIMESTAMPDIFF(SECOND, created_at, NOW()) AS elapsed
         FROM email_otps
         WHERE email = :email AND purpose = :purpose
         ORDER BY otp_id DESC
         LIMIT 1"
    );
    $stmt->execute(['email' => $email, 'purpose' => $purpose]);
    $elapsed = $stmt->fetchColumn();

    if ($elapsed === false) {
        return 0;
    }

    $wait = OTP_RESEND_SECONDS - (int) $elapsed;
    return $wait > 0 ? $wait : 0;
}

/**
 * Create a fresh OTP and check cooldown & 15-minute resend limit.
 * Returns ['ok' => bool, 'code' => ?string, 'reason' => string, 'wait' => int].
 */
function issueOtp(PDO $pdo, string $email, string $purpose): array
{
    $wait = otpResendCooldownRemaining($pdo, $email, $purpose);
    if ($wait > 0) {
        return ['ok' => false, 'code' => null, 'reason' => 'cooldown', 'wait' => $wait];
    }

    $windowMin = (int) OTP_RESEND_WINDOW_MIN;
    $countStmt = $pdo->prepare(
        "SELECT COUNT(*)
         FROM email_otps
         WHERE email = :email
           AND purpose = :purpose
           AND created_at > (NOW() - INTERVAL {$windowMin} MINUTE)"
    );
    $countStmt->execute(['email' => $email, 'purpose' => $purpose]);
    if ((int) $countStmt->fetchColumn() >= (1 + OTP_MAX_RESENDS_WINDOW)) {
        return ['ok' => false, 'code' => null, 'reason' => 'limit', 'wait' => 0];
    }

    $code = str_pad((string) random_int(0, 10 ** OTP_LENGTH - 1), OTP_LENGTH, '0', STR_PAD_LEFT);

    $pdo->beginTransaction();

    try {
        // Cancel any older unused codes for this address and purpose.
        $pdo->prepare(
            "UPDATE email_otps
             SET used_at = NOW()
             WHERE email = :email AND purpose = :purpose AND used_at IS NULL"
        )->execute(['email' => $email, 'purpose' => $purpose]);

        $pdo->prepare(
            "INSERT INTO email_otps (email, purpose, otp_hash, expires_at)
             VALUES (:email, :purpose, :otp_hash,
                     DATE_ADD(NOW(), INTERVAL " . (int) OTP_LIFETIME_MINUTES . " MINUTE))"
        )->execute([
            'email'    => $email,
            'purpose'  => $purpose,
            'otp_hash' => password_hash($code, PASSWORD_DEFAULT),
        ]);

        $pdo->commit();
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $error;
    }

    return ['ok' => true, 'code' => $code, 'reason' => 'ok', 'wait' => 0];
}

/** Compatibility wrapper returning the code string or null. */
function createOtp(PDO $pdo, string $email, string $purpose): ?string
{
    $res = issueOtp($pdo, $email, $purpose);
    return $res['ok'] ? $res['code'] : null;
}

/**
 * Check a code the user typed.
 * Returns 'ok', 'invalid', or 'locked' (3 wrong tries cancels the OTP).
 */
function verifyOtp(PDO $pdo, string $email, string $purpose, string $code): string
{
    $stmt = $pdo->prepare(
        "SELECT otp_id, otp_hash, attempt_count
         FROM email_otps
         WHERE email = :email
           AND purpose = :purpose
           AND used_at IS NULL
           AND expires_at > NOW()
         ORDER BY otp_id DESC
         LIMIT 1"
    );
    $stmt->execute(['email' => $email, 'purpose' => $purpose]);
    $row = $stmt->fetch();

    if (!$row) {
        return 'invalid';
    }

    if ((int) $row['attempt_count'] >= OTP_MAX_ATTEMPTS) {
        $pdo->prepare("UPDATE email_otps SET used_at = NOW() WHERE otp_id = :otp_id")
            ->execute(['otp_id' => $row['otp_id']]);
        return 'locked';
    }

    if (!password_verify($code, (string) $row['otp_hash'])) {
        $newCount = (int) $row['attempt_count'] + 1;
        if ($newCount >= OTP_MAX_ATTEMPTS) {
            // Cancel OTP permanently after max wrong guesses.
            $pdo->prepare(
                "UPDATE email_otps SET attempt_count = :cnt, used_at = NOW() WHERE otp_id = :otp_id"
            )->execute(['cnt' => $newCount, 'otp_id' => $row['otp_id']]);
            return 'locked';
        }

        $pdo->prepare(
            "UPDATE email_otps SET attempt_count = :cnt WHERE otp_id = :otp_id"
        )->execute(['cnt' => $newCount, 'otp_id' => $row['otp_id']]);

        return 'invalid';
    }

    // Mark it used atomically (single-use).
    $use = $pdo->prepare(
        "UPDATE email_otps SET used_at = NOW() WHERE otp_id = :otp_id AND used_at IS NULL"
    );
    $use->execute(['otp_id' => $row['otp_id']]);

    return $use->rowCount() === 1 ? 'ok' : 'invalid';
}

// ==========================================================================
// Email sending (PHPMailer) — OTPs & Security Alerts
// ==========================================================================

function sendSystemEmail(string $to, string $subject, string $body, string $devTag = 'MAIL'): bool
{
    $config = require dirname(__DIR__, 2) . '/private/config.php';
    $devLog = !empty($config['dev_log_otp']);

    if ($devLog) {
        error_log(
            sprintf("[%s] DEV ONLY (%s) to %s | %s\n%s\n", date('Y-m-d H:i:s'), $devTag, $to, $subject, $body),
            3,
            dirname(__DIR__, 2) . '/logs/application.log'
        );
    }

    try {
        require_once dirname(__DIR__, 2) . '/vendor/autoload.php';

        $port = (int) ($config['smtp_port'] ?? 587);
        $mail = new PHPMailer\PHPMailer\PHPMailer(true);

        $mail->isSMTP();
        $mail->Host       = trim((string) $config['smtp_host']);
        $mail->Port       = $port;
        $mail->SMTPAuth   = true;
        $mail->Username   = trim((string) $config['smtp_username']);
        $mail->Password   = trim((string) $config['smtp_password']);
        $mail->SMTPSecure = $port === 465
            ? PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_SMTPS
            : PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Timeout    = 15;
        $mail->CharSet    = 'UTF-8';

        $mail->setFrom(trim((string) ($config['smtp_from'] ?? $config['smtp_username'])), 'Online Diary System');
        $mail->addAddress($to);

        $mail->Subject = $subject;
        $mail->Body    = $body;

        $mail->send();
        return true;
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not send e-mail (' . $devTag . ')');
        return $devLog;
    }
}

/**
 * Send a 6-digit OTP email following Section 6.3 rules.
 *
 * @param string $purpose 'registration', 'login', or 'password_reset'
 */
function sendOtpEmail(string $to, string $code, string $purpose): bool
{
    $minutes   = (int) OTP_LIFETIME_MINUTES;
    $expiresAt = date('Y-m-d h:i A', time() + ($minutes * 60)) . ' PHT';

    $labels = [
        'registration'   => ['Verify your account', 'finish creating your Online Diary System account'],
        'login'          => ['Your log-in code', 'complete signing in to your Online Diary System account'],
        'password_reset' => ['Password reset code', 'reset your Online Diary System password'],
    ];

    [$title, $reason] = $labels[$purpose] ?? $labels['login'];

    $subject = "Online Diary System — {$title}";
    $body    = "Online Diary System — {$title}\n\n"
        . "Your 6-digit verification code is: {$code}\n"
        . "Use it to {$reason}.\n"
        . "This code expires in {$minutes} minutes (at {$expiresAt}).\n\n"
        . "If you did not request this code, ignore this email and consider changing your password.";

    return sendSystemEmail($to, $subject, $body, 'OTP-' . $purpose);
}

/**
 * Send security alert emails for lockout tiers or password changes (Section 9).
 */
function sendSecurityAlertEmail(PDO $pdo, array $user, string $alertType, array $meta = []): bool
{
    $email = (string) ($user['email'] ?? '');
    if ($email === '') {
        return false;
    }

    $idNumber = isset($user['id_number']) ? (string) $user['id_number'] : null;
    $username = (string) ($user['username'] ?? '');
    $timePht  = date('Y-m-d h:i:s A') . ' PHT';
    $ip       = clientIp();
    $agent    = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'), 0, 250);
    $resetUrl = appBaseUrl() . '/forgot_password.php';

    if ($alertType === 'lockout') {
        $attempts = (int) ($meta['attempts'] ?? 3);
        $tier     = (int) ($meta['level'] ?? 1);
        $subject  = 'Online Diary System — Failed sign-in attempts on your account';
        $body     = "Online Diary System Security Alert\n\n"
            . "Failed sign-in attempts on your account ({$username}).\n\n"
            . "Failed attempts: {$attempts} (Lockout Tier {$tier})\n"
            . "Time (PHT): {$timePht}\n"
            . "IP Address: {$ip}\n"
            . "Browser / Device: {$agent}\n\n"
            . "If this was not you, reset your password now:\n{$resetUrl}\n";
    } else {
        $subject = 'Online Diary System — Your password was changed';
        $body    = "Online Diary System Security Alert\n\n"
            . "Your password was changed for account {$username}.\n\n"
            . "Time (PHT): {$timePht}\n"
            . "IP Address: {$ip}\n"
            . "Browser / Device: {$agent}\n\n"
            . "If this was not you, reset your password now:\n{$resetUrl}\n";
    }

    $sent = sendSystemEmail($email, $subject, $body, 'ALERT-' . $alertType);
    logSecurityEvent(
        $pdo,
        $idNumber,
        'ALERT_EMAIL_SENT',
        $alertType . ($sent ? ' (sent)' : ' (send failed)'),
        $username
    );

    return $sent;
}
