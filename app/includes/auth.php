<?php

declare(strict_types=1);

/**
 * app/includes/auth.php
 *
 * Helpers shared by the registration, login, OTP and password-recovery pages.
 * Load it AFTER security.php and functions.php:
 *
 *     require_once __DIR__ . '/../app/includes/auth.php';
 *
 * Nothing in here changes your existing include files.
 */

require_once __DIR__ . '/error_handler.php';

// ---- Settings you may want to change -----------------------------------
const OTP_LENGTH            = 6;    // digits in the e-mailed code
const OTP_LIFETIME_MINUTES  = 5;   // how long a code stays valid
const OTP_MAX_ATTEMPTS      = 5;    // wrong guesses allowed per code
const OTP_RESEND_SECONDS    = 60;   // minimum wait between two codes
const LOGIN_MAX_FAILURES    = 9;    // account lockout escalation uses 3, 6, and 9 failures
const LOGIN_IP_MAX_FAILURES = 10;   // failed attempts from any account on one IP
const LOGIN_WINDOW_MINUTES  = 10;   // ... within this many minutes
const PASSWORD_HISTORY_LIMIT = 5;   // old passwords that cannot be reused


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


// ==========================================================================
// Logging and login throttling (tables: security_logs, login_attempts)
// ==========================================================================

/** Write a row to security_logs. A logging failure never breaks the page. */
function logSecurityEvent(PDO $pdo, ?string $idNumber, string $eventType, ?string $details = null): void
{
    try {
        $agent = substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 500);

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
            'username'       => mb_substr($username, 0, 20),
            'ip_address'     => clientIp(),
            'was_successful' => $wasSuccessful ? 1 : 0,
        ]);
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not record login attempt');
    }
}

/**
 * True when there were too many recent failed logins for this username
 * (counted since that username's last successful login) or from this IP.
 */
function isIpBlocked(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) FROM login_attempts
         WHERE was_successful = 0 AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)"
    );
    $stmt->execute(['ip' => clientIp()]);
    return (int) $stmt->fetchColumn() >= 10;
}

/** Read the lockout record for a username. Requires the migration SQL. */
function getAccountLoginState(PDO $pdo, string $username): array
{
    $stmt = $pdo->prepare(
        "SELECT failed_attempts, lockout_level, lockout_until
         FROM account_login_security WHERE username_key = :username LIMIT 1"
    );
    $stmt->execute(['username' => mb_strtolower(mb_substr($username, 0, 20))]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : ['failed_attempts' => 0, 'lockout_level' => 0, 'lockout_until' => null];
}

function accountLockoutRemaining(PDO $pdo, string $username): int
{
    $state = getAccountLoginState($pdo, $username);
    if (empty($state['lockout_until'])) return 0;
    $until = strtotime((string) $state['lockout_until']);
    return $until > time() ? $until - time() : 0;
}

/** Record a failed password and apply 15/30/60-second lockout tiers. */
function recordAccountLoginFailure(PDO $pdo, string $username): int
{
    $key = mb_strtolower(mb_substr($username, 0, 20));
    $pdo->prepare(
        "INSERT INTO account_login_security (username_key, failed_attempts, lockout_level)
         VALUES (:username, 1, 0)
         ON DUPLICATE KEY UPDATE failed_attempts = failed_attempts + 1"
    )->execute(['username' => $key]);

    $state = getAccountLoginState($pdo, $username);
    $failures = (int) $state['failed_attempts'];
    if ($failures >= 3 && $failures % 3 === 0) {
        $level = min(3, intdiv($failures, 3));
        $seconds = [1 => 15, 2 => 30, 3 => 60][$level];
        $pdo->prepare(
            "UPDATE account_login_security
             SET lockout_level = :level, lockout_until = DATE_ADD(NOW(), INTERVAL {$seconds} SECOND)
             WHERE username_key = :username"
        )->execute(['level' => $level, 'username' => $key]);
        return $seconds;
    }
    return 0;
}

function resetAccountLoginFailures(PDO $pdo, string $username): void
{
    $pdo->prepare("DELETE FROM account_login_security WHERE username_key = :username")
        ->execute(['username' => mb_strtolower(mb_substr($username, 0, 20))]);
}

/** Compatibility helper: true when IP blocking or an active account lockout applies. */
function isLoginThrottled(PDO $pdo, string $username): bool
{
    return isIpBlocked($pdo) || accountLockoutRemaining($pdo, $username) > 0;
}



// ==========================================================================
// Passwords and security answers
// ==========================================================================

/**
 * Check a new password. Returns a list of problems (empty list = fine).
 * bcrypt only reads the first 72 bytes, hence the byte limit.
 */
function passwordErrors(string $password, string $confirm, string $username = ''): array
{
    $errors = [];
    $length = mb_strlen($password);

    if ($length < 8 || $length > 64 || strlen($password) > 72) {
        $errors[] = 'Your password must be between 8 and 64 characters.';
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

/**
 * Create a fresh code for an e-mail address.
 * Returns the plain code (to be e-mailed), or null if a code was already
 * created less than OTP_RESEND_SECONDS ago.
 * Only a hash of the code is stored in the database.
 *
 * @param string $purpose 'registration' or 'password_reset'
 */
function createOtp(PDO $pdo, string $email, string $purpose): ?string
{
    $recent = $pdo->prepare(
        "SELECT COUNT(*)
         FROM email_otps
         WHERE email = :email
           AND purpose = :purpose
           AND created_at > (NOW() - INTERVAL " . (int) OTP_RESEND_SECONDS . " SECOND)"
    );
    $recent->execute(['email' => $email, 'purpose' => $purpose]);

    if ((int) $recent->fetchColumn() > 0) {
        return null;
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

    return $code;
}

/**
 * Check a code the user typed.
 * Returns 'ok' (code is now used up), 'invalid', or 'locked' (too many tries).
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
        return 'locked';
    }

    if (!password_verify($code, (string) $row['otp_hash'])) {
        $pdo->prepare(
            "UPDATE email_otps SET attempt_count = attempt_count + 1 WHERE otp_id = :otp_id"
        )->execute(['otp_id' => $row['otp_id']]);

        return ((int) $row['attempt_count'] + 1 >= OTP_MAX_ATTEMPTS) ? 'locked' : 'invalid';
    }

    // Mark it used. If someone else already used it, rowCount() is 0.
    $use = $pdo->prepare(
        "UPDATE email_otps SET used_at = NOW() WHERE otp_id = :otp_id AND used_at IS NULL"
    );
    $use->execute(['otp_id' => $row['otp_id']]);

    return $use->rowCount() === 1 ? 'ok' : 'invalid';
}

/**
 * E-mail a code using PHPMailer and the smtp_* values in private/config.php.
 * Returns true when the mail was sent.
 *
 * LOCAL TESTING WITHOUT SMTP: add  'dev_log_otp' => true,  to private/config.php.
 * The code is then also written to logs/application.log and a failed send is
 * tolerated. Remove that line before real use.
 */
function sendOtpEmail(string $to, string $code, string $purpose): bool
{
    $config = require dirname(__DIR__, 2) . '/private/config.php';
    $devLog = !empty($config['dev_log_otp']);

    $minutes = (int) OTP_LIFETIME_MINUTES;
    $reason  = $purpose === 'registration'
        ? 'finish creating your Online Diary account'
        : 'reset your Online Diary password';

    if ($devLog) {
        error_log(
            sprintf("[%s] DEV ONLY - %s code for %s: %s\n", date('Y-m-d H:i:s'), $purpose, $to, $code),
            3,
            dirname(__DIR__, 2) . '/logs/application.log'
        );
    }

    try {
        require_once dirname(__DIR__, 2) . '/vendor/autoload.php';

        // trim() ignores stray spaces or tabs accidentally pasted into config.php.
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

        $mail->setFrom(trim((string) ($config['smtp_from'] ?? $config['smtp_username'])), 'Online Diary');
        $mail->addAddress($to);

        $mail->Subject = 'Your Online Diary verification code';
        $mail->Body    = "Your verification code is: {$code}\n\n"
            . "Use it to {$reason}. It expires in {$minutes} minutes.\n\n"
            . "If you did not request this, you can safely ignore this e-mail.";

        $mail->send();

        return true;
    } catch (Throwable $error) {
        handleApplicationError($error, 'Could not send OTP e-mail');

        return $devLog;
    }
}
