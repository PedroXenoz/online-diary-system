<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();
sendNoCacheHeaders();

$csrfToken = generateCsrfToken();
$pdo       = require __DIR__ . '/../app/includes/database.php';

$flow = $_SESSION['otp_flow'] ?? null;

if (
    !is_array($flow)
    || !in_array($flow['purpose'] ?? null, ['registration', 'login', 'password_reset'], true)
    || !is_string($flow['email'] ?? null)
) {
    redirect('login.php');
}

$purpose   = $flow['purpose'];
$flowEmail = $flow['email'];
$flowUser  = (string) ($flow['username'] ?? '');
$flowId    = isset($flow['id_number']) ? (string) $flow['id_number'] : null;

$errors  = [];
$success = '';
$info    = pullFlash('info');

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    logSecurityEvent($pdo, $flowId, 'CSRF_REJECTED', 'OTP form CSRF mismatch (' . $purpose . ')', $flowUser);
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && postString('action') === 'resend') {
    try {
        if ($flowUser === '' && $purpose === 'password_reset') {
            $errors[] = 'Please start recovery again to request a new code.';
        } else {
            $otpResult = issueOtp($pdo, $flowEmail, $purpose);
            if (!$otpResult['ok']) {
                if ($otpResult['reason'] === 'cooldown') {
                    $errors[] = 'Please wait ' . $otpResult['wait'] . ' second(s) before requesting a new code.';
                } else {
                    $errors[] = 'Maximum resend limit reached (3 resends per 15 minutes). Please try again later.';
                }
            } elseif (!sendOtpEmail($flowEmail, (string) $otpResult['code'], $purpose)) {
                $errors[] = 'Could not resend verification email. Please try again.';
            } else {
                logSecurityEvent($pdo, $flowId, 'OTP_SENT', 'OTP resent (' . $purpose . ')', $flowUser);
                $info = 'A new ' . OTP_LENGTH . '-digit code has been sent to ' . maskEmail($flowEmail) . '.';
            }
        }
    } catch (Throwable $exception) {
        handleApplicationError($exception, 'OTP resend failed');
        $errors[] = 'Something went wrong. Please try again.';
    }
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = postString('otp');

    if (!preg_match('/^\d{' . OTP_LENGTH . '}$/', $code)) {
        $errors[] = 'Please enter the ' . OTP_LENGTH . '-digit code.';
    } else {
        try {
            $status = verifyOtp($pdo, $flowEmail, $purpose, $code);
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'OTP verification failed');
            $status   = 'error';
            $errors[] = 'Something went wrong. Please try again.';
        }

        if ($status === 'locked') {
            logSecurityEvent($pdo, $flowId, 'OTP_FAILED', 'OTP cancelled after max wrong attempts (' . $purpose . ')', $flowUser);
            unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);
            flash('info', 'Too many incorrect codes. Your OTP was cancelled. Please start again to get a new code.');
            $backMap = [
                'registration'   => 'register.php',
                'login'          => 'login.php',
                'password_reset' => 'forgot_password.php',
            ];
            redirect($backMap[$purpose]);
        }

        if ($status === 'invalid') {
            logSecurityEvent($pdo, $flowId, 'OTP_FAILED', 'Invalid or expired OTP (' . $purpose . ')', $flowUser);
            $errors[] = 'That code is incorrect or has expired.';
        }

        // ---- Code accepted: Registration ---------------------------------
        if ($status === 'ok' && $purpose === 'registration') {
            $pending = $_SESSION['pending_registration'] ?? null;

            $pendingOk = is_array($pending)
                && is_array($pending['user'] ?? null)
                && ($pending['user']['email'] ?? null) === $flowEmail
                && (time() - (int) ($pending['created'] ?? 0)) < 3600;

            if (!$pendingOk) {
                unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);
                flash('info', 'Your registration session expired. Please register again.');
                redirect('register.php');
            }

            $user = $pending['user'];

            try {
                $pdo->beginTransaction();

                $pdo->prepare(
                    "INSERT INTO users
                        (id_number, first_name, middle_name, family_name, name_extension,
                         birthdate, email, username, password, house_number, street,
                         barangay, city, province, zip_code, privacy_consent, privacy_consent_at)
                     VALUES
                        (:id_number, :first_name, :middle_name, :family_name, :name_extension,
                         :birthdate, :email, :username, :password, :house_number, :street,
                         :barangay, :city, :province, :zip_code, 1, NOW())"
                )->execute(array_merge($user, ['password' => $pending['password_hash']]));

                $pdo->prepare(
                    "INSERT INTO user_diary_preferences
                        (id_number, diary_title, preferred_language, default_category_id, daily_writing_goal)
                     VALUES
                        (:id_number, :diary_title, :preferred_language, :default_category_id, :daily_writing_goal)"
                )->execute(['id_number' => $user['id_number']] + $pending['preferences']);

                $questionInsert = $pdo->prepare(
                    "INSERT INTO user_security_questions (id_number, question_id, answer_hash)
                     VALUES (:id_number, :question_id, :answer_hash)"
                );

                foreach ($pending['questions'] as $row) {
                    $questionInsert->execute([
                        'id_number'   => $user['id_number'],
                        'question_id' => $row['question_id'],
                        'answer_hash' => $row['answer_hash'],
                    ]);
                }

                $pdo->prepare(
                    "INSERT INTO password_history (id_number, password_hash)
                     VALUES (:id_number, :password_hash)"
                )->execute([
                    'id_number'     => $user['id_number'],
                    'password_hash' => $pending['password_hash'],
                ]);

                $pdo->commit();
            } catch (PDOException $exception) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }

                handleApplicationError($exception, 'Could not create account');
                unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);

                flash('info', $exception->getCode() === '23000'
                    ? 'An account with those details already exists.'
                    : 'We could not create your account. Please try registering again.');
                redirect('register.php');
            }

            logSecurityEvent($pdo, $user['id_number'], 'REGISTERED', 'Account saved', (string) $user['username']);
            logSecurityEvent($pdo, $user['id_number'], 'ACCOUNT_VERIFIED', 'Registration OTP accepted', (string) $user['username']);

            unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);
            flash('success', 'Your account has been verified and created. You can now log in.');
            redirect('login.php');
        }

        // ---- Code accepted: Log-in 2FA -----------------------------------
        if ($status === 'ok' && $purpose === 'login') {
            $idNumber = (string) ($flow['id_number'] ?? '');
            $username = (string) ($flow['username'] ?? '');
            $role     = (string) ($flow['role'] ?? 'user');

            recordLoginAttempt($pdo, $idNumber, $username, true);
            resetAccountLoginFailures($pdo, $username);

            session_regenerate_id(true);
            $_SESSION['id_number']     = $idNumber;
            $_SESSION['username']      = $username;
            $_SESSION['user_role']     = $role;
            $_SESSION['last_activity'] = time();

            unset($_SESSION['csrf_token'], $_SESSION['otp_flow'], $_SESSION['pending_registration'], $_SESSION['password_reset'], $_SESSION['forgot_password_available']);
            logSecurityEvent($pdo, $idNumber, 'LOGIN_SUCCESS', 'Password and OTP verified', $username);

            redirect($role === 'admin' ? 'admin_dashboard.php' : 'dashboard.php');
        }

        // ---- Code accepted: Password Reset -------------------------------
        if ($status === 'ok' && $purpose === 'password_reset') {
            try {
                $stmt = $pdo->prepare(
                    "SELECT id_number, username
                     FROM users
                     WHERE email = :email AND account_status = 'active'
                     LIMIT 1"
                );
                $stmt->execute(['email' => $flowEmail]);
                $user = $stmt->fetch();
            } catch (PDOException $exception) {
                handleApplicationError($exception, 'Password reset lookup failed');
                $user = false;
            }

            if (!is_array($user)) {
                $errors[] = 'That code is incorrect or has expired.';
            } else {
                session_regenerate_id(true);
                unset($_SESSION['otp_flow']);

                $_SESSION['password_reset'] = [
                    'id_number' => $user['id_number'],
                    'expires'   => time() + 900,
                ];

                logSecurityEvent($pdo, $user['id_number'], 'OTP_VERIFIED', 'Password reset OTP verified', (string) $user['username']);
                redirect('reset_password.php');
            }
        }
    }
}

$resendWait = otpResendCooldownRemaining($pdo, $flowEmail, $purpose);
?>

<?php
$page_title = 'Verify OTP | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Verify Your Code</h1>
        <p class="lead">Enter the <?= (int) OTP_LENGTH ?>-digit verification code sent to your email.</p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <form class="form" action="verify_otp.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="verify">

            <div class="field">
                <label for="otp">Verification Code</label>
                <input
                    type="text"
                    id="otp"
                    name="otp"
                    autocomplete="one-time-code"
                    inputmode="numeric"
                    pattern="[0-9]{<?= (int) OTP_LENGTH ?>}"
                    minlength="<?= (int) OTP_LENGTH ?>"
                    maxlength="<?= (int) OTP_LENGTH ?>"
                    required
                >
            </div>

            <button class="btn btn-primary btn-block" type="submit">Verify Code</button>
        </form>

        <form class="form" action="verify_otp.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
            <input type="hidden" name="action" value="resend">
            <button
                class="btn btn-ghost btn-block"
                id="resend-otp-btn"
                type="submit"
                data-resend-wait="<?= (int) $resendWait ?>"
                <?= $resendWait > 0 ? 'disabled' : '' ?>
            >
                <?= $resendWait > 0 ? 'Resend OTP (' . (int) $resendWait . 's)' : 'Resend OTP' ?>
            </button>
        </form>

        <p class="auth-links"><a href="login.php">Return to Login</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
