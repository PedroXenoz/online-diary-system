<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/captcha.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();

if (isLoggedIn()) {
    redirect(isAdmin() ? 'admin_dashboard.php' : 'dashboard.php');
}

$csrfToken = generateCsrfToken();
$pdo       = require __DIR__ . '/../app/includes/database.php';

$errors          = [];
$success         = pullFlash('success');
$info            = pullFlash('info');
$lockoutSeconds  = 0;
if (isset($_GET['idle']) && $_GET['idle'] === '1') {
    $info = 'You were logged out due to inactivity.';
}
$old = ['username' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    logSecurityEvent($pdo, null, 'CSRF_REJECTED', 'Login form CSRF mismatch', postString('username'));
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && !verifyCaptchaAnswer(postString('captcha'))) {
    logSecurityEvent($pdo, null, 'CAPTCHA_FAILED', 'Login form CAPTCHA failed', postString('username'));
    $errors[] = 'The CAPTCHA characters did not match. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username        = postString('username');
    $password        = postString('password', false);
    $old['username'] = mb_substr($username, 0, USERNAME_MAX_LENGTH);

    if ($username === '' || $password === '') {
        $errors[] = 'Please enter your username and password.';
    } else {
        try {
            if (isIpBlocked($pdo)) {
                $errors[] = 'Login from this IP address is temporarily blocked due to too many failed attempts. Please try again later.';
            } else {
                $remaining = accountLockoutRemaining($pdo, $username);
                if ($remaining > 0) {
                    $lockoutSeconds = $remaining;
                    $errors[]       = 'Too many failed attempts. Please wait before trying again.';
                } else {
                    $stmt = $pdo->prepare(
                        "SELECT id_number, username, email, password, account_status, role
                         FROM users
                         WHERE username = :username
                         LIMIT 1"
                    );
                    $stmt->execute(['username' => $username]);
                    $user       = $stmt->fetch();
                    $hash       = is_array($user) ? (string) $user['password'] : password_hash(bin2hex(random_bytes(8)), PASSWORD_DEFAULT);
                    $passwordOk = password_verify($password, $hash) && is_array($user);

                    if ($passwordOk && $user['account_status'] === 'active') {
                        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
                            $pdo->prepare("UPDATE users SET password = :password WHERE id_number = :id_number")
                                ->execute(['password' => password_hash($password, PASSWORD_DEFAULT), 'id_number' => $user['id_number']]);
                        }

                        // Step 2: Send 6-digit login OTP (do NOT create authenticated session yet).
                        $otpResult = issueOtp($pdo, (string) $user['email'], 'login');
                        if (!$otpResult['ok']) {
                            if ($otpResult['reason'] === 'cooldown') {
                                $errors[] = 'A verification code was just sent. Please wait ' . $otpResult['wait'] . ' second(s) and try again.';
                            } else {
                                $errors[] = 'Too many OTP requests. Please try again after 15 minutes.';
                            }
                        } elseif (!sendOtpEmail((string) $user['email'], (string) $otpResult['code'], 'login')) {
                            $errors[] = 'We could not send your log-in verification code. Please try again.';
                        } else {
                            $_SESSION['otp_flow'] = [
                                'purpose'   => 'login',
                                'email'     => (string) $user['email'],
                                'id_number' => (string) $user['id_number'],
                                'username'  => (string) $user['username'],
                                'role'      => (string) ($user['role'] ?? 'user'),
                            ];
                            logSecurityEvent($pdo, (string) $user['id_number'], 'OTP_SENT', 'Login OTP emailed', (string) $user['username']);
                            flash('info', 'We sent a ' . OTP_LENGTH . '-digit log-in code to ' . maskEmail((string) $user['email']) . '. It expires in ' . OTP_LIFETIME_MINUTES . ' minutes.');
                            redirect('verify_otp.php');
                        }
                    } else {
                        // Identical error for wrong username, wrong password, or disabled account.
                        $knownId = is_array($user) ? (string) $user['id_number'] : null;
                        recordLoginAttempt($pdo, $knownId, $username, false);
                        checkAndRecordIpBlock($pdo, $username);
                        $failInfo = recordAccountFailureDetailed($pdo, $username);

                        if ($failInfo['attempts'] >= FORGOT_PW_AFTER_FAILS) {
                            $_SESSION['forgot_password_available'] = true;
                        }

                        logSecurityEvent($pdo, $knownId, 'LOGIN_FAILED', 'Invalid login attempt', $username);

                        if ($failInfo['seconds'] > 0) {
                            $lockoutSeconds = $failInfo['seconds'];
                            logSecurityEvent(
                                $pdo,
                                $knownId,
                                'LOCKOUT_TIER_' . $failInfo['level'],
                                'Account locked for ' . $failInfo['seconds'] . ' seconds',
                                $username
                            );

                            // Alert owner once per tier — never for nonexistent usernames.
                            if ($failInfo['new_tier'] && is_array($user)) {
                                sendSecurityAlertEmail($pdo, $user, 'lockout', $failInfo);
                            }

                            $errors[] = 'Too many failed attempts. Your account is temporarily locked.';
                        } else {
                            $errors[] = 'Invalid username or password.';
                        }
                    }
                }
            }
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Login failed');
            $errors[] = 'Something went wrong. Please try again.';
        }
    }
}
?>

<?php
$page_title = 'Login | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Welcome Back</h1>
        <p class="lead">Log in to access your personal diary.</p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <?php if ($lockoutSeconds > 0): ?>
            <div class="error-message" id="lockout-banner" data-lockout-seconds="<?= (int) $lockoutSeconds ?>" role="alert">
                <p>Account locked. Please wait <strong id="lockout-timer"><?= (int) $lockoutSeconds ?></strong> second(s) before trying again.</p>
            </div>
        <?php endif; ?>

        <form class="form" action="login.php" method="POST">
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">

            <div class="field">
                <label for="username">Username</label>
                <input
                    type="text"
                    id="username"
                    name="username"
                    value="<?= e($old['username']) ?>"
                    autocomplete="username"
                    minlength="<?= (int) USERNAME_MIN_LENGTH ?>"
                    maxlength="<?= (int) USERNAME_MAX_LENGTH ?>"
                    required
                >
            </div>

            <div class="field">
                <label for="password">Password</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    autocomplete="current-password"
                    required
                >
            </div>

            <div class="field captcha-field">
                <label for="captcha">Security check</label>
                <div class="captcha-image-row">
                    <img id="login-captcha-image" src="captcha.php" alt="CAPTCHA with scrambled characters" width="230" height="72">
                    <button class="btn btn-secondary" type="button" data-captcha-refresh="login-captcha-image" aria-label="Refresh CAPTCHA">Refresh</button>
                </div>
                <input type="text" id="captcha" name="captcha" maxlength="6" autocomplete="off" autocapitalize="off" spellcheck="false" required aria-describedby="captcha-help">
                <small id="captcha-help" class="hint">Enter the six characters shown in the image. CAPTCHA is case-insensitive.</small>
            </div>

            <button class="btn btn-primary btn-block" id="login-submit-btn" type="submit" <?= $lockoutSeconds > 0 ? 'disabled' : '' ?>>Log In</button>
        </form>

        <p class="auth-links">
            <?php if (!empty($_SESSION['forgot_password_available'])): ?>
                <a href="forgot_password.php">Forgot Password? Reset Here</a>
            <?php endif; ?>
            <span>Don't have an account? <a id="register-link" href="register.php" <?= $lockoutSeconds > 0 ? 'class="is-disabled" aria-disabled="true" tabindex="-1"' : '' ?>>Please register here</a></span>
        </p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
