<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/captcha.php';

startSecureSession();

if (isLoggedIn()) {
    redirect('dashboard.php');
}

$csrfToken = generateCsrfToken();
// ---------------------------------------------------------------------
// Log in (runs only when the form is submitted).
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/auth.php';

$pdo = require __DIR__ . '/../app/includes/database.php';

$errors  = [];
$success = pullFlash('success');
$info    = pullFlash('info');
if (isset($_GET['idle']) && $_GET['idle'] === '1') { $info = 'You were logged out because of 15 minutes of inactivity.'; }
$old     = ['username' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && !verifyCaptchaAnswer(postString('captcha'))) {
    $errors[] = 'The CAPTCHA characters did not match. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = postString('username');
    $password = postString('password', false);
    $old['username'] = mb_substr($username, 0, 20);

    if ($username === '' || $password === '') {
        $errors[] = 'Please enter your username and password.';
    } else {
        try {
            if (isIpBlocked($pdo)) {
                $errors[] = 'Login from this IP address is temporarily blocked because too many failed attempts were detected. Please try again after 10 minutes.';
            } else {
                $remaining = accountLockoutRemaining($pdo, $username);
                if ($remaining > 0) {
                    $errors[] = 'This account is temporarily locked. Please wait ' . $remaining . ' second(s).';
                } else {
                    $stmt = $pdo->prepare(
                        "SELECT id_number, password, account_status FROM users WHERE username = :username LIMIT 1"
                    );
                    $stmt->execute(['username' => $username]);
                    $user = $stmt->fetch();
                    $hash = is_array($user) ? (string) $user['password'] : password_hash(bin2hex(random_bytes(8)), PASSWORD_DEFAULT);
                    $passwordOk = password_verify($password, $hash) && is_array($user);

                    if ($passwordOk && $user['account_status'] === 'active') {
                        recordLoginAttempt($pdo, $user['id_number'], $username, true);
                        resetAccountLoginFailures($pdo, $username);
                        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
                            $pdo->prepare("UPDATE users SET password = :password WHERE id_number = :id_number")
                                ->execute(['password' => password_hash($password, PASSWORD_DEFAULT), 'id_number' => $user['id_number']]);
                        }
                        session_regenerate_id(true);
                        $_SESSION['id_number'] = $user['id_number'];
                        $_SESSION['last_activity'] = time();
                        unset($_SESSION['csrf_token'], $_SESSION['otp_flow'], $_SESSION['pending_registration'], $_SESSION['password_reset'], $_SESSION['forgot_password_available']);
                        logSecurityEvent($pdo, $user['id_number'], 'login_success');
                        redirect('dashboard.php');
                    }

                    $knownId = is_array($user) ? $user['id_number'] : null;
                    recordLoginAttempt($pdo, $knownId, $username, false);
                    $lockSeconds = recordAccountLoginFailure($pdo, $username);
                    $state = getAccountLoginState($pdo, $username);
                    if ((int) $state['failed_attempts'] >= 2) {
                        $_SESSION['forgot_password_available'] = true;
                    }
                    logSecurityEvent($pdo, $knownId, $passwordOk ? 'login_blocked_disabled_account' : 'login_failed');
                    if ($lockSeconds > 0) {
                        $errors[] = 'Too many failed attempts. Your account is locked for ' . $lockSeconds . ' seconds.';
                    } elseif ($passwordOk) {
                        $errors[] = 'This account has been disabled.';
                    } else {
                        $errors[] = 'Incorrect username or password.';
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

        <form class="form" action="login.php" method="POST">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= e($csrfToken) ?>"
            >

            <div class="field">
                <label for="username">Username</label>
                <input
                    type="text"
                    id="username"
                    name="username"
                    value="<?= e($old['username']) ?>"
                    autocomplete="username"
                    minlength="6"
                    maxlength="20"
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
                    <button class="btn btn-secondary" type="button" onclick="refreshCaptcha('login-captcha-image')" aria-label="Refresh CAPTCHA">Refresh</button>
                </div>
                <input type="text" id="captcha" name="captcha" maxlength="6" autocomplete="off" autocapitalize="off" spellcheck="false" required aria-describedby="captcha-help">
                <small id="captcha-help" class="hint">Enter the six characters shown in the image. CAPTCHA is case-insensitive.</small>
            </div>

            <button class="btn btn-primary btn-block" type="submit">Log In</button>
        </form>

        <p class="auth-links">
            <?php if (!empty($_SESSION['forgot_password_available'])): ?><a href="forgot_password.php">Forgot Password?</a><?php endif; ?>
            <span>Don't have an account? <a href="register.php">Register here</a></span>
        </p>
<script>function refreshCaptcha(id){const image=document.getElementById(id);image.src='captcha.php?refresh='+Date.now();const field=document.getElementById('captcha');if(field)field.value='';}</script>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
