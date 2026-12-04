<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';

startSecureSession();

$csrfToken = generateCsrfToken();
// ---------------------------------------------------------------------
// Start password recovery (runs only when the form is submitted).
// The page always answers the same way, whether or not the e-mail is
// registered, so it cannot be used to discover who has an account.
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/auth.php';

$pdo = require __DIR__ . '/../app/includes/database.php';

$errors  = [];
$success = '';
$info    = pullFlash('info');
$old     = ['email' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $old['email'] = mb_strtolower(postString('email'));

    if (mb_strlen($old['email']) > 255 || !filter_var($old['email'], FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid e-mail address.';
    } else {
        try {
            $stmt = $pdo->prepare(
                "SELECT id_number
                 FROM users
                 WHERE email = :email AND account_status = 'active'
                 LIMIT 1"
            );
            $stmt->execute(['email' => $old['email']]);
            $user = $stmt->fetch();

            if (is_array($user)) {
                $code = createOtp($pdo, $old['email'], 'password_reset');

                if ($code !== null && sendOtpEmail($old['email'], $code, 'password_reset')) {
                    logSecurityEvent($pdo, $user['id_number'], 'password_reset_code_sent');
                }
            }

            $_SESSION['otp_flow'] = ['purpose' => 'password_reset', 'email' => $old['email']];

            flash('info', 'If that e-mail address is registered, a ' . OTP_LENGTH . '-digit code has been sent. '
                . 'It expires in ' . OTP_LIFETIME_MINUTES . ' minutes.');

            redirect('verify_otp.php');
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Password recovery request failed');
            $errors[] = 'Something went wrong. Please try again.';
        }
    }
}
?>

<?php
$page_title = 'Forgot Password | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Forgot Password?</h1>
        <p class="lead">Enter your registered email address to begin account recovery.</p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <form class="form" action="forgot_password.php" method="POST">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= e($csrfToken) ?>"
            >

            <div class="field">
                <label for="email">Email Address</label>
                <input
                    type="email"
                    id="email"
                    name="email"
                    value="<?= e($old['email']) ?>"
                    autocomplete="email"
                    maxlength="100"
                    required
                >
            </div>

            <button class="btn btn-primary btn-block" type="submit">Continue</button>
        </form>

        <p class="auth-links"><a href="login.php">Return to Login</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
