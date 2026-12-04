<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();
sendNoCacheHeaders();

$csrfToken = generateCsrfToken();
$pdo       = require __DIR__ . '/../app/includes/database.php';

$reset = $_SESSION['password_reset'] ?? null;

if (
    !is_array($reset)
    || !is_string($reset['id_number'] ?? null)
    || (int) ($reset['expires'] ?? 0) < time()
) {
    unset($_SESSION['password_reset']);
    flash('info', 'Please complete password recovery verification first.');
    redirect('forgot_password.php');
}

$errors  = [];
$success = '';
$info    = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    logSecurityEvent($pdo, (string) $reset['id_number'], 'CSRF_REJECTED', 'Reset password CSRF mismatch');
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $password        = postString('password', false);
    $confirmPassword = postString('confirm_password', false);

    try {
        $stmt = $pdo->prepare(
            "SELECT id_number, username, email
             FROM users
             WHERE id_number = :id_number AND account_status = 'active'
             LIMIT 1"
        );
        $stmt->execute(['id_number' => $reset['id_number']]);
        $account = $stmt->fetch();

        if (!is_array($account)) {
            unset($_SESSION['password_reset']);
            redirect('forgot_password.php');
        }

        $errors = passwordErrors($password, $confirmPassword, (string) $account['username']);

        if (!$errors && passwordWasUsedBefore($pdo, $reset['id_number'], $password)) {
            $errors[] = 'You cannot reuse a recent password.';
        }

        if (!$errors) {
            $newHash = password_hash($password, PASSWORD_DEFAULT);

            $pdo->beginTransaction();

            $pdo->prepare("UPDATE users SET password = :password WHERE id_number = :id_number")
                ->execute(['password' => $newHash, 'id_number' => $reset['id_number']]);

            $pdo->prepare(
                "INSERT INTO password_history (id_number, password_hash)
                 VALUES (:id_number, :password_hash)"
            )->execute(['id_number' => $reset['id_number'], 'password_hash' => $newHash]);

            $pdo->commit();

            resetAccountLoginFailures($pdo, (string) $account['username']);
            logSecurityEvent($pdo, $reset['id_number'], 'PASSWORD_CHANGED', 'Password reset completed', (string) $account['username']);
            sendSecurityAlertEmail($pdo, $account, 'password_changed');

            unset($_SESSION['password_reset']);
            session_regenerate_id(true);
            flash('success', 'Successfully Change Password. You can now log in.');
            redirect('login.php');
        }
    } catch (PDOException $exception) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        handleApplicationError($exception, 'Password reset failed');
        $errors[] = 'Something went wrong. Please try again.';
    }
}
?>

<?php
$page_title = 'Reset Password | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Create a New Password</h1>
        <p class="lead">Choose a new password for your account.</p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <form class="form" action="reset_password.php" method="POST" data-password-meter-form>
            <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">

            <div class="field">
                <label for="password">Enter Password</label>
                <input
                    type="password"
                    id="password"
                    name="password"
                    autocomplete="new-password"
                    minlength="<?= (int) PASSWORD_MIN_LENGTH ?>"
                    maxlength="<?= (int) PASSWORD_MAX_LENGTH ?>"
                    required
                >
            </div>

            <div class="field">
                <label for="confirm_password">Re-enter Password</label>
                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    autocomplete="new-password"
                    minlength="<?= (int) PASSWORD_MIN_LENGTH ?>"
                    maxlength="<?= (int) PASSWORD_MAX_LENGTH ?>"
                    required
                >
            </div>

            <div class="password-meter-wrap" aria-live="polite">
                <div class="password-meter-head">
                    <span>Password strength</span>
                    <strong id="password-strength-label">Not checked</strong>
                </div>
                <div class="password-meter"><span id="password-strength-fill"></span></div>
                <ul class="password-checklist" id="password-checklist">
                    <li data-rule="length">At least <?= (int) PASSWORD_MIN_LENGTH ?> characters</li>
                    <li data-rule="letter">At least one letter</li>
                    <li data-rule="number">At least one number</li>
                    <li data-rule="match">Passwords match</li>
                </ul>
            </div>

            <button class="btn btn-primary btn-block" type="submit">Reset Password</button>
        </form>

        <p class="auth-links"><a href="login.php">Return to Login</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
