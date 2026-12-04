<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';

startSecureSession();

$csrfToken = generateCsrfToken();
// ---------------------------------------------------------------------
// Confirm the e-mailed code (runs only when the form is submitted).
//   registration   -> create the account, then go to the login page
//   password_reset -> allow the password to be changed on reset_password.php
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/auth.php';

$pdo = require __DIR__ . '/../app/includes/database.php';

$flow = $_SESSION['otp_flow'] ?? null;

if (
    !is_array($flow)
    || !in_array($flow['purpose'] ?? null, ['registration', 'password_reset'], true)
    || !is_string($flow['email'] ?? null)
) {
    redirect('login.php');
}

$purpose   = $flow['purpose'];
$flowEmail = $flow['email'];

$errors  = [];
$success = '';
$info    = pullFlash('info');

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = postString('otp');

    if (!preg_match('/^\d{' . OTP_LENGTH . '}$/', $code)) {
        $errors[] = 'Please enter the ' . OTP_LENGTH . '-digit code.';
    } else {
        try {
            $status = verifyOtp($pdo, $flowEmail, $purpose, $code);
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'OTP verification failed');
            $status = 'error';
            $errors[] = 'Something went wrong. Please try again.';
        }

        if ($status === 'locked') {
            unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);
            flash('info', 'Too many incorrect codes. Please start again to get a new code.');
            redirect($purpose === 'registration' ? 'register.php' : 'forgot_password.php');
        }

        if ($status === 'invalid') {
            $errors[] = 'That code is incorrect or has expired.';
        }

        // ---- Code accepted ------------------------------------------------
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

                // SQLSTATE 23000 = duplicate ID number, e-mail or username.
                flash('info', $exception->getCode() === '23000'
                    ? 'An account with those details already exists.'
                    : 'We could not create your account. Please try registering again.');
                redirect('register.php');
            }

            logSecurityEvent($pdo, $user['id_number'], 'registration_completed');

            unset($_SESSION['otp_flow'], $_SESSION['pending_registration']);
            flash('success', 'Your account has been created. You can now log in.');
            redirect('login.php');
        }

        if ($status === 'ok' && $purpose === 'password_reset') {
            try {
                $stmt = $pdo->prepare(
                    "SELECT id_number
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

                // Valid for 15 minutes; reset_password.php checks this.
                $_SESSION['password_reset'] = [
                    'id_number' => $user['id_number'],
                    'expires'   => time() + 900,
                ];

                logSecurityEvent($pdo, $user['id_number'], 'password_reset_code_verified');
                redirect('reset_password.php');
            }
        }
    }
}
?>

<?php
$page_title = 'Verify OTP | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Verify Your Email</h1>
        <p class="lead">Enter the six-digit verification code sent to your email.</p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <form class="form" action="verify_otp.php" method="POST">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= e($csrfToken) ?>"
            >

            <div class="field">
                <label for="otp">Verification Code</label>
                <input
                    type="text"
                    id="otp"
                    name="otp"
                    autocomplete="one-time-code"
                    inputmode="numeric"
                    pattern="[0-9]{6}"
                    minlength="6"
                    maxlength="6"
                    required
                >
            </div>

            <button class="btn btn-primary btn-block" type="submit">Verify Code</button>
        </form>

        <p class="auth-links"><a href="login.php">Return to Login</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
