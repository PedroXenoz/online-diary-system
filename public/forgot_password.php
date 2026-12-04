<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/captcha.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();
sendNoCacheHeaders();

$csrfToken = generateCsrfToken();
$pdo       = require __DIR__ . '/../app/includes/database.php';

$errors  = [];
$success = '';
$info    = pullFlash('info');
$old     = ['username' => ''];

// Cancel flow if user requests restart.
if (isset($_GET['restart']) && $_GET['restart'] === '1') {
    unset($_SESSION['forgot_flow']);
}

$flow = $_SESSION['forgot_flow'] ?? null;

// Deterministic fallback questions when username does not exist (prevents enumeration).
function fallbackQuestionsFor(PDO $pdo, string $username): array
{
    $all = $pdo->query("SELECT question_id, question_text FROM authentication_questions ORDER BY question_id ASC")->fetchAll();
    if (count($all) <= 3) {
        return $all;
    }
    $seed = abs(crc32(mb_strtolower($username)));
    $n    = count($all);
    $i1   = $seed % $n;
    $i2   = ($i1 + 3) % $n;
    $i3   = ($i1 + 5) % $n;
    return [$all[$i1], $all[$i2], $all[$i3]];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    logSecurityEvent($pdo, null, 'CSRF_REJECTED', 'Forgot password CSRF mismatch', postString('username'));
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && postString('step') === 'identify') {
    if (!verifyCaptchaAnswer(postString('captcha'))) {
        logSecurityEvent($pdo, null, 'CAPTCHA_FAILED', 'Forgot password CAPTCHA failed', postString('username'));
        $errors[] = 'The CAPTCHA characters did not match. Please try again.';
    } else {
        $username        = postString('username');
        $old['username'] = mb_substr($username, 0, USERNAME_MAX_LENGTH);

        if ($username === '') {
            $errors[] = 'Please enter your username.';
        } elseif (isIpBlocked($pdo)) {
            $errors[] = 'Too many failed attempts from this IP address. Please try again later.';
        } else {
            $remaining = accountLockoutRemaining($pdo, $username);
            if ($remaining > 0) {
                $errors[] = 'This account is temporarily locked. Please wait ' . $remaining . ' second(s).';
            } else {
                try {
                    $stmt = $pdo->prepare(
                        "SELECT id_number, username, email, account_status
                         FROM users
                         WHERE username = :username
                         LIMIT 1"
                    );
                    $stmt->execute(['username' => $username]);
                    $user = $stmt->fetch();

                    $questions = [];
                    if (is_array($user) && $user['account_status'] === 'active') {
                        $qStmt = $pdo->prepare(
                            "SELECT aq.question_id, aq.question_text
                             FROM user_security_questions usq
                             JOIN authentication_questions aq ON aq.question_id = usq.question_id
                             WHERE usq.id_number = :id_number
                             ORDER BY usq.id ASC
                             LIMIT 3"
                        );
                        $qStmt->execute(['id_number' => $user['id_number']]);
                        $questions = $qStmt->fetchAll();
                    }

                    if (count($questions) !== 3) {
                        $questions = fallbackQuestionsFor($pdo, $username);
                    }

                    logSecurityEvent(
                        $pdo,
                        is_array($user) ? (string) $user['id_number'] : null,
                        'RESET_REQUESTED',
                        'Password recovery started',
                        $username
                    );

                    $_SESSION['forgot_flow'] = [
                        'step'      => 'question',
                        'username'  => $username,
                        'id_number' => is_array($user) && $user['account_status'] === 'active' ? (string) $user['id_number'] : null,
                        'email'     => is_array($user) && $user['account_status'] === 'active' ? (string) $user['email'] : null,
                        'questions' => $questions,
                    ];
                    $flow = $_SESSION['forgot_flow'];
                } catch (PDOException $exception) {
                    handleApplicationError($exception, 'Forgot password lookup failed');
                    $errors[] = 'Something went wrong. Please try again.';
                }
            }
        }
    }
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && postString('step') === 'verify_question') {
    if (!is_array($flow) || ($flow['step'] ?? '') !== 'question') {
        redirect('forgot_password.php');
    }

    $username   = (string) $flow['username'];
    $questionId = filter_var(postString('question_id'), FILTER_VALIDATE_INT);
    $answer     = postString('answer');
    $reAnswer   = postString('re_answer');
    $validIds   = array_map('intval', array_column($flow['questions'] ?? [], 'question_id'));

    if (isIpBlocked($pdo)) {
        $errors[] = 'Too many failed attempts from this IP address. Please try again later.';
    } elseif (accountLockoutRemaining($pdo, $username) > 0) {
        $errors[] = 'This account is temporarily locked. Please wait ' . accountLockoutRemaining($pdo, $username) . ' second(s).';
    } elseif ($questionId === false || !in_array($questionId, $validIds, true)) {
        $errors[] = 'Please select one of the listed security questions.';
    } elseif ($answer === '' || $reAnswer === '') {
        $errors[] = 'Please enter and re-enter your security answer.';
    } elseif (!hash_equals(normalizeAnswer($answer), normalizeAnswer($reAnswer))) {
        $errors[] = 'Your security answers do not match.';
    } else {
        try {
            $verified = false;
            $userRow  = null;

            if (!empty($flow['id_number'])) {
                $uStmt = $pdo->prepare("SELECT id_number, username, email, account_status FROM users WHERE id_number = :id LIMIT 1");
                $uStmt->execute(['id' => $flow['id_number']]);
                $userRow = $uStmt->fetch();

                $aStmt = $pdo->prepare(
                    "SELECT answer_hash
                     FROM user_security_questions
                     WHERE id_number = :id_number AND question_id = :question_id
                     LIMIT 1"
                );
                $aStmt->execute([
                    'id_number'   => $flow['id_number'],
                    'question_id' => $questionId,
                ]);
                $storedHash = $aStmt->fetchColumn();
                if (is_string($storedHash) && password_verify(normalizeAnswer($answer), $storedHash)) {
                    $verified = true;
                }
            }

            if ($verified && is_array($userRow)) {
                $otpResult = issueOtp($pdo, (string) $userRow['email'], 'password_reset');
                if (!$otpResult['ok']) {
                    $errors[] = $otpResult['reason'] === 'cooldown'
                        ? 'Please wait ' . $otpResult['wait'] . ' second(s) before requesting another code.'
                        : 'Too many OTP requests. Please try again after 15 minutes.';
                } elseif (!sendOtpEmail((string) $userRow['email'], (string) $otpResult['code'], 'password_reset')) {
                    $errors[] = 'Could not send reset code email. Please try again.';
                } else {
                    logSecurityEvent($pdo, (string) $userRow['id_number'], 'OTP_SENT', 'Password reset OTP emailed', $username);
                    $_SESSION['otp_flow'] = [
                        'purpose'   => 'password_reset',
                        'email'     => (string) $userRow['email'],
                        'id_number' => (string) $userRow['id_number'],
                        'username'  => $username,
                    ];
                    unset($_SESSION['forgot_flow']);
                    flash('info', 'A ' . OTP_LENGTH . '-digit reset code has been sent to ' . maskEmail((string) $userRow['email']) . '. It expires in ' . OTP_LIFETIME_MINUTES . ' minutes.');
                    redirect('verify_otp.php');
                }
            } else {
                // Wrong security answer counts toward the SAME lockout & IP block.
                $knownId = is_array($userRow) ? (string) $userRow['id_number'] : null;
                recordLoginAttempt($pdo, $knownId, $username, false);
                checkAndRecordIpBlock($pdo, $username);
                $failInfo = recordAccountFailureDetailed($pdo, $username);

                logSecurityEvent($pdo, $knownId, 'LOGIN_FAILED', 'Wrong security question answer during recovery', $username);

                if ($failInfo['seconds'] > 0) {
                    logSecurityEvent(
                        $pdo,
                        $knownId,
                        'LOCKOUT_TIER_' . $failInfo['level'],
                        'Account locked from recovery for ' . $failInfo['seconds'] . ' seconds',
                        $username
                    );
                    if ($failInfo['new_tier'] && is_array($userRow)) {
                        sendSecurityAlertEmail($pdo, $userRow, 'lockout', $failInfo);
                    }
                    $errors[] = 'Too many failed attempts. Your account is temporarily locked for ' . $failInfo['seconds'] . ' seconds.';
                } else {
                    $errors[] = 'Verification failed. Please check your answer and try again.';
                }
            }
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Security question verification failed');
            $errors[] = 'Something went wrong. Please try again.';
        }
    }
}

$inQuestionStep = is_array($flow) && ($flow['step'] ?? '') === 'question';
?>

<?php
$page_title = 'Forgot Password | Online Diary';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Forgot Password?</h1>
        <p class="lead">
            <?= $inQuestionStep
                ? 'Answer one of your registered security questions to receive a reset code.'
                : 'Enter your username and complete the security check to recover your account.' ?>
        </p>

        <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

        <?php if (!$inQuestionStep): ?>
            <form class="form" action="forgot_password.php" method="POST">
                <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                <input type="hidden" name="step" value="identify">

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

                <div class="field captcha-field">
                    <label for="captcha">Security check</label>
                    <div class="captcha-image-row">
                        <img id="forgot-captcha-image" src="captcha.php" alt="CAPTCHA with scrambled characters" width="230" height="72">
                        <button class="btn btn-secondary" type="button" data-captcha-refresh="forgot-captcha-image" aria-label="Refresh CAPTCHA">Refresh</button>
                    </div>
                    <input type="text" id="captcha" name="captcha" maxlength="6" autocomplete="off" autocapitalize="off" spellcheck="false" required>
                    <small class="hint">Enter the six characters shown in the image. CAPTCHA is case-insensitive.</small>
                </div>

                <button class="btn btn-primary btn-block" type="submit">Continue</button>
            </form>
        <?php else: ?>
            <form class="form" action="forgot_password.php" method="POST">
                <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                <input type="hidden" name="step" value="verify_question">

                <div class="field">
                    <label for="question_id">Choose the following question</label>
                    <select id="question_id" name="question_id" required>
                        <option value="">Select a question</option>
                        <?php foreach ($flow['questions'] as $q): ?>
                            <option value="<?= (int) $q['question_id'] ?>"><?= e((string) $q['question_text']) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="field">
                    <label for="answer">Your Answer</label>
                    <input type="text" id="answer" name="answer" autocomplete="off" maxlength="50" required>
                </div>

                <div class="field">
                    <label for="re_answer">Re-enter Answer</label>
                    <input type="text" id="re_answer" name="re_answer" autocomplete="off" maxlength="50" required>
                </div>

                <button class="btn btn-primary btn-block" type="submit">Verify Answer</button>
            </form>
            <p class="auth-links"><a href="forgot_password.php?restart=1">Use a different username</a></p>
        <?php endif; ?>

        <p class="auth-links"><a href="login.php">Return to Login</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
