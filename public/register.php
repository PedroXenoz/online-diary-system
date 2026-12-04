<?php

declare(strict_types=1);

// Start the secure session.
require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/captcha.php';
startSecureSession();

// Connect to the database.
$pdo = require __DIR__ . '/../app/includes/database.php';

// Load the error handler.
require_once __DIR__ . '/../app/includes/error_handler.php';

// Initialize registration variables.
$errors = [];
$success = '';
$old = [];

// Generate a CSRF token for the registration form.
$csrfToken = generateCsrfToken();

// Load available diary categories.
$categories = $pdo->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id ASC"
)->fetchAll();

// Load the official authentication questions.
$authQuestions = $pdo->query(
    "SELECT question_id, question_text
     FROM authentication_questions
     ORDER BY question_id ASC"
)->fetchAll();

// ---------------------------------------------------------------------
// Registration (runs only when the form is submitted).
// Nothing is saved to `users` yet: the details wait in the session until
// the e-mailed code is confirmed on verify_otp.php.
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

if (isLoggedIn()) {
    redirect('dashboard.php');
}

$success          = pullFlash('success');
$info             = pullFlash('info');
$allowedLanguages = ['English', 'Filipino', 'Cebuano'];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !validateCsrfToken(postString('csrf_token'))) {
    logSecurityEvent($pdo, null, 'CSRF_REJECTED', 'Registration form CSRF mismatch', postString('username'));
    $errors[] = 'Your session expired. Please try again.';
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && postString('website') !== '') {
    // Honeypot triggered by automated bot: refuse silently.
    redirect('register.php');
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!verifyCaptchaAnswer(postString('captcha'))) {
        logSecurityEvent($pdo, null, 'CAPTCHA_FAILED', 'Registration form CAPTCHA failed', postString('username'));
        $errors[] = 'The CAPTCHA characters did not match. Please try again.';
    }

    // 1. Read what was submitted.
    $textFields = [
        'id_number', 'first_name', 'middle_name', 'family_name', 'name_extension',
        'birthdate', 'email', 'house_number', 'street', 'barangay', 'city',
        'province', 'zip_code', 'username', 'diary_title', 'preferred_language',
        'default_category', 'daily_writing_goal',
    ];

    foreach ($textFields as $field) {
        $old[$field] = postString($field);
    }

    $old['email']    = mb_strtolower($old['email']);
    $password        = postString('password', false);
    $confirmPassword = postString('confirm_password', false);

    $questionIds = [];
    $answers     = [];

    foreach ((is_array($_POST['questions'] ?? null) ? $_POST['questions'] : []) as $value) {
        $questionIds[] = is_string($value) ? trim($value) : '';
    }

    foreach ((is_array($_POST['answers'] ?? null) ? $_POST['answers'] : []) as $value) {
        $answers[] = is_string($value) ? trim($value) : '';
    }

    $old['questions'] = $questionIds;

    // 2. Validate.
    $namePattern = '/^[\p{L}\p{M}][\p{L}\p{M} .\'\-]*$/u';

    if (!preg_match('/^\d{4}-\d{4}$/', $old['id_number'])) {
        $errors[] = 'Your ID number must look like 0000-0000.';
    }

    foreach (['first_name' => 'First name', 'family_name' => 'Family name'] as $field => $label) {
        if ($old[$field] === '' || mb_strlen($old[$field]) > 50 || !preg_match($namePattern, $old[$field])) {
            $errors[] = "{$label} is required (letters only, 50 characters maximum).";
        }
    }

    foreach (['middle_name' => 'Middle name', 'name_extension' => 'Name extension'] as $field => $label) {
        if ($old[$field] !== '' && (mb_strlen($old[$field]) > 50 || !preg_match($namePattern, $old[$field]))) {
            $errors[] = "{$label} may only contain letters (50 characters maximum).";
        }
    }

    $birthdate = DateTimeImmutable::createFromFormat('!Y-m-d', $old['birthdate']);

    if (
        $birthdate === false
        || $birthdate->format('Y-m-d') !== $old['birthdate']
        || $birthdate > new DateTimeImmutable('today')
        || $birthdate < new DateTimeImmutable('1900-01-01')
    ) {
        $errors[] = 'Please enter a valid birthdate.';
    } elseif ($birthdate->diff(new DateTimeImmutable('today'))->y < MIN_REGISTRATION_AGE) {
        $errors[] = 'You must be at least 18 years old to register.';
    }

    if ($old['email'] === '' || mb_strlen($old['email']) > 255 || !filter_var($old['email'], FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid e-mail address.';
    }

    $addressRules = [
        'house_number' => ['House number', 50],
        'street'       => ['Street', 100],
        'barangay'     => ['Barangay', 100],
        'city'         => ['City / Municipality', 100],
        'province'     => ['Province', 100],
    ];

    foreach ($addressRules as $field => [$label, $maxLength]) {
        if ($old[$field] === '' || mb_strlen($old[$field]) > $maxLength) {
            $errors[] = "{$label} is required ({$maxLength} characters maximum).";
        }
    }

    if (!preg_match('/^[0-9A-Za-z\- ]{3,10}$/', $old['zip_code'])) {
        $errors[] = 'Please enter a valid ZIP code.';
    }

    if (!preg_match('/^[A-Za-z0-9_]{6,20}$/', $old['username'])) {
        $errors[] = 'Your username must be 6 to 20 characters: letters, numbers, or underscores.';
    }

    $errors = array_merge($errors, passwordErrors($password, $confirmPassword, $old['username']));

    $validQuestionIds = array_map('strval', array_column($authQuestions, 'question_id'));

    if (
        count($questionIds) !== 3
        || count($answers) !== 3
        || count(array_unique($questionIds)) !== 3
        || array_diff($questionIds, $validQuestionIds) !== []
    ) {
        $errors[] = 'Please choose three different security questions.';
    }

    $old['answers'] = $answers;
    $old['privacy_consent'] = postString('privacy_consent');

    foreach ($answers as $answer) {
        if (mb_strlen($answer) < 2 || mb_strlen($answer) > 50) {
            $errors[] = 'Each security answer must be 2 to 50 characters long.';
            break;
        }
    }

    if (mb_strlen($old['diary_title']) < 3 || mb_strlen($old['diary_title']) > 40) {
        $errors[] = 'Your diary title must be 3 to 40 characters long.';
    }

    if (!in_array($old['preferred_language'], $allowedLanguages, true)) {
        $errors[] = 'Please choose a writing language.';
    }

    $validCategoryIds = array_map('strval', array_column($categories, 'category_id'));

    if (!in_array($old['default_category'], $validCategoryIds, true)) {
        $errors[] = 'Please choose a default category.';
    }

    $writingGoal = null;

    if ($old['daily_writing_goal'] !== '') {
        $writingGoal = filter_var(
            $old['daily_writing_goal'],
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => 1000]]
        );

        if ($writingGoal === false) {
            $errors[] = 'Your daily writing goal must be a number from 1 to 1000.';
            $writingGoal = null;
        }
    }

    if (postString('privacy_consent') !== '1') {
        $errors[] = 'You must accept the Privacy Notice to create an account.';
    }

    // 3. Make sure the ID number, e-mail and username are not already used.
    if (!$errors) {
        try {
            $stmt = $pdo->prepare(
                "SELECT id_number, email, username
                 FROM users
                 WHERE id_number = :id_number
                    OR email = :email
                    OR username = :username"
            );
            $stmt->execute([
                'id_number' => $old['id_number'],
                'email'     => $old['email'],
                'username'  => $old['username'],
            ]);

            $usernameTaken = false;
            $idOrEmailTaken = false;

            foreach ($stmt->fetchAll() as $row) {
                if (mb_strtolower((string) $row['username']) === mb_strtolower($old['username'])) {
                    $usernameTaken = true;
                }
                if ($row['id_number'] === $old['id_number'] || mb_strtolower((string) $row['email']) === $old['email']) {
                    $idOrEmailTaken = true;
                }
            }

            if ($usernameTaken) {
                $errors[] = 'That username is already taken.';
            }
            if ($idOrEmailTaken) {
                $errors[] = 'An account with this ID number or e-mail address already exists.';
            }
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Registration lookup failed');
            $errors[] = 'Something went wrong. Please try again.';
        }
    }

    // 4. Everything is valid: e-mail a code and wait for the user to confirm it.
    if (!$errors) {
        try {
            $code = createOtp($pdo, $old['email'], 'registration');

            if ($code === null) {
                $errors[] = 'A code was just sent to this e-mail address. Please wait a minute before trying again.';
            } elseif (!sendOtpEmail($old['email'], $code, 'registration')) {
                $errors[] = 'We could not send the verification e-mail. Please check the address and try again.';
            } else {
                $questionRows = [];

                foreach ($questionIds as $index => $questionId) {
                    $questionRows[] = [
                        'question_id' => (int) $questionId,
                        'answer_hash' => password_hash(normalizeAnswer($answers[$index]), PASSWORD_DEFAULT),
                    ];
                }

                $_SESSION['pending_registration'] = [
                    'created' => time(),
                    'user' => [
                        'id_number'      => $old['id_number'],
                        'first_name'     => $old['first_name'],
                        'middle_name'    => $old['middle_name'] !== '' ? $old['middle_name'] : null,
                        'family_name'    => $old['family_name'],
                        'name_extension' => $old['name_extension'] !== '' ? $old['name_extension'] : null,
                        'birthdate'      => $old['birthdate'],
                        'email'          => $old['email'],
                        'username'       => $old['username'],
                        'house_number'   => $old['house_number'],
                        'street'         => $old['street'],
                        'barangay'       => $old['barangay'],
                        'city'           => $old['city'],
                        'province'       => $old['province'],
                        'zip_code'       => $old['zip_code'],
                    ],
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                    'preferences' => [
                        'diary_title'         => $old['diary_title'],
                        'preferred_language'  => $old['preferred_language'],
                        'default_category_id' => (int) $old['default_category'],
                        'daily_writing_goal'  => $writingGoal,
                    ],
                    'questions' => $questionRows,
                ];

                $_SESSION['otp_flow'] = [
                    'purpose'  => 'registration',
                    'email'    => $old['email'],
                    'username' => $old['username'],
                ];

                logSecurityEvent($pdo, $old['id_number'], 'OTP_SENT', 'Registration OTP emailed', $old['username']);

                flash('info', 'We sent a ' . OTP_LENGTH . '-digit code to ' . maskEmail($old['email'])
                    . '. It expires in ' . OTP_LIFETIME_MINUTES . ' minutes.');

                redirect('verify_otp.php');
            }
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Registration failed');
            $errors[] = 'Something went wrong. Please try again.';
        }
    }
}

// Keep submitted values available if server-side validation reports an error.
$v = static fn (string $key): string => htmlspecialchars((string) ($old[$key] ?? ''), ENT_QUOTES, 'UTF-8');
$answerValue = static fn (int $index): string => htmlspecialchars((string) ($old['answers'][$index] ?? ''), ENT_QUOTES, 'UTF-8');

// If PHP validation fails, reopen the earliest step likely to contain an error.
$initialStep = 0;
if ($errors) {
    $errorText = implode(' ', $errors);
    $errorStepRules = [
        0 => '/ID number|First name|Family name|Middle name|Name extension|birthdate/i',
        1 => '/e-mail|email|House number|Street|Barangay|City|Province|ZIP/i',
        2 => '/username|password/i',
        3 => '/security question|security answer/i',
        4 => '/diary title|language|category|writing goal|Privacy Notice|privacy/i',
        5 => '/CAPTCHA/i',
    ];
    foreach ($errorStepRules as $step => $pattern) {
        if (preg_match($pattern, $errorText)) {
            $initialStep = $step;
            break;
        }
    }
}
?>

<?php
$page_title = 'Create Account | Online Diary';
$auth_width = 'is-wide';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

<div class="register-shell" data-initial-step="<?= (int) $initialStep ?>">
    <header class="register-heading">
        <span class="register-eyebrow"><span class="eyebrow-dot"></span> YOUR PRIVATE SPACE STARTS HERE</span>
        <h1>Create an account<br><em>worth writing for.</em></h1>
        <p class="lead">A few thoughtful steps, then your personal diary is ready.</p>
    </header>

    <?php require __DIR__ . '/../app/includes/partials/alerts.php'; ?>

    <div class="wizard-frame">
        <aside class="wizard-rail" aria-label="Registration progress">
            <div class="rail-topline"><span>YOUR JOURNEY</span><span class="rail-count" id="wizard-count">01 / 06</span></div>
            <div class="wizard-progress-track"><span id="wizard-progress-fill"></span></div>
            <ol class="wizard-steps" id="wizard-steps">
                <li class="wizard-step-nav is-active" data-step-nav="0"><span class="step-number">01</span><span><strong>About you</strong><small>Personal details</small></span></li>
                <li class="wizard-step-nav" data-step-nav="1"><span class="step-number">02</span><span><strong>Where to reach you</strong><small>Contact and address</small></span></li>
                <li class="wizard-step-nav" data-step-nav="2"><span class="step-number">03</span><span><strong>Your account</strong><small>Login credentials</small></span></li>
                <li class="wizard-step-nav" data-step-nav="3"><span class="step-number">04</span><span><strong>Account recovery</strong><small>Security questions</small></span></li>
                <li class="wizard-step-nav" data-step-nav="4"><span class="step-number">05</span><span><strong>Your diary</strong><small>Personal preferences</small></span></li>
                <li class="wizard-step-nav" data-step-nav="5"><span class="step-number">06</span><span><strong>Final check</strong><small>Review and verify</small></span></li>
            </ol>
            <div class="rail-note"><span class="rail-note-icon" aria-hidden="true">✦</span><p><strong>Your words are yours.</strong><br>We take your privacy and account security seriously.</p></div>
        </aside>

        <form class="form registration-wizard" id="registration-wizard" method="POST" action="register.php" novalidate>
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
            <div class="hp-field" aria-hidden="true">
                <label for="website">Website</label>
                <input type="text" id="website" name="website" value="" tabindex="-1" autocomplete="off">
            </div>

            <section class="wizard-panel is-active" data-step="0" aria-labelledby="step-title-0">
                <div class="panel-kicker">STEP 01 <span>·</span> THE BASICS</div>
                <h2 id="step-title-0">First, let's get to know you.</h2>
                <p class="panel-description">Tell us a little about yourself. This helps us set up your personal diary.</p>
                <div class="form-grid">
                    <div class="field span-2"><label for="id_number">Student / ID Number</label><input type="text" id="id_number" name="id_number" value="<?= $v('id_number') ?>" placeholder="e.g. 2024-1234" pattern="[0-9]{4}-[0-9]{4}" maxlength="9" autocomplete="off" required></div>
                    <div class="field"><label for="first_name">First Name</label><input type="text" id="first_name" name="first_name" value="<?= $v('first_name') ?>" placeholder="Enter your first name" maxlength="50" autocomplete="given-name" required></div>
                    <div class="field"><label for="middle_name">Middle Name <span class="optional">OPTIONAL</span></label><input type="text" id="middle_name" name="middle_name" value="<?= $v('middle_name') ?>" placeholder="Enter your middle name" maxlength="50" autocomplete="additional-name"></div>
                    <div class="field"><label for="family_name">Family Name</label><input type="text" id="family_name" name="family_name" value="<?= $v('family_name') ?>" placeholder="Enter your family name" maxlength="50" autocomplete="family-name" required></div>
                    <div class="field"><label for="name_extension">Name Extension <span class="optional">OPTIONAL</span></label><input type="text" id="name_extension" name="name_extension" value="<?= $v('name_extension') ?>" placeholder="e.g. Jr., III" maxlength="50"></div>
                    <div class="field"><label for="birthdate">Birthdate</label><input type="date" id="birthdate" name="birthdate" value="<?= $v('birthdate') ?>" autocomplete="bday" required></div>
                    <div class="field"><label for="age">Age</label><input type="text" id="age" name="age" value="" placeholder="Auto-calculated" readonly></div>
                </div>
            </section>

            <section class="wizard-panel" data-step="1" aria-labelledby="step-title-1" hidden>
                <div class="panel-kicker">STEP 02 <span>·</span> STAY CONNECTED</div>
                <h2 id="step-title-1">Where can we reach you?</h2>
                <p class="panel-description">Your email will be used to verify your account and help you recover access.</p>
                <div class="form-grid">
                    <div class="field span-2"><label for="email">Email Address</label><input type="email" id="email" name="email" value="<?= $v('email') ?>" placeholder="you@example.com" maxlength="255" autocomplete="email" required></div>
                    <div class="field"><label for="house_number">House Number</label><input type="text" id="house_number" name="house_number" value="<?= $v('house_number') ?>" placeholder="House or unit number" maxlength="50" autocomplete="address-line1" required></div>
                    <div class="field"><label for="street">Street</label><input type="text" id="street" name="street" value="<?= $v('street') ?>" placeholder="Street name" maxlength="100" required></div>
                    <div class="field"><label for="barangay">Barangay</label><input type="text" id="barangay" name="barangay" value="<?= $v('barangay') ?>" placeholder="Your barangay" maxlength="100" required></div>
                    <div class="field"><label for="city">City / Municipality</label><input type="text" id="city" name="city" value="<?= $v('city') ?>" placeholder="City or municipality" maxlength="100" required></div>
                    <div class="field"><label for="province">Province</label><input type="text" id="province" name="province" value="<?= $v('province') ?>" placeholder="Your province" maxlength="100" required></div>
                    <div class="field"><label for="zip_code">ZIP Code</label><input type="text" id="zip_code" name="zip_code" value="<?= $v('zip_code') ?>" placeholder="ZIP code" maxlength="10" required></div>
                </div>
            </section>

            <section class="wizard-panel" data-step="2" aria-labelledby="step-title-2" hidden>
                <div class="panel-kicker">STEP 03 <span>·</span> MAKE IT YOURS</div>
                <h2 id="step-title-2">Create your sign-in details.</h2>
                <p class="panel-description">Choose a username and a strong password to keep your diary protected.</p>
                <div class="form-grid">
                    <div class="field span-2"><label for="username">Username</label><input type="text" id="username" name="username" value="<?= $v('username') ?>" placeholder="Choose a username (6–20 characters)" minlength="6" maxlength="20" autocomplete="username" required><small class="field-hint">Use 6–20 letters, numbers, or underscores.</small><small class="field-hint" id="username-availability" aria-live="polite"></small></div>
                    <div class="field"><label for="password">Password</label><input type="password" id="password" name="password" placeholder="Create a strong password" minlength="8" maxlength="64" autocomplete="new-password" required></div>
                    <div class="field"><label for="confirm_password">Confirm Password</label><input type="password" id="confirm_password" name="confirm_password" placeholder="Enter your password again" minlength="8" maxlength="64" autocomplete="new-password" required></div>
                    <div class="password-meter-wrap span-2" aria-live="polite"><div class="password-meter-head"><span>Password strength</span><strong id="password-strength-label">Not checked</strong></div><div class="password-meter"><span id="password-strength-fill"></span></div><ul class="password-checklist" id="password-checklist"><li data-rule="length">At least 8 characters</li><li data-rule="letter">At least one letter</li><li data-rule="number">At least one number</li><li data-rule="match">Passwords match</li></ul></div>
                </div>
            </section>

            <section class="wizard-panel" data-step="3" aria-labelledby="step-title-3" hidden>
                <div class="panel-kicker">STEP 04 <span>·</span> EXTRA PROTECTION</div>
                <h2 id="step-title-3">Set up your recovery questions.</h2>
                <p class="panel-description">Choose three different questions. Use answers you can remember but others cannot easily guess.</p>
                <?php for ($i = 1; $i <= 3; $i++): ?>
                    <div class="security-pair">
                        <div class="security-pair-heading"><span>0<?= $i ?></span><strong>Recovery question <?= $i ?></strong></div>
                        <div class="form-grid">
                            <div class="field"><label for="question_<?= $i ?>">Choose a question</label><select id="question_<?= $i ?>" name="questions[]" required><option value="">Select a question</option><?php foreach ($authQuestions as $question): ?><option value="<?= (int) $question['question_id'] ?>" <?= (string) ($old['questions'][$i - 1] ?? '') === (string) $question['question_id'] ? 'selected' : '' ?>><?= htmlspecialchars($question['question_text'], ENT_QUOTES, 'UTF-8') ?></option><?php endforeach; ?></select></div>
                            <div class="field"><label for="answer_<?= $i ?>">Your answer</label><input type="text" id="answer_<?= $i ?>" name="answers[]" value="<?= $answerValue($i - 1) ?>" placeholder="Enter your answer" minlength="2" maxlength="50" autocomplete="off" required></div>
                        </div>
                    </div>
                <?php endfor; ?>
                <p class="field-hint" id="question-distinct-hint">Each question must be different. Your answers are stored securely as hashes.</p>
            </section>

            <section class="wizard-panel" data-step="4" aria-labelledby="step-title-4" hidden>
                <div class="panel-kicker">STEP 05 <span>·</span> YOUR WRITING SPACE</div>
                <h2 id="step-title-4">Give your diary a personal touch.</h2>
                <p class="panel-description">You can change these preferences later in your account.</p>
                <div class="form-grid">
                    <div class="field span-2"><label for="diary_title">Diary Title</label><input type="text" id="diary_title" name="diary_title" value="<?= $v('diary_title') ?>" minlength="3" maxlength="40" placeholder="e.g. Moments, Memories & Me" required></div>
                    <div class="field"><label for="preferred_language">Preferred Writing Language</label><select id="preferred_language" name="preferred_language" required><option value="">Choose a language</option><option value="English" <?= $v('preferred_language') === 'English' ? 'selected' : '' ?>>English</option><option value="Filipino" <?= $v('preferred_language') === 'Filipino' ? 'selected' : '' ?>>Filipino</option><option value="Cebuano" <?= $v('preferred_language') === 'Cebuano' ? 'selected' : '' ?>>Cebuano</option></select></div>
                    <div class="field"><label for="default_category">Default Entry Category</label><select id="default_category" name="default_category" required><option value="">Choose a category</option><?php foreach ($categories as $category): ?><option value="<?= (int) $category['category_id'] ?>" <?= $v('default_category') === (string) $category['category_id'] ? 'selected' : '' ?>><?= htmlspecialchars($category['category_name'], ENT_QUOTES, 'UTF-8') ?></option><?php endforeach; ?></select></div>
                    <div class="field span-2"><label for="daily_writing_goal">Daily Writing Goal <span class="optional">OPTIONAL</span></label><input type="number" id="daily_writing_goal" name="daily_writing_goal" value="<?= $v('daily_writing_goal') ?>" min="1" max="1000" placeholder="e.g. 200 words"></div>
                </div>
                <div class="consent-card"><div class="consent-icon" aria-hidden="true">✦</div><div><strong>Your privacy matters.</strong><p>Read our <a class="inline-link" href="privacy.php" target="_blank" rel="noopener">Privacy Notice</a> before continuing.</p></div><label class="check consent-check"><input type="checkbox" name="privacy_consent" value="1" <?= ($old['privacy_consent'] ?? '') === '1' ? 'checked' : '' ?> required><span>I have read and agree to the collection and processing of my personal data in accordance with the Data Privacy Act of 2012 (RA 10173).</span></label></div>
            </section>

            <section class="wizard-panel" data-step="5" aria-labelledby="step-title-5" hidden>
                <div class="panel-kicker">STEP 06 <span>·</span> ONE LAST THING</div>
                <h2 id="step-title-5">Review, then make it official.</h2>
                <p class="panel-description">Take a moment to review your details. Your account will only be created after you verify your email.</p>
                <div class="review-card">
                    <div class="review-card-head"><span>ACCOUNT SUMMARY</span><span class="review-sparkle">✦</span></div>
                    <dl class="review-grid">
                        <div><dt>Full name</dt><dd data-review="full-name">Not provided yet</dd></div>
                        <div><dt>ID number</dt><dd data-review="id_number">Not provided yet</dd></div>
                        <div><dt>Email address</dt><dd data-review="email">Not provided yet</dd></div>
                        <div><dt>Username</dt><dd data-review="username">Not provided yet</dd></div>
                        <div><dt>Diary title</dt><dd data-review="diary_title">Not provided yet</dd></div>
                        <div><dt>Writing language</dt><dd data-review="preferred_language">Not selected yet</dd></div>
                    </dl>
                    <p class="review-edit-note">Need to change something? Use Back to revisit any section.</p>
                </div>
                <div class="captcha-panel captcha-field">
                    <div><span class="captcha-kicker">SECURITY CHECK</span><h3>Prove you're human.</h3><p>Enter the six scrambled characters shown below. This helps protect new accounts from automated sign-ups.</p></div>
                    <div class="captcha-image-row"><img id="register-captcha-image" src="captcha.php" alt="CAPTCHA with scrambled characters" width="230" height="72"><button class="btn btn-ghost captcha-refresh" type="button" data-captcha-refresh="register-captcha-image" aria-label="Refresh CAPTCHA">↻ <span>Refresh</span></button></div>
                    <div class="field"><label for="captcha">Enter the characters</label><input type="text" id="captcha" name="captcha" maxlength="6" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Type the 6 characters" required></div>
                </div>
                <div class="verify-note"><span aria-hidden="true">✉</span><p>After you submit, we'll email you a six-digit code. Your account is created only after that code is verified.</p></div>
            </section>

            <footer class="wizard-controls">
                <button class="btn btn-ghost wizard-back" id="wizard-back" type="button" hidden>← <span>Back</span></button>
                <span class="wizard-save-note" id="wizard-save-note">Your progress stays here while you move between steps.</span>
                <button class="btn btn-primary wizard-next" id="wizard-next" type="button">Continue <span aria-hidden="true">→</span></button>
                <button class="btn btn-primary wizard-submit" id="wizard-submit" type="submit" hidden>Send verification code <span aria-hidden="true">→</span></button>
            </footer>
        </form>
    </div>
    <p class="auth-links register-login-link"><span>Already have an account? <a href="login.php">Log in</a></span><span>Protected with secure verification</span></p>
</div>
<script src="assets/js/registration-wizard.js" defer></script>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
