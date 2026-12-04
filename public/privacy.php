<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';

startSecureSession();
?>

<?php
$page_title = 'Privacy Notice | Online Diary';
$auth_width = 'is-wide';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Privacy Notice</h1>
        <p class="lead">Online Diary System</p>

        <div class="prose">
            <section>
                <h2>1. Information We Collect</h2>
                <p>
                    The system may collect your identification number, name,
                    birthdate, email address, residential address, username,
                    password credentials, security question answers, diary
                    preferences, and diary entries.
                </p>
                <p>
                    Technical information such as IP addresses, browser details,
                    login attempts, and security activity may also be recorded.
                </p>
            </section>

            <section>
                <h2>2. Why We Collect Your Information</h2>
                <p>
                    Information is used to create and manage your account,
                    authenticate users, recover accounts, store diary entries,
                    personalize your writing experience, and monitor system security.
                </p>
            </section>

            <section>
                <h2>3. How We Protect Your Information</h2>
                <p>
                    The system is designed to use password hashing, prepared
                    database statements, secure sessions, access controls,
                    and other security measures to help protect user information.
                </p>
                <p>
                    Diary entries are intended to remain accessible only to
                    their respective owners.
                </p>
            </section>

            <section>
                <h2>4. Data Retention</h2>
                <p>
                    For this academic project, account information and diary
                    records are intended to be retained while an account is active.
                    Deletion and retention procedures will follow the system's
                    implemented account management and security requirements.
                </p>
            </section>

            <section>
                <h2>5. Access to Information</h2>
                <p>
                    Users can access their own diary records. Authorized project
                    administrators may access necessary account and security
                    information for system administration and security monitoring.
                </p>
            </section>

            <section>
                <h2>6. Contact Information</h2>
                <p>
                    For privacy-related questions regarding this academic project,
                    contact the project team or the responsible course instructor.
                </p>
            </section>

            <p>
                By registering, you confirm that you have read this Privacy Notice
                and agree to the collection and processing of your personal data
                in accordance with the Data Privacy Act of 2012 (RA 10173).
            </p>
        </div>

        <p class="auth-links"><a href="register.php">Return to Registration</a></p>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
