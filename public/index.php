<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';

startSecureSession();

// If already logged in, go straight to the dashboard.
if (isLoggedIn()) {
    redirect('dashboard.php');
}

// Otherwise, show the landing page.
?>

<?php
$page_title = 'Online Diary System';
$auth_width = 'is-wide';
$card_class = 'hero';
require __DIR__ . '/../app/includes/partials/auth_start.php';
?>

        <h1>Online Diary</h1>
        <p class="lead">Your personal space to write, reflect, and remember.</p>

        <div class="hero-actions">
            <a class="btn btn-primary" href="login.php">Log In</a>
            <a class="btn btn-ghost" href="register.php">Create Account</a>
        </div>
<?php require __DIR__ . '/../app/includes/partials/auth_end.php'; ?>
