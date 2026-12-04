<?php
/**
 * app/includes/partials/auth_start.php
 * Opens a centered card page (login, register, password recovery, privacy).
 * Set before including:  $page_title
 * Optional:              $auth_width = 'is-wide';  $card_class = 'paper';
 * Close it with auth_end.php.
 */
$auth_width = $auth_width ?? '';
$card_class = $card_class ?? '';
require __DIR__ . '/head.php';
?>
<body class="auth-body">
<main class="auth <?= htmlspecialchars($auth_width, ENT_QUOTES, 'UTF-8') ?>">
    <a class="auth-brand" href="index.php">
        <span class="brand-mark" aria-hidden="true"></span>
        <span class="brand-name">Online Diary</span>
    </a>
    <div class="auth-card <?= htmlspecialchars($card_class, ENT_QUOTES, 'UTF-8') ?>">
