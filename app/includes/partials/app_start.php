<?php
/**
 * app/includes/partials/app_start.php
 * Opens a logged-in page: sidebar, mobile top bar, and the content area.
 * Set before including:  $page_title, $active_page
 * Optional:              $content_class = 'is-narrow';
 * Close it with app_end.php.
 */
$active_page   = $active_page ?? '';
$content_class = $content_class ?? '';
require __DIR__ . '/head.php';
?>
<body>
<body data-idle-timeout="<?= defined('IDLE_TIMEOUT_SECONDS') ? (int) IDLE_TIMEOUT_SECONDS : 900 ?>" data-idle-warning="<?= defined('IDLE_WARNING_SECONDS') ? (int) IDLE_WARNING_SECONDS : 60 ?>">
<div class="app">

    <?php require __DIR__ . '/sidebar.php'; ?>
    <div class="scrim" id="scrim" hidden></div>

    <main class="main">
        <header class="mobile-bar">
            <button class="icon-btn" id="menuBtn" type="button" aria-label="Open menu" aria-controls="sidebar" aria-expanded="false">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
            </button>
            <span class="brand-name">Online Diary</span>
        </header>

        <div class="content <?= htmlspecialchars($content_class, ENT_QUOTES, 'UTF-8') ?>">
