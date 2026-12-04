<?php
/**
 * app/includes/partials/sidebar.php
 * Sidebar for every logged-in page.
 *
 * Expects:  $active_page  'dashboard' | 'new-entry' | 'history' | 'privacy'
 * Optional: $user_name    (the dashboard sets one; other pages show "My diary")
 * Needs an e() function (functions.php, or the one defined in dashboard.php).
 */
$nav_items = [
    'dashboard' => ['Dashboard',     'dashboard.php', 'M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'],
    'new-entry' => ['New entry',     'new_entry.php', 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z'],
    'history'   => ['Diary history', 'history.php',   'M4 4h12a4 4 0 0 1 4 4v12H8a4 4 0 0 1-4-4zM8 8h8M8 12h8'],
    'privacy'   => ['Privacy notice','privacy.php',   'M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z'],
];
if (function_exists('isAdmin') && isAdmin()) {
    $nav_items['admin'] = ['Security monitor', 'admin_dashboard.php', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'];
}
$sidebar_name = $user_name ?? 'My diary';
?>
<aside class="sidebar" id="sidebar" aria-label="Main navigation">
    <a class="brand" href="dashboard.php">
        <span class="brand-mark" aria-hidden="true"></span>
        <span class="brand-name">Online Diary</span>
    </a>

    <nav class="nav">
        <?php foreach ($nav_items as $key => [$label, $href, $icon]): ?>
            <a class="nav-link<?= $key === $active_page ? ' is-active' : '' ?>"
               href="<?= e($href) ?>"
               <?= $key === $active_page ? 'aria-current="page"' : '' ?>>
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="<?= e($icon) ?>"/></svg>
                <?= e($label) ?>
            </a>
        <?php endforeach; ?>
    </nav>

    <div class="sidebar-foot">
        <span class="avatar" aria-hidden="true">
            <svg viewBox="0 0 24 24"><path d="M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0"/></svg>
        </span>
        <span class="user-name"><?= e($sidebar_name) ?></span>
        <a class="logout" href="logout.php">Log out</a>
    </div>
</aside>
