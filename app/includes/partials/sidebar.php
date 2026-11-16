<?php
/**
 * app/includes/partials/sidebar.php
 * Shared sidebar for every logged-in page.
 *
 * Expects before it is included:
 *   $active_page  (string) 'dashboard' | 'new-entry' | 'history' | 'profile'
 *   $user_name    (string)
 *   function e()  (HTML escaper, defined by the page)
 *
 * NOTE: Link targets are the pages we plan to build next.
 * They do not exist yet, so those links will 404 until we create them.
 */

$nav_items = [
    'dashboard' => ['Dashboard',          'dashboard.php',  'M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'],
    'new-entry' => ['New entry',          'entry-form.php', 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z'],
    'history'   => ['Diary history',      'history.php',    'M4 4h12a4 4 0 0 1 4 4v12H8a4 4 0 0 1-4-4zM8 8h8M8 12h8'],
    'profile'   => ['Profile & settings', 'profile.php',    'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0'],
];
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
        <span class="avatar" aria-hidden="true"><?= e(mb_strtoupper(mb_substr($user_name, 0, 1))) ?></span>
        <span class="user-name"><?= e($user_name) ?></span>
        <!-- TODO (backend): point this at the real logout script in app/auth/ -->
        <a class="logout" href="logout.php">Log out</a>
    </div>
</aside>