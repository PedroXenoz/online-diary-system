<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';

startSecureSession();

requireLogin();

$pdo = require __DIR__ . '/../app/includes/database.php';

$userId = currentUserId();

$categories = $pdo->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id ASC"
)->fetchAll();

// Load only the logged-in user's diary entries.
$stmt = $pdo->prepare(
    "SELECT
        diary_entries.entry_id,
        diary_entries.title,
        diary_entries.created_at,
        categories.category_name
     FROM diary_entries
     LEFT JOIN categories
        ON diary_entries.category_id = categories.category_id
     WHERE diary_entries.id_number = :id_number
     ORDER BY diary_entries.created_at DESC"
);

$stmt->execute([
    'id_number' => $userId
]);

$entries = $stmt->fetchAll();
?>

<?php
$page_title = 'Diary History | Online Diary';
$active_page = 'history';
$content_class = 'is-narrow';
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<header class="page-head">
    <div>
        <h1>My Diary History</h1>
        <p class="muted">Look back on your previous thoughts and memories.</p>
    </div>
    <div class="actions">
        <a class="btn btn-ghost" href="dashboard.php">Back to Dashboard</a>
        <a class="btn btn-primary" href="new_entry.php">Write a New Entry</a>
    </div>
</header>

<?php if (empty($entries)): ?>
    <section class="card empty-card">
        <p>You haven't written any diary entries yet.</p>
        <a class="btn btn-primary" href="new_entry.php">Write your first entry</a>
    </section>
<?php else: ?>

    <div class="search">
        <label class="visually-hidden" for="entrySearch">Search your entries</label>
        <input
            type="search"
            id="entrySearch"
            placeholder="Search by title or category"
            data-search-target="#entryList"
            data-search-empty="#searchEmpty"
        >
    </div>

    <div class="entry-grid" id="entryList">
        <?php foreach ($entries as $entry): ?>
            <article
                class="card entry-row"
                data-search="<?= e(mb_strtolower($entry['title'] . ' ' . ($entry['category_name'] ?? 'Uncategorized'))) ?>"
            >
                <div class="entry-meta">
                    <time datetime="<?= e($entry['created_at']) ?>">
                        <?= e(date('F j, Y', strtotime((string) $entry['created_at']))) ?>
                    </time>
                    <span class="tag">
                        <?= e($entry['category_name'] ?? 'Uncategorized') ?>
                    </span>
                </div>

                <h2><?= e($entry['title']) ?></h2>

                <a class="text-link" href="view_entry.php?id=<?= (int) $entry['entry_id'] ?>">
                    View Entry
                </a>
            </article>
        <?php endforeach; ?>
    </div>

    <p class="empty" id="searchEmpty" hidden>No entries match your search.</p>

<?php endif; ?>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
