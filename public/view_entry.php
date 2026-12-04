<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();

requireLogin();

$pdo = require __DIR__ . '/../app/includes/database.php';

$userId = currentUserId();
$entryId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if (!$entryId || $entryId < 1) {
    http_response_code(404);
    exit('Diary entry not found.');
}

// Retrieve only an entry belonging to the logged-in user.
$stmt = $pdo->prepare(
    "SELECT
        diary_entries.entry_id,
        diary_entries.title,
        diary_entries.content,
        diary_entries.created_at,
        diary_entries.updated_at,
        categories.category_name
     FROM diary_entries
     LEFT JOIN categories
        ON diary_entries.category_id = categories.category_id
     WHERE diary_entries.entry_id = :entry_id
       AND diary_entries.id_number = :id_number
     LIMIT 1"
);

$stmt->execute([
    'entry_id' => $entryId,
    'id_number' => $userId
]);

$entry = $stmt->fetch();

if (!$entry) {
    http_response_code(404);
    exit('Diary entry not found.');
}

$entry['content'] = decryptSensitiveValue((string) $entry['content']);
?>

<?php
$page_title = $entry['title'] . ' | Online Diary';
$active_page = 'history';
$content_class = 'is-narrow';
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<article class="card reader">
    <header>
        <div class="entry-meta">
            <span class="tag"><?= e($entry['category_name'] ?? 'Uncategorized') ?></span>
        </div>

        <h1><?= e($entry['title']) ?></h1>

        <p class="reader-dates">
            <span>Created: <?= e(date('F j, Y, g:i A', strtotime((string) $entry['created_at']))) ?></span>
            <?php if (!empty($entry['updated_at'])): ?>
            <span>Last Updated: <?= e(date('F j, Y, g:i A', strtotime((string) $entry['updated_at']))) ?></span>
            <?php endif; ?>
        </p>
    </header>

    <div class="reader-body">
        <?= nl2br(e($entry['content'])) ?>
    </div>
</article>

<div class="actions below-card">
    <a class="btn btn-primary" href="edit_entry.php?id=<?= (int) $entry['entry_id'] ?>">Edit Entry</a>
    <a class="btn btn-danger-ghost" href="delete_entry.php?id=<?= (int) $entry['entry_id'] ?>">Delete Entry</a>
    <a class="btn btn-ghost" href="history.php">Back to Diary History</a>
</div>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
