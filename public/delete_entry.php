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

// Retrieve the entry only if it belongs to the logged-in user.
$stmt = $pdo->prepare(
    "SELECT entry_id, title
     FROM diary_entries
     WHERE entry_id = :entry_id
       AND id_number = :id_number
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

$csrfToken = generateCsrfToken();
// ---------------------------------------------------------------------
// Delete this entry (runs only when the confirm form is submitted).
// The ownership check above already guarantees the entry is the user's.
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/error_handler.php';

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!validateCsrfToken(is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : null)) {
        logSecurityEvent($pdo, $userId, 'CSRF_REJECTED', 'Delete entry CSRF mismatch', (string) ($_SESSION['username'] ?? ''));
        http_response_code(403);
        exit('Invalid request. Please go back and try again.');
    }

    try {
        $stmt = $pdo->prepare(
            "DELETE FROM diary_entries
             WHERE entry_id = :entry_id
               AND id_number = :id_number"
        );

        $stmt->execute([
            'entry_id'  => $entryId,
            'id_number' => $userId,
        ]);

        redirect('history.php');
    } catch (PDOException $exception) {
        handleApplicationError($exception, 'Could not delete diary entry');
        $errors[] = 'Something went wrong while deleting. Please try again.';
    }
}
?>

<?php
$page_title = 'Delete Entry | Online Diary';
$active_page = 'history';
$content_class = 'is-narrow';
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<section class="card confirm">
    <h1>Delete Diary Entry</h1>

    <p>
        Are you sure you want to delete
        <strong><?= e($entry['title']) ?></strong>?
    </p>

    <p class="muted">This action cannot be undone.</p>

    <?php if (!empty($errors)): ?>
        <div class="error-message" role="alert">
            <?php foreach ($errors as $error): ?>
                <p><?= e($error) ?></p>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <form action="delete_entry.php?id=<?= (int) $entry['entry_id'] ?>" method="POST" class="actions">
        <input
            type="hidden"
            name="csrf_token"
            value="<?= e($csrfToken) ?>"
        >

        <a class="btn btn-ghost" href="view_entry.php?id=<?= (int) $entry['entry_id'] ?>">Cancel</a>
        <button class="btn btn-danger" type="submit">Confirm Delete</button>
    </form>
</section>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
