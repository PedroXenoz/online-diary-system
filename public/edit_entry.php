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

// Retrieve only the logged-in user's entry.
$stmt = $pdo->prepare(
    "SELECT entry_id, title, content, category_id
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

$entry['content'] = decryptSensitiveValue((string) $entry['content']);

$categories = $pdo->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id ASC"
)->fetchAll();

$csrfToken = generateCsrfToken();
// ---------------------------------------------------------------------
// Save changes to this entry (runs only when the form is submitted).
// The ownership check above already guarantees the entry is the user's.
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/error_handler.php';

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 1. Reject forged or expired forms.
    if (!validateCsrfToken(is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : null)) {
        logSecurityEvent($pdo, $userId, 'CSRF_REJECTED', 'Edit entry CSRF mismatch', (string) ($_SESSION['username'] ?? ''));
        http_response_code(403);
        exit('Invalid request. Please go back and try again.');
    }

    // 2. Read the submitted values (only plain strings are accepted).
    $title      = is_string($_POST['title'] ?? null) ? trim($_POST['title']) : '';
    $content    = is_string($_POST['content'] ?? null) ? trim($_POST['content']) : '';
    $categoryId = filter_var(
        is_string($_POST['category_id'] ?? null) ? $_POST['category_id'] : '',
        FILTER_VALIDATE_INT
    );
    $validIds   = array_map('intval', array_column($categories, 'category_id'));

    // 3. Validate.
    if ($title === '' || mb_strlen($title) > 100) {
        $errors[] = 'A title is required (100 characters maximum).';
    }

    if ($content === '') {
        $errors[] = 'Please write something in your entry.';
    }

    if ($categoryId === false || !in_array($categoryId, $validIds, true)) {
        $errors[] = 'Please choose a valid category.';
    }

    // 4. Save, then return to the entry.
    if (!$errors) {
        try {
            $stmt = $pdo->prepare(
                "UPDATE diary_entries
                 SET title = :title,
                     content = :content,
                     category_id = :category_id,
                     updated_at = NOW()
                 WHERE entry_id = :entry_id
                   AND id_number = :id_number"
            );

            $stmt->execute([
                'title'       => $title,
                'content'     => encryptSensitiveValue($content),
                'category_id' => $categoryId,
                'entry_id'    => $entryId,
                'id_number'   => $userId,
            ]);

            redirect('view_entry.php?id=' . $entryId);
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Could not update diary entry');
            $errors[] = 'Something went wrong while saving. Please try again.';
        }
    }

    // Something failed: keep what the user typed instead of the saved text.
    $entry['title']       = $title;
    $entry['content']     = $content;
    $entry['category_id'] = (int) $categoryId;
}
?>

<?php
$page_title = 'Edit Diary Entry | Online Diary';
$active_page = 'history';
$content_class = 'is-narrow';
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<header class="page-head">
    <div>
        <h1>Edit Diary Entry</h1>
        <p class="muted">Update your thoughts and memories.</p>
    </div>
</header>

<form class="card editor" action="edit_entry.php?id=<?= (int) $entry['entry_id'] ?>" method="POST">
    <input
        type="hidden"
        name="csrf_token"
        value="<?= e($csrfToken) ?>"
    >

    <?php if (!empty($errors)): ?>
        <div class="error-message" role="alert">
            <?php foreach ($errors as $error): ?>
                <p><?= e($error) ?></p>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <div class="field">
        <label class="visually-hidden" for="title">Entry Title</label>
        <input
            class="title-input"
            type="text"
            id="title"
            name="title"
            maxlength="100"
            placeholder="Give this entry a title"
            value="<?= e($entry['title']) ?>"
            required
        >
    </div>

    <div class="editor-meta">
        <label for="category">Category</label>
        <select id="category" name="category_id" required>
            <?php foreach ($categories as $category): ?>
                <option
                    value="<?= (int) $category['category_id'] ?>"
                    <?= (int) $entry['category_id'] === (int) $category['category_id'] ? 'selected' : '' ?>
                >
                    <?= e($category['category_name']) ?>
                </option>
            <?php endforeach; ?>
        </select>
    </div>

    <div class="field">
        <label class="visually-hidden" for="content">Your Thoughts</label>
        <textarea
            class="paper"
            id="content"
            name="content"
            rows="12"
            placeholder="Start writing..."
            data-counter="#wordCount"
            required
        ><?= e($entry['content']) ?></textarea>
    </div>

    <div class="editor-foot">
        <span class="muted small" id="wordCount" aria-live="polite">0 words</span>
        <div class="actions">
            <a class="btn btn-ghost" href="view_entry.php?id=<?= (int) $entry['entry_id'] ?>">Cancel</a>
            <button class="btn btn-primary" type="submit">Save Changes</button>
        </div>
    </div>
</form>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
