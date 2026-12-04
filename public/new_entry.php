<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();

requireLogin();

$pdo = require __DIR__ . '/../app/includes/database.php';

$csrfToken = generateCsrfToken();

$categories = $pdo->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id ASC"
)->fetchAll();
// ---------------------------------------------------------------------
// Save a new diary entry (runs only when the form is submitted).
// ---------------------------------------------------------------------
require_once __DIR__ . '/../app/includes/error_handler.php';

$errors = [];
$old = ['title' => '', 'content' => '', 'category_id' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 1. Reject forged or expired forms.
    if (!validateCsrfToken(is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : null)) {
        logSecurityEvent($pdo, currentUserId(), 'CSRF_REJECTED', 'New entry CSRF mismatch', (string) ($_SESSION['username'] ?? ''));
        http_response_code(403);
        exit('Invalid request. Please go back and try again.');
    }

    // 2. Read the submitted values (only plain strings are accepted).
    $old['title']       = is_string($_POST['title'] ?? null) ? trim($_POST['title']) : '';
    $old['content']     = is_string($_POST['content'] ?? null) ? trim($_POST['content']) : '';
    $old['category_id'] = is_string($_POST['category_id'] ?? null) ? $_POST['category_id'] : '';

    // 3. Validate.
    $categoryId = filter_var($old['category_id'], FILTER_VALIDATE_INT);
    $validIds   = array_map('intval', array_column($categories, 'category_id'));

    if ($old['title'] === '' || mb_strlen($old['title']) > 100) {
        $errors[] = 'A title is required (100 characters maximum).';
    }

    if ($old['content'] === '') {
        $errors[] = 'Please write something in your entry.';
    }

    if ($categoryId === false || !in_array($categoryId, $validIds, true)) {
        $errors[] = 'Please choose a valid category.';
    }

    // 4. Save, then show the new entry.
    if (!$errors) {
        try {
            $stmt = $pdo->prepare(
                "INSERT INTO diary_entries
                    (id_number, category_id, title, content, created_at, updated_at)
                 VALUES
                    (:id_number, :category_id, :title, :content, NOW(), NOW())"
            );

            $stmt->execute([
                'id_number'   => currentUserId(),
                'category_id' => $categoryId,
                'title'       => $old['title'],
                'content'     => encryptSensitiveValue($old['content']),
            ]);

            redirect('view_entry.php?id=' . (int) $pdo->lastInsertId());
        } catch (PDOException $exception) {
            handleApplicationError($exception, 'Could not save diary entry');
            $errors[] = 'Something went wrong while saving. Please try again.';
        }
    }
}
?>

<?php
$page_title = 'New Diary Entry | Online Diary';
$active_page = 'new-entry';
$content_class = 'is-narrow';
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<header class="page-head">
    <div>
        <h1>Write a New Entry</h1>
        <p class="muted">Take a moment to write down your thoughts and memories.</p>
    </div>
</header>

<form class="card editor" action="new_entry.php" method="POST">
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
            value="<?= e($old['title']) ?>"
            required
        >
    </div>

    <div class="editor-meta">
        <label for="category">Category</label>
        <select id="category" name="category_id" required>
            <option value="">Choose a category</option>

            <?php foreach ($categories as $category): ?>
                <option
                    value="<?= (int) $category['category_id'] ?>"
                    <?= $old['category_id'] === (string) $category['category_id'] ? 'selected' : '' ?>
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
        ><?= e($old['content']) ?></textarea>
    </div>

    <div class="editor-foot">
        <span class="muted small" id="wordCount" aria-live="polite">0 words</span>
        <div class="actions">
            <a class="btn btn-ghost" href="dashboard.php">Back to Dashboard</a>
            <button class="btn btn-primary" type="submit">Save Entry</button>
        </div>
    </div>
</form>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
