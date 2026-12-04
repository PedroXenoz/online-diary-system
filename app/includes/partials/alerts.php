<?php
/**
 * app/includes/partials/alerts.php
 * Shows messages above a form. Uses these variables when they exist:
 *   $errors  (array of strings)   $success (string)   $info (string)
 */
$errors  = $errors  ?? [];
$success = $success ?? '';
$info    = $info    ?? '';
?>
<?php if (!empty($errors)): ?>
    <div class="error-message" role="alert">
        <?php foreach ($errors as $error): ?>
            <p><?= htmlspecialchars((string) $error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

<?php if ($success !== ''): ?>
    <div class="success-message" role="status">
        <?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?>
    </div>
<?php endif; ?>

<?php if ($info !== ''): ?>
    <div class="alert alert-info" role="status">
        <?= htmlspecialchars($info, ENT_QUOTES, 'UTF-8') ?>
    </div>
<?php endif; ?>
