<?php
/**
 * app/includes/partials/head.php
 * The <head> shared by every page. Expects $page_title (string).
 * Uses htmlspecialchars() directly so it also works on pages that
 * do not load functions.php (like register.php).
 */
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars($page_title ?? 'Online Diary', ENT_QUOTES, 'UTF-8') ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
