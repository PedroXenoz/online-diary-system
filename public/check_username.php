<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/settings.php';

sendSecurityHeaders();
header('Content-Type: application/json; charset=UTF-8');

$username = isset($_GET['username']) && is_string($_GET['username']) ? trim($_GET['username']) : '';
$pattern  = '/^[A-Za-z0-9_]{' . USERNAME_MIN_LENGTH . ',' . USERNAME_MAX_LENGTH . '}$/';

if (!preg_match($pattern, $username)) {
    echo json_encode(['valid' => false, 'available' => false]);
    exit;
}

try {
    $pdo  = require __DIR__ . '/../app/includes/database.php';
    $stmt = $pdo->prepare("SELECT 1 FROM users WHERE username = :username LIMIT 1");
    $stmt->execute(['username' => $username]);
    $taken = (bool) $stmt->fetchColumn();
    echo json_encode(['valid' => true, 'available' => !$taken]);
} catch (Throwable $e) {
    echo json_encode(['valid' => true, 'available' => false]);
}
