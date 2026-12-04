<?php

declare(strict_types=1);

require_once __DIR__ . '/settings.php';
require_once __DIR__ . '/error_handler.php';

/**
 * Safely display text in HTML.
 */
function e(?string $value): string
{
    return htmlspecialchars(
        $value ?? '',
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

/**
 * Redirect to another page.
 */
function redirect(string $url): never
{
    header("Location: $url");
    exit;
}

/**
 * Get the current user's ID from the session.
 */
function currentUserId(): ?string
{
    return $_SESSION['id_number'] ?? null;
}

/**
 * Get the current user's role from the session.
 */
function currentUserRole(): string
{
    return (string) ($_SESSION['user_role'] ?? 'user');
}

/**
 * Check whether a user is logged in.
 */
function isLoggedIn(): bool
{
    return currentUserId() !== null;
}

/**
 * Check whether the current logged-in user is an admin.
 */
function isAdmin(): bool
{
    return isLoggedIn() && currentUserRole() === 'admin';
}

/**
 * Require an authenticated user and enforce idle timeout + no-cache headers.
 */
function requireLogin(): void
{
    sendNoCacheHeaders();

    if (!isLoggedIn()) {
        redirect('login.php');
    }

    $now = time();
    $last = (int) ($_SESSION['last_activity'] ?? $now);
    if ($now - $last >= IDLE_TIMEOUT_SECONDS) {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', $now - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
        }
        session_destroy();
        redirect('login.php?idle=1');
    }

    $_SESSION['last_activity'] = $now;
}

/**
 * Require an authenticated admin account (verified against database).
 */
function requireAdmin(PDO $pdo): void
{
    requireLogin();

    $stmt = $pdo->prepare(
        "SELECT role, account_status FROM users WHERE id_number = :id_number LIMIT 1"
    );
    $stmt->execute(['id_number' => currentUserId()]);
    $row = $stmt->fetch();

    if (!is_array($row) || $row['account_status'] !== 'active' || ($row['role'] ?? 'user') !== 'admin') {
        if (function_exists('logSecurityEvent')) {
            logSecurityEvent(
                $pdo,
                currentUserId(),
                'ADMIN_ACCESS_DENIED',
                'Non-admin attempted to access ' . ($_SERVER['REQUEST_URI'] ?? 'admin page'),
                (string) ($_SESSION['username'] ?? '')
            );
        }
        http_response_code(403);
        exit('Access denied.');
    }

    $_SESSION['user_role'] = 'admin';
}
