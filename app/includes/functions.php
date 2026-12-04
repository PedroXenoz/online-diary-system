<?php

declare(strict_types=1);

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
 * Check whether a user is logged in.
 */
function isLoggedIn(): bool
{
    return currentUserId() !== null;
}

/**
 * Require an authenticated user.
 */
function requireLogin(): void
{
    if (!isLoggedIn()) {
        redirect('login.php');
    }

    // Enforce the required 15-minute idle timeout on every protected request.
    $now = time();
    $last = (int) ($_SESSION['last_activity'] ?? $now);
    if ($now - $last >= 900) {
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
