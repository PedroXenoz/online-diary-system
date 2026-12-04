<?php

declare(strict_types=1);

/** Create a fresh six-character CAPTCHA answer and store only its hash. */
function createCaptchaChallenge(): string
{
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $answer = '';
    for ($i = 0; $i < 6; $i++) {
        $answer .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }

    $_SESSION['captcha_hash'] = password_hash(strtolower($answer), PASSWORD_DEFAULT);
    $_SESSION['captcha_created_at'] = time();
    return $answer;
}

/** Verify once and consume the challenge, whether it passes or fails. */
function verifyCaptchaAnswer(string $submitted): bool
{
    $hash = $_SESSION['captcha_hash'] ?? '';
    $createdAt = (int) ($_SESSION['captcha_created_at'] ?? 0);
    unset($_SESSION['captcha_hash'], $_SESSION['captcha_created_at']);

    if (!is_string($hash) || $hash === '' || $createdAt < time() - 300 || trim($submitted) === '') {
        return false;
    }

    return password_verify(strtolower(trim($submitted)), $hash);
}
