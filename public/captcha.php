<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/captcha.php';
startSecureSession();

$answer = createCaptchaChallenge();
$width = 230;
$height = 72;
$backgrounds = ['#f3f5f8', '#f5f3ef', '#eef4f1'];
$background = $backgrounds[random_int(0, count($backgrounds) - 1)];

header('Content-Type: image/svg+xml; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

$svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' . $width . '" height="' . $height . '" viewBox="0 0 ' . $width . ' ' . $height . '">';
$svg .= '<rect width="100%" height="100%" rx="9" fill="' . $background . '"/>';

// Interference curves and lines make automated reading harder.
for ($i = 0; $i < 5; $i++) {
    $x1 = random_int(0, $width); $y1 = random_int(0, $height);
    $x2 = random_int(0, $width); $y2 = random_int(0, $height);
    $color = ['#aab4c0', '#b9aaa2', '#9eafa8'][random_int(0, 2)];
    $svg .= '<path d="M ' . $x1 . ' ' . $y1 . ' Q ' . random_int(20, 210) . ' ' . random_int(0, 72) . ' ' . $x2 . ' ' . $y2 . '" stroke="' . $color . '" stroke-width="1.4" fill="none" opacity=".8"/>';
}

$colors = ['#263b53', '#7b3f50', '#315d50', '#594477', '#80552c'];
for ($i = 0; $i < strlen($answer); $i++) {
    $x = 19 + ($i * 34) + random_int(-3, 4);
    $y = random_int(43, 53);
    $rotation = random_int(-23, 23);
    $color = $colors[random_int(0, count($colors) - 1)];
    $char = htmlspecialchars($answer[$i], ENT_QUOTES | ENT_XML1, 'UTF-8');
    $svg .= '<text x="' . $x . '" y="' . $y . '" transform="rotate(' . $rotation . ' ' . $x . ' ' . $y . ')" font-family="Georgia,serif" font-size="31" font-weight="700" letter-spacing="1" fill="' . $color . '">' . $char . '</text>';
}

for ($i = 0; $i < 38; $i++) {
    $x = random_int(2, $width - 2); $y = random_int(2, $height - 2);
    $svg .= '<circle cx="' . $x . '" cy="' . $y . '" r="' . random_int(1, 2) . '" fill="#89939e" opacity=".55"/>';
}

$svg .= '</svg>';
echo $svg;
