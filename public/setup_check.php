<?php

declare(strict_types=1);

/**
 * public/setup_check.php
 *
 * A one-page health check for local testing. It tells you what is missing or
 * broken (PHP extensions, config, database tables, file syntax, ...).
 *
 *   Open:  http://localhost/online-diary-system/public/setup_check.php
 *   DELETE THIS FILE when everything shows a green tick.
 *
 * It only works from the computer running the server, and it never prints
 * passwords.
 */

if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    exit('This page can only be opened from the computer that runs the server.');
}

$root    = dirname(__DIR__);
$results = [];

function section(string $title): void
{
    global $results;
    $results[] = ['section', $title, null, ''];
}

function check(string $label, bool $ok, string $detail = ''): void
{
    global $results;
    $results[] = ['check', $label, $ok, $detail];
}

function h(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
}

// ---- 1. PHP ---------------------------------------------------------------
section('PHP');
check('PHP version 8.1 or newer', version_compare(PHP_VERSION, '8.1.0', '>='), 'You have ' . PHP_VERSION);

foreach (['pdo_mysql', 'mbstring', 'openssl', 'tokenizer', 'ctype', 'filter', 'session'] as $extension) {
    $loaded = extension_loaded($extension);
    check("Extension: {$extension}", $loaded, $loaded ? 'loaded' : 'NOT loaded - enable it in php.ini (remove the ; before extension=' . $extension . ')');
}

$timezone = (string) ini_get('date.timezone');
check('date.timezone is set', $timezone !== '', $timezone !== '' ? $timezone : 'empty - add date.timezone = Asia/Manila to php.ini');

// ---- 2. Files -------------------------------------------------------------
section('Project files');
$required = [
    'app/includes/auth.php', 'app/includes/database.php', 'app/includes/security.php',
    'app/includes/functions.php', 'app/includes/error_handler.php',
    'app/includes/partials/head.php', 'app/includes/partials/sidebar.php',
    'app/includes/partials/alerts.php', 'app/includes/partials/app_start.php',
    'app/includes/partials/app_end.php', 'app/includes/partials/auth_start.php',
    'app/includes/partials/auth_end.php', 'private/config.php', 'vendor/autoload.php',
    'public/assets/css/style.css', 'public/assets/js/app.js',
];

$missing = [];
foreach ($required as $file) {
    if (!is_file($root . '/' . $file)) {
        $missing[] = $file;
    }
}
check('All required files exist', $missing === [], $missing === [] ? count($required) . ' files found' : 'MISSING: ' . implode(', ', $missing) . ' (you may be running an older copy)');

$logsOk = is_dir($root . '/logs') && is_writable($root . '/logs');
check('logs/ folder is writable', $logsOk, $logsOk ? 'ok' : 'create the logs folder or make it writable');

// ---- 3. Syntax of every PHP file ------------------------------------------
section('PHP syntax (every file is parsed)');
if (extension_loaded('tokenizer')) {
    $problems = [];
    $count    = 0;

    foreach (['app', 'public'] as $folder) {
        if (!is_dir($root . '/' . $folder)) {
            continue;
        }

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($root . '/' . $folder, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($iterator as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }

            $count++;

            try {
                token_get_all((string) file_get_contents($file->getPathname()), TOKEN_PARSE);
            } catch (ParseError $error) {
                $problems[] = substr($file->getPathname(), strlen($root) + 1) . ' line ' . $error->getLine() . ': ' . $error->getMessage();
            }
        }
    }

    check("{$count} PHP files parse without errors", $problems === [], $problems === [] ? 'no syntax errors' : implode(' | ', $problems));
} else {
    check('Syntax check', false, 'needs the tokenizer extension');
}

// ---- 4. Config ------------------------------------------------------------
section('private/config.php (values are never shown)');
$config = null;

try {
    $config = require $root . '/private/config.php';
} catch (Throwable $error) {
    check('config.php loads', false, $error->getMessage());
}

if (is_array($config)) {
    foreach (['db_host', 'db_name', 'db_username', 'smtp_host', 'smtp_port', 'smtp_username', 'smtp_password'] as $key) {
        $value = (string) ($config[$key] ?? '');

        if (trim($value) === '') {
            check("Setting: {$key}", false, 'empty');
        } elseif ($value !== trim($value)) {
            $harmless = str_starts_with($key, 'smtp_');
            check("Setting: {$key}", $harmless, $harmless ? 'has a stray space/tab at the start or end (harmless: the mail code trims it)' : 'has a stray space/tab at the start or end - remove it');
        } else {
            check("Setting: {$key}", true, 'set');
        }
    }

    $password = (string) ($config['smtp_password'] ?? '');
    check('smtp_password looks like a Google app password (16 letters)', (bool) preg_match('/^[a-z]{16}$/', trim($password)), 'Gmail needs an App Password, not your normal password');
}

// ---- 5. Database ----------------------------------------------------------
section('Database');
$pdo = null;

if (is_array($config)) {
    try {
        $pdo = new PDO(
            sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', (string) ($config['db_host'] ?? ''), (string) ($config['db_name'] ?? '')),
            (string) ($config['db_username'] ?? ''),
            (string) ($config['db_password'] ?? ''),
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
        );
        check('Connected to MySQL', true, 'database ' . (string) $config['db_name']);
    } catch (Throwable $error) {
        check('Connected to MySQL', false, $error->getMessage() . ' - is MySQL started in XAMPP, and does the database exist?');
    }
}

if ($pdo instanceof PDO) {
    $tables = [
        'users', 'user_diary_preferences', 'user_security_questions', 'diary_entries',
        'categories', 'authentication_questions', 'email_otps', 'login_attempts',
        'password_history', 'security_logs', 'account_login_security',
    ];

    foreach ($tables as $table) {
        try {
            $rows = (int) $pdo->query("SELECT COUNT(*) FROM `{$table}`")->fetchColumn();

            if ($table === 'categories') {
                check('Table categories', $rows >= 1, $rows >= 1 ? "{$rows} rows" : 'EMPTY - registration and entries need at least 1 category');
            } elseif ($table === 'authentication_questions') {
                check('Table authentication_questions', $rows >= 3, $rows >= 3 ? "{$rows} rows" : "only {$rows} rows - registration needs at least 3 questions");
            } else {
                check("Table {$table}", true, "{$rows} rows");
            }
        } catch (Throwable $error) {
            check("Table {$table}", false, 'missing - import online_diary_db.sql');
        }
    }
}

// ---- 6. Sessions and mail library ----------------------------------------
section('Sessions and e-mail library');
$sessionOk = session_start();
$_SESSION['setup_check'] = 'ok';
check('Sessions work', $sessionOk && ($_SESSION['setup_check'] ?? '') === 'ok', 'session folder: ' . (string) session_save_path());

if (is_file($root . '/vendor/autoload.php')) {
    require_once $root . '/vendor/autoload.php';
    check('PHPMailer is installed', class_exists('PHPMailer\\PHPMailer\\PHPMailer'), 'sending is not tested here; use Register to try a real e-mail');
}

$failed = count(array_filter($results, static fn (array $row): bool => $row[0] === 'check' && $row[2] === false));
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Setup check | Online Diary</title>
    <style>
        body { font: 16px/1.5 system-ui, sans-serif; background: #faf7f0; color: #2b2a26; margin: 0; padding: 2rem 1rem; }
        main { max-width: 820px; margin: 0 auto; }
        h1 { font-family: Georgia, serif; font-weight: 500; }
        .summary { padding: .85rem 1rem; border-radius: 10px; margin: 1rem 0 1.5rem; border: 1px solid; }
        .good { background: #e5ece3; border-color: #c9d9c9; color: #3d5a47; }
        .bad { background: #f6e4e0; border-color: #e6c9c3; color: #7d2f26; }
        h2 { font-size: 1rem; margin: 1.5rem 0 .5rem; }
        .row { display: grid; grid-template-columns: 1.6rem 1fr; gap: .5rem; padding: .5rem .75rem; background: #fffdf8; border: 1px solid #ece6d8; border-radius: 10px; margin-bottom: .4rem; }
        .mark { font-weight: 700; }
        .ok .mark { color: #3d5a47; }
        .no .mark { color: #a4493d; }
        .detail { color: #6f6b61; font-size: .9rem; overflow-wrap: anywhere; }
        .no .detail { color: #7d2f26; }
    </style>
</head>
<body>
<main>
    <h1>Setup check</h1>

    <?php if ($failed === 0): ?>
        <p class="summary good">Everything looks good. Delete this file (<code>public/setup_check.php</code>) when you are done testing.</p>
    <?php else: ?>
        <p class="summary bad"><?= $failed ?> problem<?= $failed === 1 ? '' : 's' ?> found. Fix the red items below, then reload this page.</p>
    <?php endif; ?>

    <?php foreach ($results as [$type, $label, $ok, $detail]): ?>
        <?php if ($type === 'section'): ?>
            <h2><?= h($label) ?></h2>
        <?php else: ?>
            <div class="row <?= $ok ? 'ok' : 'no' ?>">
                <span class="mark"><?= $ok ? '&#10003;' : '&#10007;' ?></span>
                <div>
                    <?= h($label) ?>
                    <?php if ($detail !== ''): ?><div class="detail"><?= h($detail) ?></div><?php endif; ?>
                </div>
            </div>
        <?php endif; ?>
    <?php endforeach; ?>
</main>
</body>
</html>
