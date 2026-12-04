<?php
/**
 * public/dashboard.php
 * The logged-in user's home page: greeting, recent entries and diary stats.
 * Every query is limited to the logged-in user's own id_number.
 */
declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();

requireLogin();

// Connect to the Online Diary database.
$pdo = require __DIR__ . '/../app/includes/database.php';

$userId = (string) currentUserId();

// Name for the greeting. A missing or disabled account is signed out.
$stmt = $pdo->prepare(
    "SELECT first_name
     FROM users
     WHERE id_number = :id_number AND account_status = 'active'
     LIMIT 1"
);
$stmt->execute(['id_number' => $userId]);
$account = $stmt->fetch();

if (!$account) {
    redirect('logout.php');
}

$user_name = (string) $account['first_name'];

// A gentle writing prompt that changes every day.
$prompts = [
    'What is one small thing that made today feel lighter?',
    'Who did you talk to today, and what stayed with you?',
    'What are you looking forward to this week?',
    'Describe a moment today that you would like to remember.',
    'What is something you learned recently?',
    'What are you grateful for right now?',
    'What would make tomorrow a good day?',
];
$prompt = $prompts[(int) date('z') % count($prompts)];

// Load diary categories from the database.
$categoryQuery = $pdo->query(
    "SELECT category_id, category_name
     FROM categories
     ORDER BY category_id ASC"
);

$categories = $categoryQuery->fetchAll();
// Create a lookup using category IDs.
$categoriesById = [];

foreach ($categories as $category) {
    $categoriesById[(string) $category['category_id']] = $category['category_name'];
}

// ---- Entries per category -------------------------------------------------
$stmt = $pdo->prepare(
    "SELECT category_id, COUNT(*) AS total
     FROM diary_entries
     WHERE id_number = :id_number
     GROUP BY category_id"
);
$stmt->execute(['id_number' => $userId]);

$categoryCounts = [];

foreach ($stmt->fetchAll() as $row) {
    $categoryCounts[(int) $row['category_id']] = (int) $row['total'];
}

// ---- Total entries and words ----------------------------------------------
$stmt = $pdo->prepare("SELECT content FROM diary_entries WHERE id_number = :id_number");
$stmt->execute(['id_number' => $userId]);

$entryTotal = 0;
$wordTotal  = 0;

while (($row = $stmt->fetch()) !== false) {
    $entryTotal++;
    $plainContent = decryptSensitiveValue((string) $row['content']);
    $wordTotal += (int) preg_match_all('/\S+/u', $plainContent);
}

// ---- Days that have at least one entry (for the week strip and streak) ----
$stmt = $pdo->prepare(
    "SELECT DISTINCT DATE(created_at)
     FROM diary_entries
     WHERE id_number = :id_number
       AND created_at >= (CURDATE() - INTERVAL 400 DAY)"
);
$stmt->execute(['id_number' => $userId]);

$writtenDates = array_flip($stmt->fetchAll(PDO::FETCH_COLUMN));

// Streak: consecutive days with an entry, ending today (or yesterday if
// today has not been written yet).
$cursor       = new DateTimeImmutable('today');
$wroteToday   = isset($writtenDates[$cursor->format('Y-m-d')]);

if (!$wroteToday) {
    $cursor = $cursor->modify('-1 day');
}

$streak = 0;

while (isset($writtenDates[$cursor->format('Y-m-d')])) {
    $streak++;
    $cursor = $cursor->modify('-1 day');
}

$stats = [
    'entries' => $entryTotal,
    'streak'  => $streak,
    'words'   => $wordTotal,
];

if ($wroteToday) {
    $streakNote = "{$streak}-day writing streak. Nice work today.";
} elseif ($streak > 0) {
    $streakNote = "{$streak}-day writing streak. Today is still open.";
} else {
    $streakNote = "Write today's entry to start a streak.";
}

// ---- Five most recent entries ---------------------------------------------
$stmt = $pdo->prepare(
    "SELECT entry_id, title, content, category_id, created_at
     FROM diary_entries
     WHERE id_number = :id_number
     ORDER BY created_at DESC, entry_id DESC
     LIMIT 5"
);
$stmt->execute(['id_number' => $userId]);

$recent_entries = [];

foreach ($stmt->fetchAll() as $row) {
    $plainContent = decryptSensitiveValue((string) $row['content']);
    $text = trim((string) preg_replace('/\s+/u', ' ', $plainContent));

    $recent_entries[] = [
        'id'       => (int) $row['entry_id'],
        'title'    => (string) $row['title'],
        'category' => (string) $row['category_id'],
        'date'     => date('Y-m-d', strtotime((string) $row['created_at'])),
        'words'    => (int) preg_match_all('/\S+/u', $text),
        'excerpt'  => mb_strimwidth($text, 0, 160, '…'),
    ];
}

// Greeting based on server time.
$hour     = (int) date('G');
$greeting = $hour < 12 ? 'Good morning' : ($hour < 18 ? 'Good afternoon' : 'Good evening');

// Build the last 7 days for the week strip (oldest first, today last).
$week = [];
for ($i = 6; $i >= 0; $i--) {
    $ts     = strtotime("-{$i} days");
    $week[] = [
        'label'   => date('D', $ts),
        'day'     => date('j', $ts),
        'written' => isset($writtenDates[date('Y-m-d', $ts)]),
        'today'   => $i === 0,
    ];
}

$page_title  = 'Dashboard';
$active_page = 'dashboard';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($page_title) ?> | Online Diary</title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body data-idle-timeout="<?= (int) IDLE_TIMEOUT_SECONDS ?>" data-idle-warning="<?= (int) IDLE_WARNING_SECONDS ?>">
<div class="app">

    <?php require __DIR__ . '/../app/includes/partials/sidebar.php'; ?>
    <div class="scrim" id="scrim" hidden></div>

    <main class="main">
        <header class="mobile-bar">
            <button class="icon-btn" id="menuBtn" type="button" aria-label="Open menu" aria-controls="sidebar" aria-expanded="false">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
            </button>
            <span class="brand-name">Online Diary</span>
        </header>

        <div class="content">
            <header class="page-head">
                <div>
                    <h1><?= e($greeting) ?>, <?= e($user_name) ?></h1>
                    <p class="muted"><?= e(date('l, F j, Y')) ?></p>
                </div>
            </header>

            <div class="grid">
                <!-- Left column -->
                <div class="col">
                    <section class="card write-card" aria-labelledby="write-title">
                        <h2 id="write-title" class="visually-hidden">Write today's entry</h2>
                        <p class="prompt"><?= e($prompt) ?></p>
                        <div class="write-actions">
                            <a class="btn btn-primary" href="new_entry.php">Start today's entry</a>
                            <a class="btn btn-ghost" href="new_entry.php">Write freely</a>
                        </div>
                    </section>

                    <section class="card" aria-labelledby="recent-title">
                        <div class="card-head">
                            <h2 id="recent-title">Recent entries</h2>
                            <a class="text-link" href="history.php">See all entries</a>
                        </div>

                        <div class="chips" role="group" aria-label="Filter recent entries by category">
                            <button type="button" class="chip is-active" data-filter="all">All</button>
                            <?php foreach ($categories as $category): ?>
                                <button
                                    type="button"
                                    class="chip"
                                    data-filter="<?= e((string) $category['category_id']) ?>"
                                >
                                    <?= e($category['category_name']) ?>
                                </button>
                            <?php endforeach; ?>
                        </div>

                        <?php if (empty($recent_entries)): ?>
                            <p class="empty">
                                You haven't written any entries yet.
                                <a class="text-link" href="new_entry.php">Write your first one</a>.
                            </p>
                        <?php endif; ?>

                        <ul class="entries" id="entryList">
                            <?php foreach ($recent_entries as $entry): ?>
                                <?php $cat = $categoriesById[$entry['category']] ?? 'Uncategorized'; ?>
                                <li class="entry" data-category="<?= e($entry['category']) ?>">
                                    <a class="entry-link" href="view_entry.php?id=<?= (int) $entry['id'] ?>">
                                        <div class="entry-meta">
                                            <time datetime="<?= e($entry['date']) ?>">
                                                <?= e(date('M j', strtotime($entry['date']))) ?>
                                            </time>
                                            <span class="tag tag-<?= e($entry['category']) ?>"><?= e($cat) ?></span>
                                        </div>
                                        <h3><?= e($entry['title']) ?></h3>
                                        <p><?= e($entry['excerpt']) ?></p>
                                        <span class="muted small"><?= (int) $entry['words'] ?> words</span>
                                    </a>
                                </li>
                            <?php endforeach; ?>
                        </ul>

                        <p class="empty" id="emptyState" hidden>No recent entries in this category yet.</p>
                    </section>
                </div>

                <!-- Right column -->
                <div class="col">
                    <section class="card" aria-labelledby="week-title">
                        <h2 id="week-title">Your last 7 days</h2>
                        <ol class="week">
                            <?php foreach ($week as $d): ?>
                                <li class="day<?= $d['today'] ? ' is-today' : '' ?><?= $d['written'] ? ' is-written' : '' ?>">
                                    <span class="day-name"><?= e($d['label']) ?></span>
                                    <span class="day-dot" aria-hidden="true"><?= e($d['day']) ?></span>
                                    <span class="visually-hidden"><?= $d['written'] ? 'Entry written' : ($d['today'] ? 'Today, not written yet' : 'No entry') ?></span>
                                </li>
                            <?php endforeach; ?>
                        </ol>
                        <p class="muted small"><?= e($streakNote) ?></p>
                    </section>

                    <section class="card" aria-labelledby="stats-title">
                        <h2 id="stats-title">Your diary so far</h2>
                        <dl class="stats">
                            <div><dt>Entries</dt><dd><?= number_format($stats['entries']) ?></dd></div>
                            <div><dt>Words written</dt><dd><?= number_format($stats['words']) ?></dd></div>
                        </dl>
                    </section>

                    <section class="card" aria-labelledby="cat-title">
                        <h2 id="cat-title">Categories</h2>
                        <ul class="cat-list">
                            <?php foreach ($categories as $category): ?>
                            <li>
                                <a href="history.php?category=<?= (int) $category['category_id'] ?>">
                                    <span
                                        class="dot dot-<?= (int) $category['category_id'] ?>"
                                        aria-hidden="true"
                                    ></span>
                                    <?= e($category['category_name']) ?>
                                    <span class="count"><?= (int) ($categoryCounts[(int) $category['category_id']] ?? 0) ?></span>
                                </a>
                            </li>
                        <?php endforeach; ?>
                        </ul>
                    </section>
                </div>
            </div>
        </div>
    </main>
</div>
<script src="assets/js/app.js"></script>
<script src="assets/js/dashboard.js"></script>
</body>
</html>