<?php
/**
 * public/dashboard.php
 * FRONTEND PREVIEW ONLY.
 *
 * - No login check, no database queries. Everything in the "SAMPLE DATA"
 *   block is fake and must be replaced by real PDO queries later.
 * - TODO (backend): require the session/auth check from app/auth/ at the top
 *   so only logged-in users can see this page.
 */
declare(strict_types=1);

// Connect to the Online Diary database.
$pdo = require __DIR__ . '/../app/includes/database.php';

// Small helper: always escape text before printing it into HTML.
if (!function_exists('e')) {
    function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }
}

/* ===================== SAMPLE DATA (not real) ===================== */
$user_name = 'Sample User';

$stats = [
    'entries' => 42,
    'streak'  => 4,
    'words'   => 18460,
];

// Days-ago offsets that have an entry (0 = today). Today is empty on purpose.
$written_days_ago = [6, 4, 3, 2, 1];

$prompt = 'What is one small thing that made today feel lighter?';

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

$recent_entries = [
    [
        'id' => 1,
        'title' => 'A quiet walk after class',
        'category' => '1',
        'date' => '2026-11-16',
        'words' => 312,
        'excerpt' => 'The campus was almost empty by five. I took the long way home and noticed how the light settles on the old library wall.'
    ],
    [
        'id' => 2,
        'title' => 'A family dinner',
        'category' => '3',
        'date' => '2026-11-15',
        'words' => 148,
        'excerpt' => 'We shared dinner together and talked about how our week went.'
    ],
    [
        'id' => 3,
        'title' => 'My goals for the week',
        'category' => '4',
        'date' => '2026-11-14',
        'words' => 421,
        'excerpt' => 'I wrote down a few things I want to accomplish this week.'
    ],
    [
        'id' => 4,
        'title' => 'A simple day',
        'category' => '5',
        'date' => '2026-11-12',
        'words' => 560,
        'excerpt' => 'Sometimes an ordinary day is worth remembering.'
    ],
    [
        'id' => 5,
        'title' => 'Study plan for the finals',
        'category' => '2',
        'date' => '2026-11-10',
        'words' => 203,
        'excerpt' => 'Two subjects a day, short breaks, and no studying after nine.'
    ],
];
/* =================== END SAMPLE DATA (not real) =================== */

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
        'written' => in_array($i, $written_days_ago, true),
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
    <title><?= e($page_title) ?> · Online Diary</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,500;1,6..72,400&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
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
            <p class="sample-note" role="note">Preview mode: all entries and numbers on this page are sample data.</p>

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
                            <a class="btn btn-primary" href="entry-form.php">Start today's entry</a>
                            <a class="btn btn-ghost" href="entry-form.php">Write freely</a>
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

                        <ul class="entries" id="entryList">
                            <?php foreach ($recent_entries as $entry): ?>
                                <?php $cat = $categoriesById[$entry['category']] ?? 'Uncategorized'; ?>
                                <li class="entry" data-category="<?= e($entry['category']) ?>">
                                    <a class="entry-link" href="entry-form.php?id=<?= (int) $entry['id'] ?>">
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
                        <p class="muted small"><?= (int) $stats['streak'] ?>-day writing streak. Today is still open.</p>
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
                                    <span class="count">0</span>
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
<script src="assets/js/dashboard.js"></script>
</body>
</html>