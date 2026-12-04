<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/includes/security.php';
require_once __DIR__ . '/../app/includes/functions.php';
require_once __DIR__ . '/../app/includes/auth.php';

startSecureSession();

$pdo = require __DIR__ . '/../app/includes/database.php';

requireAdmin($pdo);

logSecurityEvent(
    $pdo,
    currentUserId(),
    'ADMIN_VIEWED_DASHBOARD',
    'Opened security monitoring dashboard',
    (string) ($_SESSION['username'] ?? 'admin')
);

$eventTypes = $pdo->query("SELECT DISTINCT event_type FROM security_logs ORDER BY event_type ASC")->fetchAll(PDO::FETCH_COLUMN);

$page_title  = 'Security Monitoring Dashboard';
$active_page = 'admin';
$user_name   = 'Admin: ' . (string) ($_SESSION['username'] ?? 'monitor');
require __DIR__ . '/../app/includes/partials/app_start.php';
?>

<header class="page-head">
    <div>
        <h1>Security Monitoring Dashboard</h1>
        <p class="muted">Live authentication and threat activity across the Online Diary System.</p>
    </div>
    <span class="readonly-badge">READ-ONLY · logs cannot be edited or deleted · auto-refresh 60s</span>
</header>

<section class="admin-cards" aria-label="Today's summary">
    <article class="card stat-card"><span class="stat-label">Successful log-ins</span><strong id="stat-login-success">0</strong></article>
    <article class="card stat-card"><span class="stat-label">Failed log-ins</span><strong id="stat-login-failed">0</strong></article>
    <article class="card stat-card"><span class="stat-label">Accounts locked now</span><strong id="stat-locked-now">0</strong></article>
    <article class="card stat-card"><span class="stat-label">IPs blocked now</span><strong id="stat-ips-blocked">0</strong></article>
    <article class="card stat-card"><span class="stat-label">OTPs sent / failed</span><strong id="stat-otps">0 / 0</strong></article>
    <article class="card stat-card"><span class="stat-label">Alert emails sent</span><strong id="stat-alerts">0</strong></article>
</section>

<div class="admin-grid">
    <section class="card">
        <h2>Failed log-ins per hour — last 24 hours</h2>
        <canvas id="hourly-chart" width="600" height="220" aria-label="Failed log-ins per hour bar chart"></canvas>
    </section>

    <section class="card">
        <h2>Top IP addresses by failures (24h)</h2>
        <div class="table-wrap">
            <table class="admin-table">
                <thead>
                    <tr><th>IP address</th><th>Failures</th><th>Status</th></tr>
                </thead>
                <tbody id="top-ips-body">
                    <tr><td colspan="3" class="muted">Loading…</td></tr>
                </tbody>
            </table>
        </div>
    </section>

    <section class="card">
        <h2>Flags from monitoring script</h2>
        <ul class="flag-list" id="flags-list">
            <li class="muted">Loading…</li>
        </ul>
    </section>
</div>

<section class="card admin-events-card">
    <div class="card-head">
        <h2>Recent events (latest 50)</h2>
    </div>

    <form class="admin-filters" id="admin-filter-form">
        <div class="field">
            <label for="filter-date-from">From date</label>
            <input type="date" id="filter-date-from" name="date_from">
        </div>
        <div class="field">
            <label for="filter-date-to">To date</label>
            <input type="date" id="filter-date-to" name="date_to">
        </div>
        <div class="field">
            <label for="filter-event-type">Event type</label>
            <select id="filter-event-type" name="event_type">
                <option value="ALL">All</option>
                <?php foreach ($eventTypes as $type): ?>
                    <option value="<?= e((string) $type) ?>"><?= e((string) $type) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="field">
            <label for="filter-username">Username</label>
            <input type="text" id="filter-username" name="username" placeholder="any">
        </div>
        <div class="field">
            <label for="filter-ip">IP</label>
            <input type="text" id="filter-ip" name="ip" placeholder="any">
        </div>
        <button class="btn btn-primary" type="submit">Apply filter</button>
    </form>

    <div class="table-wrap">
        <table class="admin-table">
            <thead>
                <tr>
                    <th>Time (PHT)</th>
                    <th>Event</th>
                    <th>Username typed</th>
                    <th>IP address</th>
                    <th>Browser / Agent</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody id="events-body">
                <tr><td colspan="6" class="muted">Loading…</td></tr>
            </tbody>
        </table>
    </div>
</section>

<script src="assets/js/admin-dashboard.js" defer></script>
<?php require __DIR__ . '/../app/includes/partials/app_end.php'; ?>
