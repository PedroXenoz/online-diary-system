<?php

declare(strict_types=1);

// Load the private configuration file.
$config = require dirname(__DIR__, 2) . '/private/config.php';

// Create the database connection settings.
$dsn = sprintf(
    'mysql:host=%s;dbname=%s;charset=utf8mb4',
    $config['db_host'],
    $config['db_name']
);

// Configure PDO.
$options = [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
];

// Establish and return the database connection.
return new PDO(
    $dsn,
    $config['db_username'],
    $config['db_password'],
    $options
);