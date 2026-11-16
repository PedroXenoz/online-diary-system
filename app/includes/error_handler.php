<?php

declare(strict_types=1);

/**
 * Handles PHP errors without exposing technical details.
 */
function handleApplicationError(
    Throwable $error,
    string $context = 'Application error'
): void {
    $logDirectory = dirname(__DIR__, 2) . '/logs';

    if (!is_dir($logDirectory)) {
        mkdir($logDirectory, 0700, true);
    }

    $logMessage = sprintf(
        "[%s] %s: %s in %s on line %d\n",
        date('Y-m-d H:i:s'),
        $context,
        $error->getMessage(),
        $error->getFile(),
        $error->getLine()
    );

    error_log(
        $logMessage,
        3,
        $logDirectory . '/application.log'
    );
}
