<?php

declare(strict_types=1);

// Never expose PHP errors or stack traces to end users.
ini_set('display_errors', '0');
ini_set('log_errors', '1');

/**
 * Handles PHP errors and exceptions without exposing technical details.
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

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    handleApplicationError(new ErrorException($message, 0, $severity, $file, $line), 'PHP Error');
    return true;
});

set_exception_handler(static function (Throwable $error): void {
    handleApplicationError($error, 'Uncaught Exception');
    if (PHP_SAPI !== 'cli' && !headers_sent()) {
        http_response_code(500);
    }
    if (PHP_SAPI !== 'cli') {
        echo 'Something went wrong. Please try again later.';
    }
});
