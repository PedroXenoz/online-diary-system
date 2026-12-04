-- Online Diary security requirements update (MySQL/MariaDB)
-- Run this once in phpMyAdmin after selecting online_diary_db.
-- This table stores cumulative failed-login counters and timed account lockouts.
CREATE TABLE IF NOT EXISTS account_login_security (
    username_key VARCHAR(20) NOT NULL,
    failed_attempts INT UNSIGNED NOT NULL DEFAULT 0,
    lockout_level TINYINT UNSIGNED NOT NULL DEFAULT 0,
    lockout_until DATETIME NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (username_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- OTP expiry is controlled by OTP_LIFETIME_MINUTES in app/includes/auth.php.
-- Existing OTP rows remain as-is; newly generated OTPs expire after 5 minutes.
