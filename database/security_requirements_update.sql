-- Online Diary security requirements update (MySQL/MariaDB)
-- Run this once in phpMyAdmin after selecting online_diary_db.

CREATE TABLE IF NOT EXISTS account_login_security (
    username_key VARCHAR(20) NOT NULL,
    failed_attempts INT UNSIGNED NOT NULL DEFAULT 0,
    lockout_level TINYINT UNSIGNED NOT NULL DEFAULT 0,
    lockout_until DATETIME NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (username_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_flags (
    flag_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    pattern_type VARCHAR(50) NOT NULL,
    severity ENUM('LOW', 'MED', 'HIGH') NOT NULL DEFAULT 'MED',
    target VARCHAR(100) NOT NULL,
    details TEXT NOT NULL,
    flagged_date DATE NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (flag_id),
    UNIQUE KEY uq_flag_daily (pattern_type, target, flagged_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_blocks (
    block_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    ip_address VARCHAR(45) NOT NULL,
    failure_count INT UNSIGNED NOT NULL DEFAULT 0,
    blocked_until DATETIME NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (block_id),
    KEY idx_ip_blocked (ip_address, blocked_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Add role column to users if updating an older database.
ALTER TABLE users ADD COLUMN IF NOT EXISTS role ENUM('user', 'admin') NOT NULL DEFAULT 'user' AFTER zip_code;

-- Add username_typed column to security_logs if updating an older database.
ALTER TABLE security_logs ADD COLUMN IF NOT EXISTS username_typed VARCHAR(50) NULL AFTER id_number;
