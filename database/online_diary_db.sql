-- Online Diary System SQL Dump
-- IT 107 - Information Assurance and Security 1
-- Compatible with MySQL 8.0+ / MariaDB 10.4+ (XAMPP)

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET time_zone = "+08:00";

CREATE DATABASE IF NOT EXISTS `online_diary_db`
  DEFAULT CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
USE `online_diary_db`;

-- --------------------------------------------------------
-- 1. Users
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
    `id_number` VARCHAR(9) NOT NULL,
    `first_name` VARCHAR(50) NOT NULL,
    `middle_name` VARCHAR(50) NULL,
    `family_name` VARCHAR(50) NOT NULL,
    `name_extension` VARCHAR(50) NULL,
    `birthdate` DATE NOT NULL,
    `email` VARCHAR(255) NOT NULL,
    `username` VARCHAR(20) NOT NULL,
    `password` VARCHAR(255) NOT NULL,
    `house_number` VARCHAR(50) NOT NULL,
    `street` VARCHAR(100) NOT NULL,
    `barangay` VARCHAR(100) NOT NULL,
    `city` VARCHAR(100) NOT NULL,
    `province` VARCHAR(100) NOT NULL,
    `zip_code` VARCHAR(10) NOT NULL,
    `role` ENUM('user', 'admin') NOT NULL DEFAULT 'user',
    `account_status` ENUM('pending', 'active', 'disabled') NOT NULL DEFAULT 'active',
    `privacy_consent` TINYINT(1) NOT NULL DEFAULT 0,
    `privacy_consent_at` DATETIME NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`id_number`),
    UNIQUE KEY `uq_users_email` (`email`),
    UNIQUE KEY `uq_users_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 2. Categories
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `categories` (
    `category_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `category_name` VARCHAR(50) NOT NULL,
    PRIMARY KEY (`category_id`),
    UNIQUE KEY `uq_category_name` (`category_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 3. User Diary Preferences (System Fields)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `user_diary_preferences` (
    `id_number` VARCHAR(9) NOT NULL,
    `diary_title` VARCHAR(100) NOT NULL,
    `preferred_language` VARCHAR(30) NOT NULL DEFAULT 'English',
    `default_category_id` INT UNSIGNED NOT NULL,
    `daily_writing_goal` INT UNSIGNED NULL,
    PRIMARY KEY (`id_number`),
    CONSTRAINT `fk_prefs_user` FOREIGN KEY (`id_number`) REFERENCES `users` (`id_number`) ON DELETE CASCADE,
    CONSTRAINT `fk_prefs_cat` FOREIGN KEY (`default_category_id`) REFERENCES `categories` (`category_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 4. Authentication Questions Bank (Section 5)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `authentication_questions` (
    `question_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `question_text` VARCHAR(255) NOT NULL,
    PRIMARY KEY (`question_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 5. User Security Question Answers (Hashed)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `user_security_questions` (
    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_number` VARCHAR(9) NOT NULL,
    `question_id` INT UNSIGNED NOT NULL,
    `answer_hash` VARCHAR(255) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_user_question` (`id_number`, `question_id`),
    CONSTRAINT `fk_usq_user` FOREIGN KEY (`id_number`) REFERENCES `users` (`id_number`) ON DELETE CASCADE,
    CONSTRAINT `fk_usq_question` FOREIGN KEY (`question_id`) REFERENCES `authentication_questions` (`question_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 6. Diary Entries
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `diary_entries` (
    `entry_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_number` VARCHAR(9) NOT NULL,
    `category_id` INT UNSIGNED NOT NULL,
    `title` VARCHAR(100) NOT NULL,
    `content` TEXT NOT NULL,
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`entry_id`),
    KEY `idx_entries_user_created` (`id_number`, `created_at`),
    CONSTRAINT `fk_entries_user` FOREIGN KEY (`id_number`) REFERENCES `users` (`id_number`) ON DELETE CASCADE,
    CONSTRAINT `fk_entries_cat` FOREIGN KEY (`category_id`) REFERENCES `categories` (`category_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 7. Email OTPs (Hashed, Single-Use, Expiring)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `email_otps` (
    `otp_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `email` VARCHAR(255) NOT NULL,
    `purpose` VARCHAR(30) NOT NULL,
    `otp_hash` VARCHAR(255) NOT NULL,
    `attempt_count` TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `expires_at` DATETIME NOT NULL,
    `used_at` DATETIME NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`otp_id`),
    KEY `idx_otp_lookup` (`email`, `purpose`, `used_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 8. Login Attempts
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_attempts` (
    `attempt_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_number` VARCHAR(9) NULL,
    `attempted_username` VARCHAR(20) NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `was_successful` TINYINT(1) NOT NULL DEFAULT 0,
    `attempted_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`attempt_id`),
    KEY `idx_ip_time` (`ip_address`, `attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 9. Account Login Security (Progressive Lockout)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `account_login_security` (
    `username_key` VARCHAR(20) NOT NULL,
    `failed_attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `lockout_level` TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `lockout_until` DATETIME NULL,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`username_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 10. Password History
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `password_history` (
    `history_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_number` VARCHAR(9) NOT NULL,
    `password_hash` VARCHAR(255) NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`history_id`),
    KEY `idx_ph_user` (`id_number`),
    CONSTRAINT `fk_ph_user` FOREIGN KEY (`id_number`) REFERENCES `users` (`id_number`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 11. Security Activity Log (Append-Only)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_logs` (
    `log_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `id_number` VARCHAR(9) NULL,
    `username_typed` VARCHAR(50) NULL,
    `event_type` VARCHAR(50) NOT NULL,
    `ip_address` VARCHAR(45) NOT NULL,
    `user_agent` VARCHAR(500) NULL,
    `details` TEXT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`log_id`),
    KEY `idx_logs_event_time` (`event_type`, `created_at`),
    KEY `idx_logs_ip` (`ip_address`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 12. Security Flags (Written by Monitoring Script)
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `security_flags` (
    `flag_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `pattern_type` VARCHAR(50) NOT NULL,
    `severity` ENUM('LOW', 'MED', 'HIGH') NOT NULL DEFAULT 'MED',
    `target` VARCHAR(100) NOT NULL,
    `details` TEXT NOT NULL,
    `flagged_date` DATE NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`flag_id`),
    UNIQUE KEY `uq_flag_daily` (`pattern_type`, `target`, `flagged_date`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- --------------------------------------------------------
-- 13. IP Blocks
-- --------------------------------------------------------
CREATE TABLE IF NOT EXISTS `ip_blocks` (
    `block_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
    `ip_address` VARCHAR(45) NOT NULL,
    `failure_count` INT UNSIGNED NOT NULL DEFAULT 0,
    `blocked_until` DATETIME NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (`block_id`),
    KEY `idx_ip_blocked` (`ip_address`, `blocked_until`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ========================================================
-- SEED & TEST RECORDS (5+ records per core table)
-- ========================================================

INSERT IGNORE INTO `categories` (`category_id`, `category_name`) VALUES
(1, 'Personal'),
(2, 'Gratitude'),
(3, 'Goals'),
(4, 'Reflection'),
(5, 'Travel');

INSERT IGNORE INTO `authentication_questions` (`question_id`, `question_text`) VALUES
(1, 'What was the name of your first pet?'),
(2, 'Who was your best friend in elementary school?'),
(3, 'Who was your favorite teacher in high school?'),
(4, 'What is your mother''s maiden first name?'),
(5, 'What street did you live on in Grade 1?'),
(6, 'What was the first song you learned by heart?'),
(7, 'What was the name of your elementary school?'),
(8, 'What dish did you cook for the first time?');

-- Test Users (1 Admin + 4 Users)
-- Admin:     monitor01 / Admin@2026!
-- User 1:    jdelacruz / DiaryUser1@2026
-- User 2:    mreyes    / DiaryUser2@2026
-- User 3:    asantos   / DiaryUser3@2026
-- User 4:    lgarcia   / DiaryUser4@2026
INSERT IGNORE INTO `users` (
    `id_number`, `first_name`, `middle_name`, `family_name`, `name_extension`,
    `birthdate`, `email`, `username`, `password`,
    `house_number`, `street`, `barangay`, `city`, `province`, `zip_code`,
    `role`, `account_status`, `privacy_consent`, `privacy_consent_at`
) VALUES
('2023-0001', 'System', NULL, 'Monitor', NULL, '1998-05-12', 'admin.diary@example.com', 'monitor01', '$2y$12$QXfKXjKVtJlaRDtEdsrwTeXlgg1gAMNswThlhGY5ypGSYzF1obsK6', '01', 'Ampayon Street', 'Ampayon', 'Butuan City', 'Agusan del Norte', '8600', 'admin', 'active', 1, '2026-11-10 09:00:00'),
('2023-0101', 'Juan', 'Santos', 'Dela Cruz', 'Jr.', '2003-04-15', 'juan.delacruz@example.com', 'jdelacruz', '$2y$12$DefduepiY96vWsH5zL9ya.BO7wHryUfbgDXh6YwaNUCXM/nrCVkFC', '12', 'Rizal Street', 'Libertad', 'Butuan City', 'Agusan del Norte', '8600', 'user', 'active', 1, '2026-11-12 10:15:00'),
('2023-0102', 'Maria', 'Luna', 'Reyes', NULL, '2004-08-22', 'maria.reyes@example.com', 'mreyes', '$2y$12$RhC9Ctk4/PnOFdOFOimpl.LqWoSzxoY/dmUSnV6fH2CtlyaEqeqR6', '45', 'Mabini Avenue', 'Baan', 'Butuan City', 'Agusan del Norte', '8600', 'user', 'active', 1, '2026-11-14 14:20:00'),
('2023-0103', 'Ana', NULL, 'Santos', NULL, '2002-11-03', 'ana.santos@example.com', 'asantos', '$2y$12$ou0GkpqyK5IFo44Hpn2ZAe4iggaBqY/pdOORrY1oBgQasTiPPCNuG', '78', 'Bonifacio Street', 'Doongan', 'Butuan City', 'Agusan del Norte', '8600', 'user', 'active', 1, '2026-11-18 16:05:00'),
('2023-0104', 'Luis', 'Cruz', 'Garcia', 'III', '2001-01-29', 'luis.garcia@example.com', 'lgarcia', '$2y$12$VWQYRsHa5P35/zdFMjl.j.6GXXk7r5TdVfUTTZmc4eU1djBBufMoO', '90', 'Montilla Blvd', 'Diego Silang', 'Butuan City', 'Agusan del Norte', '8600', 'user', 'active', 1, '2026-11-20 11:30:00');

INSERT IGNORE INTO `user_diary_preferences` (`id_number`, `diary_title`, `preferred_language`, `default_category_id`, `daily_writing_goal`) VALUES
('2023-0001', 'Admin Security Notes', 'English', 1, 100),
('2023-0101', 'Quiet Mornings', 'English', 2, 250),
('2023-0102', 'Mga Alaala', 'Filipino', 4, 200),
('2023-0103', 'Daily Steps', 'English', 3, 300),
('2023-0104', 'Road & Sky', 'Cebuano', 5, 150);

-- Security Questions (Hashed answers: 'bantay', 'maria', 'adobo')
INSERT IGNORE INTO `user_security_questions` (`id`, `id_number`, `question_id`, `answer_hash`) VALUES
(1, '2023-0001', 1, '$2y$12$dvSX2NHxHWbNkRxxYiD4fesQQ1x1NxpbR7lTaWpek3B0.8GU9MV/y'),
(2, '2023-0001', 4, '$2y$12$qFTViQ3gYurcd0Ar6kmslOIXTpZ/Y4H4ZOgwQQYw0SUs0eyE0AtLa'),
(3, '2023-0001', 8, '$2y$12$dbzF6hfxkvg002awEsKzSejxhLUmdApbeYq24.C7tKHZmuG4/2adW'),
(4, '2023-0101', 1, '$2y$12$dvSX2NHxHWbNkRxxYiD4fesQQ1x1NxpbR7lTaWpek3B0.8GU9MV/y'),
(5, '2023-0101', 4, '$2y$12$qFTViQ3gYurcd0Ar6kmslOIXTpZ/Y4H4ZOgwQQYw0SUs0eyE0AtLa'),
(6, '2023-0101', 8, '$2y$12$dbzF6hfxkvg002awEsKzSejxhLUmdApbeYq24.C7tKHZmuG4/2adW'),
(7, '2023-0102', 1, '$2y$12$dvSX2NHxHWbNkRxxYiD4fesQQ1x1NxpbR7lTaWpek3B0.8GU9MV/y'),
(8, '2023-0102', 4, '$2y$12$qFTViQ3gYurcd0Ar6kmslOIXTpZ/Y4H4ZOgwQQYw0SUs0eyE0AtLa'),
(9, '2023-0102', 8, '$2y$12$dbzF6hfxkvg002awEsKzSejxhLUmdApbeYq24.C7tKHZmuG4/2adW');

INSERT IGNORE INTO `diary_entries` (`entry_id`, `id_number`, `category_id`, `title`, `content`, `created_at`, `updated_at`) VALUES
(1, '2023-0101', 2, 'Grateful for a peaceful morning', 'Started the day with coffee and reviewed my IT 107 notes before class.', '2026-11-28 08:15:00', '2026-11-28 08:15:00'),
(2, '2023-0101', 3, 'Semester goals checklist', 'Finish the security dashboard, test all validations, and prepare for the live demo.', '2026-11-29 19:30:00', '2026-11-29 19:30:00'),
(3, '2023-0102', 4, 'Evening reflection', 'Learned how prepared statements prevent SQL injection and why passwords must be hashed.', '2026-11-30 21:00:00', '2026-11-30 21:00:00'),
(4, '2023-0103', 1, 'Quiet weekend', 'Spent the afternoon reading and organizing my personal journal entries.', '2026-12-01 15:45:00', '2026-12-01 15:45:00'),
(5, '2023-0104', 5, 'Trip to Nasipit', 'Watched the sunset by the bay and wrote down a few memories from the trip.', '2026-12-02 18:10:00', '2026-12-02 18:10:00');

INSERT IGNORE INTO `password_history` (`history_id`, `id_number`, `password_hash`, `created_at`) VALUES
(1, '2023-0001', '$2y$12$QXfKXjKVtJlaRDtEdsrwTeXlgg1gAMNswThlhGY5ypGSYzF1obsK6', '2026-11-10 09:00:00'),
(2, '2023-0101', '$2y$12$DefduepiY96vWsH5zL9ya.BO7wHryUfbgDXh6YwaNUCXM/nrCVkFC', '2026-11-12 10:15:00'),
(3, '2023-0102', '$2y$12$RhC9Ctk4/PnOFdOFOimpl.LqWoSzxoY/dmUSnV6fH2CtlyaEqeqR6', '2026-11-14 14:20:00'),
(4, '2023-0103', '$2y$12$ou0GkpqyK5IFo44Hpn2ZAe4iggaBqY/pdOORrY1oBgQasTiPPCNuG', '2026-11-18 16:05:00'),
(5, '2023-0104', '$2y$12$VWQYRsHa5P35/zdFMjl.j.6GXXk7r5TdVfUTTZmc4eU1djBBufMoO', '2026-11-20 11:30:00');

INSERT IGNORE INTO `email_otps` (`otp_id`, `email`, `purpose`, `otp_hash`, `attempt_count`, `expires_at`, `used_at`, `created_at`) VALUES
(1, 'juan.delacruz@example.com', 'registration', '$2y$12$VoYd0/SvzZ9Rgi/At/42OesEb0PB9HLLFFRG8nsKEXeCiJQvzFmWq', 0, '2026-11-12 10:20:00', '2026-11-12 10:16:00', '2026-11-12 10:15:00'),
(2, 'maria.reyes@example.com', 'registration', '$2y$12$VoYd0/SvzZ9Rgi/At/42OesEb0PB9HLLFFRG8nsKEXeCiJQvzFmWq', 0, '2026-11-14 14:25:00', '2026-11-14 14:21:00', '2026-11-14 14:20:00'),
(3, 'ana.santos@example.com', 'registration', '$2y$12$VoYd0/SvzZ9Rgi/At/42OesEb0PB9HLLFFRG8nsKEXeCiJQvzFmWq', 0, '2026-11-18 16:10:00', '2026-11-18 16:06:00', '2026-11-18 16:05:00'),
(4, 'luis.garcia@example.com', 'registration', '$2y$12$VoYd0/SvzZ9Rgi/At/42OesEb0PB9HLLFFRG8nsKEXeCiJQvzFmWq', 0, '2026-11-20 11:35:00', '2026-11-20 11:31:00', '2026-11-20 11:30:00'),
(5, 'juan.delacruz@example.com', 'password_reset', '$2y$12$VoYd0/SvzZ9Rgi/At/42OesEb0PB9HLLFFRG8nsKEXeCiJQvzFmWq', 1, '2026-12-01 09:05:00', '2026-12-01 09:02:00', '2026-12-01 09:00:00');

INSERT IGNORE INTO `login_attempts` (`attempt_id`, `id_number`, `attempted_username`, `ip_address`, `was_successful`, `attempted_at`) VALUES
(1, '2023-0101', 'jdelacruz', '127.0.0.1', 1, '2026-12-01 08:00:00'),
(2, '2023-0102', 'mreyes', '127.0.0.1', 1, '2026-12-01 09:15:00'),
(3, '2023-0101', 'jdelacruz', '192.168.1.45', 0, '2026-12-02 13:40:00'),
(4, '2023-0101', 'jdelacruz', '192.168.1.45', 0, '2026-12-02 13:41:00'),
(5, '2023-0101', 'jdelacruz', '192.168.1.45', 0, '2026-12-02 13:42:00');

INSERT IGNORE INTO `account_login_security` (`username_key`, `failed_attempts`, `lockout_level`, `lockout_until`) VALUES
('jdelacruz', 0, 0, NULL),
('mreyes', 0, 0, NULL),
('asantos', 0, 0, NULL),
('lgarcia', 0, 0, NULL),
('testattacker', 3, 1, '2026-12-02 13:42:15');

INSERT IGNORE INTO `security_logs` (`log_id`, `id_number`, `username_typed`, `event_type`, `ip_address`, `user_agent`, `details`, `created_at`) VALUES
(1, '2023-0101', 'jdelacruz', 'REGISTERED', '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Registration submitted', '2026-11-12 10:15:00'),
(2, '2023-0101', 'jdelacruz', 'ACCOUNT_VERIFIED', '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Email OTP verified', '2026-11-12 10:16:00'),
(3, '2023-0101', 'jdelacruz', 'LOGIN_SUCCESS', '127.0.0.1', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'User logged in', '2026-12-01 08:00:00'),
(4, '2023-0101', 'jdelacruz', 'LOGIN_FAILED', '192.168.1.45', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Invalid password', '2026-12-02 13:42:00'),
(5, '2023-0101', 'jdelacruz', 'LOCKOUT_TIER_1', '192.168.1.45', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Account locked for tier 1', '2026-12-02 13:42:01');

INSERT IGNORE INTO `security_flags` (`flag_id`, `pattern_type`, `severity`, `target`, `details`, `flagged_date`) VALUES
(1, 'IP over threshold', 'HIGH', '192.168.1.45', '11 failures across 4 usernames', '2026-12-02'),
(2, 'Account targeted', 'MED', 'jdelacruz', 'failures from 3 IPs', '2026-12-02'),
(3, 'OTP guessing', 'MED', 'mreyes', '5 wrong OTPs in 10 min', '2026-12-02'),
(4, 'Off-hours log-in', 'LOW', 'asantos', 'LOGIN_SUCCESS at 02:14 PHT', '2026-12-03'),
(5, 'IP over threshold', 'HIGH', '192.168.1.99', '10 failures across 3 usernames', '2026-12-04');

INSERT IGNORE INTO `ip_blocks` (`block_id`, `ip_address`, `failure_count`, `blocked_until`) VALUES
(1, '192.168.1.45', 11, '2026-12-02 13:52:00'),
(2, '192.168.1.99', 10, '2026-12-04 10:15:00'),
(3, '10.0.0.55', 10, '2026-12-01 18:20:00'),
(4, '172.16.0.12', 12, '2026-12-03 14:10:00'),
(5, '192.168.1.77', 10, '2026-12-04 09:30:00');
