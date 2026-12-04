<?php

declare(strict_types=1);

/**
 * app/includes/settings.php
 * Centralized security and validation constants for the Online Diary System.
 */

// Account & input validation limits
const USERNAME_MIN_LENGTH    = 6;
const USERNAME_MAX_LENGTH    = 20;
const PASSWORD_MIN_LENGTH    = 8;
const PASSWORD_MAX_LENGTH    = 64;
const NAME_MAX_LENGTH        = 50;
const MIN_REGISTRATION_AGE   = 18;

// OTP rules
const OTP_LENGTH             = 6;
const OTP_LIFETIME_MINUTES   = 5;
const OTP_MAX_ATTEMPTS       = 3;
const OTP_RESEND_SECONDS     = 60;
const OTP_MAX_RESENDS_WINDOW = 3;
const OTP_RESEND_WINDOW_MIN  = 15;

// Lockout & IP blocking
const FORGOT_PW_AFTER_FAILS  = 2;
const LOGIN_MAX_FAILURES     = 9;
const LOCKOUT_TIER_1_SECONDS = 15;
const LOCKOUT_TIER_2_SECONDS = 30;
const LOCKOUT_TIER_3_SECONDS = 60;
const LOGIN_IP_MAX_FAILURES  = 10;
const LOGIN_WINDOW_MINUTES   = 10;
const IP_BLOCK_MINUTES       = 10;

// Session & password history
const IDLE_TIMEOUT_SECONDS   = 900;  // 15 minutes
const IDLE_WARNING_SECONDS   = 60;   // warn 1 minute before timeout
const PASSWORD_HISTORY_LIMIT = 5;

// Encryption at rest (AES-256)
const ENCRYPTION_CIPHER      = 'aes-256-cbc';
