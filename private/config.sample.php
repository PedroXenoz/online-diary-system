<?php

return [
    'smtp_host' => 'smtp.gmail.com',
    'smtp_port' => 587,
    'smtp_username' => 'your-email@gmail.com',
    'smtp_password' => 'your-16-char-app-password',
    'smtp_from' => 'your-email@gmail.com',

    // Database settings
    'db_host' => '127.0.0.1',
    'db_name' => 'online_diary_db',
    'db_username' => 'root',
    'db_password' => '',

    // Encryption key for sensitive fields (32-byte hex or base64 key)
    'encryption_key' => 'REPLACE_WITH_YOUR_32_BYTE_SECRET_KEY',
];
