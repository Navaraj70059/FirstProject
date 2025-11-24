<?php
/**
 * Reusable rate limiter using MySQL
 * Usage: checkRateLimit($conn, $action, $identifier, $maxAttempts, $cooldownSeconds);
 * Example: checkRateLimit($conn, 'login', $_SERVER['REMOTE_ADDR'], 5, 60);
 */

// 🔒 Apply rate limit: 5 attempts per minute per IP
$pageName = basename($_SERVER['PHP_SELF'], ".php");
checkRateLimit($conn, $pageName, $_SERVER['REMOTE_ADDR'], 50, 60);

function checkRateLimit(mysqli $conn, string $action, string $identifier, int $maxAttempts = 50, int $cooldownSeconds = 60): bool
{
    // Fetch existing record
    $stmt = $conn->prepare("SELECT attempts, UNIX_TIMESTAMP(last_attempt) FROM rate_limits WHERE identifier=? AND action=?");
    $stmt->bind_param("ss", $identifier, $action);
    $stmt->execute();
    $stmt->store_result();

    $now = time();

    if ($stmt->num_rows > 0) {
        $stmt->bind_result($attempts, $lastAttempt);
        $stmt->fetch();
        $stmt->close();

        $timeSinceLast = $now - $lastAttempt;

        // If still within cooldown
        if ($attempts >= $maxAttempts && $timeSinceLast < $cooldownSeconds) {
            $wait = $cooldownSeconds - $timeSinceLast;
            die("⛔ Too many $action attempts. Please wait {$wait} seconds before retrying.");
        }

        // If cooldown expired, reset attempts
        if ($timeSinceLast >= $cooldownSeconds) {
            $attempts = 0;
        }

        // Increment attempt
        $attempts++;
        $update = $conn->prepare("UPDATE rate_limits SET attempts=?, last_attempt=NOW() WHERE identifier=? AND action=?");
        $update->bind_param("iss", $attempts, $identifier, $action);
        $update->execute();
        $update->close();
    } else {
        // No record → first attempt
        $stmt->close();
        $insert = $conn->prepare("INSERT INTO rate_limits (identifier, action, attempts) VALUES (?, ?, 1)");
        $insert->bind_param("ss", $identifier, $action);
        $insert->execute();
        $insert->close();
    }

    return true; // Request allowed
}
