<?php
// ---- Secure session settings ----
ini_set('session.cookie_lifetime', 0); // session ends when browser closes
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? 1 : 0);
ini_set('session.cookie_httponly', 1);

// ---- Then start session ----
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Database connection ----
$servername = "localhost";
$username = "root";
$password = "";
$dbname = "user_system";

$conn = new mysqli($servername, $username, $password, $dbname);
if ($conn->connect_error) {
    die("Database connection failed: " . $conn->connect_error);
}
?>
