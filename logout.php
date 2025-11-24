<?php
global $conn;
include 'config.php';

if (isset($_COOKIE['remember_me'])) {
    list($user_id, $token) = explode(':', $_COOKIE['remember_me']);
    $token_hash = hash('sha256', $token);

    $stmt = $conn->prepare("DELETE FROM remember_tokens WHERE user_id=? AND token_hash=?");
    $stmt->bind_param("is", $user_id, $token_hash);
    $stmt->execute();

    setcookie('remember_me', '', time() - 3600, '/');
}


// 1️⃣ Unset all session variables
$_SESSION = [];

// 2️⃣ Delete the session cookie (if any)
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params["path"],
        $params["domain"],
        $params["secure"],
        $params["httponly"]
    );
}

// 3️⃣ Destroy the session
session_destroy();

// 4️⃣ Redirect safely
header("Location: login.php");
exit;
?>
