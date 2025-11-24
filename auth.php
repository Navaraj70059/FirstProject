<?php
global $conn;
include 'config.php';
if (!isset($_SESSION['user_id']) && isset($_COOKIE['remember_me'])) {
    list($user_id, $token) = explode(':', $_COOKIE['remember_me']);
    $token_hash = hash('sha256', $token);

    $stmt = $conn->prepare("
        SELECT u.username, rt.expires_at 
        FROM remember_tokens rt
        JOIN users u ON u.id = rt.user_id
        WHERE rt.user_id=? AND rt.token_hash=?
        LIMIT 1
    ");
    $stmt->bind_param("is", $user_id, $token_hash);
    $stmt->execute();
    $stmt->store_result();

    if ($stmt->num_rows > 0) {
        $stmt->bind_result($username, $expires_at);
        $stmt->fetch();

        if (strtotime($expires_at) > time()) {
            // Recreate session
            $_SESSION['user_id'] = $user_id;
            $_SESSION['username'] = $username;

            // Optionally refresh token here for extra security
            // regenerate_remember_token($user_id, $conn);
        } else {
            // Token expired — remove cookie
            setcookie('remember_me', '', time() - 3600, '/');
        }
    }
}

include 'auth_check.php';
redirectIfGuest('login.php');
?>
