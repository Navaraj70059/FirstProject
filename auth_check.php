<?php

/**
 * Redirects logged-in users away from guest-only pages
 */
function redirectIfLoggedIn($redirectTo = 'home.php') {
    if (isset($_SESSION['user_id'])) {
        header("Location: $redirectTo");
        exit;
    }
}

/**
 * Redirects guests (not logged in) to login page
 */
function redirectIfGuest($redirectTo = 'login.php') {
    if (!isset($_SESSION['user_id'])) {
        header("Location: $redirectTo");
        exit;
    }
}
?>
