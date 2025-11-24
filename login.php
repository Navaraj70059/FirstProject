<?php
global $conn;
include 'config.php'; // contains your $conn connection
include 'rate_limiter.php';
include 'auth_check.php';
redirectIfLoggedIn('home.php');

// ------------------------------
// 1️⃣ Generate CSRF Token Securely
// ------------------------------
if (empty($_SESSION['csrf_token'])) {
    try {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    } catch (Exception $e) {
        error_log('CSRF token generation failed: ' . $e->getMessage());
        $_SESSION['csrf_token'] = bin2hex(openssl_random_pseudo_bytes(32));
        if (empty($_SESSION['csrf_token'])) {
            die('Security error: Unable to generate CSRF token.');
        }
    }
}

// ------------------------------
// 2️⃣ Handle Login Form Submission
// ------------------------------
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // 🔒 CSRF Token Verification
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        die('Invalid CSRF token. Please refresh and try again.');
    }

    $login_id = trim($_POST['login_id']);
    $password = trim($_POST['password']);
    $remember = isset($_POST['remember']);

    try {
        // Detect whether input is email or username
        if (filter_var($login_id, FILTER_VALIDATE_EMAIL)) {
            $query = "SELECT id, username, password FROM users WHERE email = ? LIMIT 1";
        } else {
            $query = "SELECT id, username, password FROM users WHERE username = ? LIMIT 1";
        }

        $stmt = $conn->prepare($query);
        $stmt->bind_param("s", $login_id);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows > 0) {
            $stmt->bind_result($id, $username, $hashed_password);
            $stmt->fetch();

            if (password_verify($password, $hashed_password)) {

                // Regenerate session ID to prevent fixation
                session_regenerate_id(true);

                $_SESSION['user_id'] = $id;
                $_SESSION['username'] = $username;

                // ✅ Remember Me functionality
                if ($remember) {
                    $token = bin2hex(random_bytes(32));
                    $token_hash = hash('sha256', $token);
                    $expiry = date('Y-m-d H:i:s', strtotime('+30 days'));

                    // store in DB
                    $insert = $conn->prepare("INSERT INTO remember_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)");
                    $insert->bind_param("iss", $id, $token_hash, $expiry);
                    $insert->execute();

                    // store in secure cookie
                    setcookie(
                        'remember_me',
                        $id . ':' . $token,
                        time() + (86400 * 30), // 30 days
                        '/',
                        '',
                        isset($_SERVER['HTTPS']), // secure only if HTTPS
                        true // httponly
                    );
                }

                header("Location: home.php");
                exit;
            } else {
                $error = "Invalid password!";
            }
        } else {
            $error = "No account found with that username or email!";
        }

        $stmt->close();
    } catch (Exception $e) {
        error_log("Login Error: " . $e->getMessage());
        $error = "Something went wrong. Please try again later.";
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure Login</title>
    <style>
        body {
            background: #f3f4f6;
            font-family: Arial;
            display: flex; justify-content: center; align-items: center;
            height: 100vh;
        }
        form {
            background: white;
            padding: 30px;
            border-radius: 10px;
            width: 300px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        h2 { text-align: center; margin-bottom: 20px; }
        input {
            width: 100%; padding: 10px; margin: 8px 0;
            border: 1px solid #ccc; border-radius: 5px;
        }
        button {
            width: 100%; padding: 10px; background: #28a745;
            color: white; border: none; border-radius: 5px; cursor: pointer;
        }
        .error { color: red; text-align: center; margin-bottom: 10px; }
        .link { text-align: center; margin-top: 10px; }
    </style>
</head>
<body>
<form method="POST" action="">
    <h2>Login</h2>
    <?php if(isset($error)) echo "<div class='error'>" . htmlspecialchars($error) . "</div>"; ?>

    <label>
        <input type="text" name="login_id" placeholder="Email or Username" required>
    </label>

    <label>
        <input type="password" name="password" placeholder="Password" required>
    </label>
    <label style="font-size:14px;">
        <input type="checkbox" name="remember"> Remember Me
    </label>
    <!-- 🧩 Hidden CSRF Token -->
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">

    <button type="submit">Login</button>
    <div class="link">Don’t have an account? <a href="register.php">Register</a></div>
</form>
</body>
</html>
