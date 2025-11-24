<?php
global $conn;
include 'config.php';
include 'rate_limiter.php';
include 'auth_check.php';
redirectIfLoggedIn('home.php');

/* ---------------- Security Headers ---------------- */
header('X-Frame-Options: DENY'); // Prevent clickjacking
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');

/* ---------------- CSRF Token Generator ---------------- */

if (empty($_SESSION['csrf_token'])) {
    try {
        // Generate a 32-byte (256-bit) cryptographically secure token
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    } catch (Exception $e) {
        // Fallback: if random_bytes() fails, handle it safely
        // 1. Log the error (in a real project, use a proper logger instead of echo)
        error_log('CSRF token generation failed: ' . $e->getMessage());

        // 2. Use a less secure fallback, but still random enough
        $_SESSION['csrf_token'] = bin2hex(openssl_random_pseudo_bytes(32));

        // 3. If that also fails (rare), stop execution to avoid CSRF vulnerability
        if (empty($_SESSION['csrf_token'])) {
            die('Security error: Unable to generate CSRF token. Please try again later.');
        }
    }
}


/* ---------------- Process Registration ---------------- */
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // --- 1. Validate CSRF Token ---
    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        die("⚠️ Invalid CSRF token. Please reload the form.");
    }

    // --- 2. Sanitize Input ---
    $username = trim($_POST['username']);
    $email = filter_var(trim($_POST['email']), FILTER_SANITIZE_EMAIL);
    $password = $_POST['password'];

    // --- 3. Validate Input ---
    if (strlen($username) < 3 || strlen($username) > 30) {
        $error = "Username must be between 3 and 30 characters.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = "Invalid email format.";
    } elseif (strlen($password) < 6) {
        $error = "Password must be at least 6 characters long.";
    } else {
        // --- 4. Hash Password ---
        $hashed_password = password_hash($password, PASSWORD_DEFAULT);

        // --- 5. Check for Existing User ---
        $check = $conn->prepare("SELECT id FROM users WHERE email=? OR username=?");
        $check->bind_param("ss", $email, $username);
        $check->execute();
        $check->store_result();

        if ($check->num_rows > 0) {
            $error = "User with that email or username already exists!";
        } else {
            // --- 6. Insert New User ---
            $stmt = $conn->prepare("INSERT INTO users (username, email, password) VALUES (?, ?, ?)");
            $stmt->bind_param("sss", $username, $email, $hashed_password);

            if ($stmt->execute()) {
                session_regenerate_id(true); // prevent session fixation
                $_SESSION['success'] = "Registration successful! Please login.";
                header("Location: login.php");
                exit;
            } else {
                $error = "Something went wrong while saving your data.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure Registration</title>
    <style>
        body {
            background: #f3f4f6;
            font-family: Arial, serif;
            display: flex; justify-content: center; align-items: center;
            height: 100vh;
        }
        form {
            background: white;
            padding: 30px;
            border-radius: 10px;
            width: 320px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }
        h2 { text-align: center; margin-bottom: 20px; }
        input {
            width: 100%; padding: 10px; margin: 8px 0;
            border: 1px solid #ccc; border-radius: 5px;
        }
        button {
            width: 100%; padding: 10px; background: #007bff;
            color: white; border: none; border-radius: 5px; cursor: pointer;
        }
        button:hover { background: #0069d9; }
        .error { color: red; text-align: center; margin-bottom: 10px; }
        .success { color: green; text-align: center; margin-bottom: 10px; }
        .link { text-align: center; margin-top: 10px; }
    </style>
</head>
<body>
<form method="POST" action="">
    <h2>Register</h2>
    <?php if(isset($error)) echo "<div class='error'>".htmlspecialchars($error)."</div>"; ?>
    <?php if(isset($_SESSION['success'])) { echo "<div class='success'>".htmlspecialchars($_SESSION['success'])."</div>"; unset($_SESSION['success']); } ?>

    <label>
        <input type="text" name="username" placeholder="Username" required minlength="3" maxlength="30">
    </label>
    <label>
        <input type="email" name="email" placeholder="Email" required>
    </label>
    <label>
        <input type="password" name="password" placeholder="Password" required minlength="6">
    </label>

    <!-- CSRF Token -->
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">

    <button type="submit">Register</button>
    <div class="link">Already have an account? <a href="login.php">Login</a></div>
</form>
</body>
</html>
