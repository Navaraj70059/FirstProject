<?php
global $conn;
include 'auth.php';
include 'rate_limiter.php';
?>

<!DOCTYPE html>
<html>
<head>
    <title>Welcome</title>
    <style>
        body {
            background: #e5f0ff;
            font-family: Arial, serif;
            text-align: center;
            margin-top: 100px;
        }
        a {
            text-decoration: none;
            color: #fff;
            background: #dc3545;
            padding: 10px 20px;
            border-radius: 5px;
        }
    </style>
</head>
<body>
<h2>Welcome, <?php echo htmlspecialchars($_SESSION['username']); ?> 👋</h2>
<a href="logout.php">Logout</a>
</body>
</html>
