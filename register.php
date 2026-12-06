
<?php

require "db.php";

if ($_SERVER["REQUEST_METHOD"] == "POST") {

    $firstname = trim($_POST["firstname"]);
    $lastname = trim($_POST["lastname"]);
    $username = trim($_POST["username"]);
    $password = $_POST["password"];
    $confirm_password = $_POST["confirm_password"];
    $email = trim($_POST["email"]);
    $mobile = trim($_POST["mobile"]);
    $gender = $_POST["gender"];
    $language = isset($_POST["language"])
        ? implode(", ", $_POST["language"])
        : "";
    $religion = $_POST["religion"];
    $address = trim($_POST["address"]);
    $birthday = $_POST["birthday"];

    if ($password !== $confirm_password) {
        die("Passwords do not match!");
    }

    if (strlen($password) < 8) {
        die("Password must be at least 8 characters.");
    }

    $check = $conn->prepare(
        "SELECT id FROM users WHERE username = ? OR email = ?"
    );

    $check->bind_param("ss", $username, $email);
    $check->execute();
    $check->store_result();

    if ($check->num_rows > 0) {
        die("Username or email already exists!");
    }

    $hashed_password = password_hash(
        $password,
        PASSWORD_DEFAULT
    );

    $file_name = "";

    if (isset($_FILES["file"]) &&
        $_FILES["file"]["error"] == 0) {

        $allowed_types = ["jpg", "jpeg", "png", "pdf"];
        $extension = strtolower(
            pathinfo($_FILES["file"]["name"], PATHINFO_EXTENSION)
        );

        if (!in_array($extension, $allowed_types)) {
            die("Only JPG, JPEG, PNG, and PDF files are allowed.");
        }

        if ($_FILES["file"]["size"] > 2 * 1024 * 1024) {
            die("File must not exceed 2MB.");
        }

        $upload_folder = "uploads/";

        if (!is_dir($upload_folder)) {
            mkdir($upload_folder, 0755, true);
        }

        $file_name = uniqid("upload_", true) . "." . $extension;

        if (!move_uploaded_file(
            $_FILES["file"]["tmp_name"],
            $upload_folder . $file_name
        )) {
            die("File upload failed.");
        }
    }

    $stmt = $conn->prepare(
        "INSERT INTO users
        (firstname, lastname, username, password, email,
        mobile, gender, language, religion, address,
        birthday, file_name)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    );

    $stmt->bind_param(
        "ssssssssssss",
        $firstname,
        $lastname,
        $username,
        $hashed_password,
        $email,
        $mobile,
        $gender,
        $language,
        $religion,
        $address,
        $birthday,
        $file_name
    );

   if ($stmt->execute()) {

    echo <<<HTML
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <title>Registration Successful | GilakNept</title>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <link rel="stylesheet" href="style.css">
    </head>

    <body class="success-page">

        <div class="success-card">

            <div class="success-icon">&#10003;</div>

            <p class="success-label">GILAKNEPT COMMUNITY</p>

            <h1>Registration Successful!</h1>

            <p class="success-message">
                Congratulations! Your GilakNept account
                has been successfully created.
            </p>

            <div class="success-divider"></div>

            <p class="success-note">
                Your journey starts here. Welcome to the community!
            </p>

            <a href="login.html" class="success-button">
                Proceed to Login &rarr;
            </a>

            <p class="success-footer">
                &copy; 2026 GilakNept. All rights reserved.
            </p>

        </div>

    </body>
    </html>
    HTML;

} else {

    echo "Registration failed. Please try again.";

}

    $stmt->close();
    $check->close();
    $conn->close();

} else {

    echo "Please submit the registration form.";

}

?>
