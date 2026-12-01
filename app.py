import re
import sqlite3
from pathlib import Path

import bcrypt
from flask import Flask, flash, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret-key"

DB_PATH = Path(__file__).parent / "users.db"

BASE_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Secure Login System</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 100%; max-width: 380px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); }
    h2 { margin-top: 0; color: #38bdf8; }
    label { display: block; margin-top: 1rem; font-size: 0.9rem; }
    input { width: 100%; padding: 0.6rem; margin-top: 0.3rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; box-sizing: border-box; }
    button { width: 100%; margin-top: 1.4rem; padding: 0.7rem; background: #2563eb; color: white; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    .msg { padding: 0.6rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.88rem; }
    .error { background: #7f1d1d; color: #fecaca; }
    .success { background: #14532d; color: #bbf7d0; }
    a { color: #38bdf8; text-decoration: none; font-size: 0.9rem; }
    .footer { margin-top: 1rem; text-align: center; }
  </style>
</head>
<body>
  <div class="card">
    {% with messages = get_flashed_messages(with_categories=true) %}
      {% for category, message in messages %}
        <div class="msg {{ category }}">{{ message }}</div>
      {% endfor %}
    {% endwith %}
    {{ content | safe }}
  </div>
</body>
</html>
"""


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash BLOB NOT NULL
            )
            """
        )


def validate_registration(username: str, email: str, password: str) -> str | None:
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        return "Username must be 3–20 characters (letters, numbers, underscores only)."
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return "Enter a valid email address."
    if len(password) < 8 or not re.search(r"[A-Z]", password) or not re.search(r"\d", password):
        return "Password must be at least 8 characters with 1 uppercase letter and 1 number."
    return None


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        error = validate_registration(username, email, password)
        if error:
            flash(error, "error")
            return redirect(url_for("register"))

        pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        try:
            with get_db() as conn:
                # Parameterized query prevents SQL injection
                conn.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, pw_hash),
                )
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "error")
            return redirect(url_for("register"))

    body = """
    <h2>Create Account</h2>
    <form method="post">
      <label>Username</label>
      <input type="text" name="username" required minlength="3" maxlength="20">
      <label>Email</label>
      <input type="email" name="email" required>
      <label>Password (8+ chars, 1 uppercase, 1 digit)</label>
      <input type="password" name="password" required minlength="8">
      <button type="submit">Register</button>
    </form>
    <div class="footer"><a href="/login">Already have an account? Log in</a></div>
    """
    return render_template_string(BASE_HTML, content=body)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as conn:
            # Parameterized query prevents SQL injection
            user = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and bcrypt.checkpw(password.encode("utf-8"), user["password_hash"]):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Logged in securely.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))

    body = """
    <h2>Secure Login</h2>
    <form method="post">
      <label>Username</label>
      <input type="text" name="username" required>
      <label>Password</label>
      <input type="password" name="password" required>
      <button type="submit">Log In</button>
    </form>
    <div class="footer"><a href="/register">Need an account? Register</a></div>
    """
    return render_template_string(BASE_HTML, content=body)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        flash("Please log in to view the dashboard.", "error")
        return redirect(url_for("login"))

    body = f"""
    <h2>Welcome, {session['username']}!</h2>
    <p>You are authenticated using a <strong>bcrypt</strong>-hashed password, parameterized SQLite queries, and server-side session management.</p>
    <form method="post" action="/logout">
      <button type="submit" style="background:#dc2626;">Log Out</button>
    </form>
    """
    return render_template_string(BASE_HTML, content=body)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)