
import os
import sqlite3
from pathlib import Path
from functools import wraps

from flask import (
    Flask, request, session, redirect,
    url_for, render_template_string, abort,
    send_from_directory, flash
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "app.db"
DOWNLOADS_DIR = BASE_DIR / "downloads"

app = Flask(__name__)

secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("Set the FLASK_SECRET_KEY environment variable.")

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,  # Requires HTTPS
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

CSRFProtect(app)
DOWNLOADS_DIR.mkdir(exist_ok=True)


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)


initialize_database()


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


PAGE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Secure Flask Lab</title>
</head>
<body>
    <h1>Secure Flask Lab</h1>
    <nav>
        <a href="{{ url_for('home') }}">Home</a> |
        <a href="{{ url_for('register') }}">Register</a> |
        <a href="{{ url_for('login') }}">Login</a> |
        <a href="{{ url_for('profile') }}">Profile</a> |
        <a href="{{ url_for('search') }}">Search</a> |
        <a href="{{ url_for('logout') }}">Logout</a>
    </nav>
    {% for message in get_flashed_messages() %}
        <p>{{ message }}</p>
    {% endfor %}
    <hr>
    {{ content | safe }}
</body>
</html>
"""


def page(content, **context):
    inner = render_template_string(content, **context)
    return render_template_string(PAGE, content=inner)


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.route("/")
def home():
    return page("<p>Welcome to the security learning lab.</p>")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not 3 <= len(username) <= 30:
            flash("Username must be between 3 and 30 characters.")
            return redirect(url_for("register"))

        if len(password) < 12:
            flash("Password must contain at least 12 characters.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:
            with get_db() as db:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash),
                )
        except sqlite3.IntegrityError:
            flash("Unable to register with those details.")
            return redirect(url_for("register"))

        flash("Account created. You can now log in.")
        return redirect(url_for("login"))

    return page("""
        <h2>Register</h2>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Username
                <input name="username" minlength="3" maxlength="30"
                       required autocomplete="username">
            </label>
            <br>
            <label>Password
                <input type="password" name="password" minlength="12"
                       required autocomplete="new-password">
            </label>
            <br>
            <button type="submit">Create account</button>
        </form>
    """)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as db:
            user = db.execute(
                "SELECT id, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("profile"))

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return page("""
        <h2>Login</h2>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <label>Username
                <input name="username" required autocomplete="username">
            </label>
            <br>
            <label>Password
                <input type="password" name="password" required
                       autocomplete="current-password">
            </label>
            <br>
            <button type="submit">Log in</button>
        </form>
    """)


@app.route("/profile")
@login_required
def profile():
    with get_db() as db:
        user = db.execute(
            "SELECT username FROM users WHERE id = ?",
            (session["user_id"],),
        ).fetchone()

    if user is None:
        session.clear()
        abort(401)

    return page("<h2>Your profile</h2><p>Username: {{ username }}</p>",
                username=user["username"])


@app.route("/search")
def search():
    query = request.args.get("q", "").strip()
    return page("""
        <h2>Search</h2>
        <form method="get">
            <input name="q" maxlength="100" value="{{ query }}">
            <button type="submit">Search</button>
        </form>
        <p>You searched for: {{ query }}</p>
    """, query=query)


@app.route("/download/<path:filename>")
@login_required
def download(filename):
    return send_from_directory(
        DOWNLOADS_DIR,
        filename,
        as_attachment=True,
    )


@app.route("/logout", methods=["GET", "POST"])
def logout():
    if request.method == "POST":
        session.clear()
        flash("You have logged out.")
        return redirect(url_for("home"))

    return page("""
        <h2>Logout</h2>
        <form method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button type="submit">Confirm logout</button>
        </form>
    """)


if __name__ == "__main__":
    app.run()


    return jsonify({"content": content})


if __name__ == "__main__":
    app.run(debug=True)
