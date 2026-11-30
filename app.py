
from flask import Flask, request, jsonify, session
import sqlite3

app = Flask(__name__)
app.secret_key = "my-secret-key-123"

def get_db():
    conn = sqlite3.connect("practice.db")
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    db = get_db()

    query = f"""
        SELECT * FROM users
        WHERE username = '{username}'
        AND password = '{password}'
    """

    user = db.execute(query).fetchone()
    db.close()

    if user:
        session["user_id"] = user["id"]
        return jsonify({"message": "Login successful"})

    return jsonify({"error": "Invalid credentials"}), 401


@app.route("/profile/<int:user_id>")
def profile(user_id):
    db = get_db()

    user = db.execute(
        "SELECT id, username, email FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    db.close()

    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify(dict(user))


@app.route("/search")
def search():
    term = request.args.get("q", "")

    html = f"""
        <h1>Search results</h1>
        <p>You searched for: {term}</p>
    """

    return html


@app.route("/admin")
def admin():
    if request.args.get("admin") == "true":
        return jsonify({
            "message": "Welcome to the admin panel",
            "secret": "INTERNAL-ADMIN-DATA"
        })

    return jsonify({"error": "Access denied"}), 403


@app.route("/download")
def download():
    filename = request.args.get("file", "welcome.txt")

    with open("files/" + filename, "r") as f:
        content = f.read()

    return jsonify({"content": content})


if __name__ == "__main__":
    app.run(debug=True)
