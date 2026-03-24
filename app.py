from flask import Flask, jsonify, request, abort
import sqlite3
from datetime import datetime
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)

# JWT setup
app.config["JWT_SECRET_KEY"] = "super-secret-key"
jwt = JWTManager(app)

DB_NAME = "blog.db"

# Dummy user (for now)
users = {
    "admin": "password123"
}

# ----------------- DB FUNCTIONS -----------------

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def get_post_or_404(post_id):
    conn = get_db_connection()
    post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    conn.close()
    if post is None:
        abort(404, description="Post not found")
    return post

# ----------------- AUTH -----------------

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()

    username = data.get("username")
    password = data.get("password")

    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if user is None or not check_password_hash(user["password"], password):
        return jsonify({"error": "Invalid username or password"}), 401

    token = create_access_token(identity=username)
    return jsonify(access_token=token), 200

# ----------------- ROUTES -----------------

# GET (public)
@app.route("/posts", methods=["GET"])
def get_posts():
    conn = get_db_connection()

    posts = conn.execute("""
        SELECT posts.*, users.username
        FROM posts
        LEFT JOIN users ON posts.user_id = users.id
    """).fetchall()

    result = []

    for post in posts:
        # get comments for each post
        comments = conn.execute("""
            SELECT comments.*, users.username
            FROM comments
            LEFT JOIN users ON comments.user_id = users.id
            WHERE comments.post_id = ?
        """, (post["id"],)).fetchall()

        result.append({
            "id": post["id"],
            "title": post["title"],
            "content": post["content"],
            "owner": post["username"],
            "comments": [
                {
                    "id": c["id"],
                    "content": c["content"],
                    "owner": c["username"]
                }
                for c in comments
            ]
        })

    conn.close()
    return jsonify(result), 200


@app.route("/posts/<int:post_id>/comments", methods=["GET"])
def get_comments(post_id):
    conn = get_db_connection()

    comments = conn.execute("""
        SELECT comments.*, users.username
        FROM comments
        LEFT JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
    """, (post_id,)).fetchall()

    conn.close()

    return jsonify([
        {
            "id": c["id"],
            "content": c["content"],
            "owner": c["username"],
            "post_id": c["post_id"]
        }
        for c in comments
    ]), 200

# ----------------- PROTECTED ROUTES -----------------

# CREATE POST (PROTECTED)
@app.route("/posts", methods=["POST"])
@jwt_required()
def create_post():
    username = get_jwt_identity()

    data = request.get_json()
    if not data or "title" not in data or "content" not in data:
        return jsonify({"error": "Title and content required"}), 400

    conn = get_db_connection()

    # get user id from username
    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    now = datetime.utcnow().isoformat()

    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO posts (title, content, created_at, updated_at, user_id) VALUES (?, ?, ?, ?, ?)",
        (data["title"], data["content"], now, now, user["id"])
    )
    conn.commit()
    post_id = cursor.lastrowid
    conn.close()

    return jsonify({
        "id": post_id,
        "title": data["title"],
        "content": data["content"],
        "owner": username
    }), 201


# UPDATE POST (PROTECTED)
@app.route("/posts/<int:post_id>", methods=["PUT"])
@jwt_required()
def update_post(post_id):
    username = get_jwt_identity()

    conn = get_db_connection()

    # get post
    post = conn.execute(
        "SELECT * FROM posts WHERE id = ?",
        (post_id,)
    ).fetchone()

    if post is None:
        conn.close()
        return jsonify({"error": "Post not found"}), 404

    # get current user id
    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    # 🚨 ownership check
    if post["user_id"] != user["id"]:
        conn.close()
        return jsonify({"error": "Forbidden: not your post"}), 403

    data = request.get_json()
    title = data.get("title", post["title"])
    content = data.get("content", post["content"])
    now = datetime.utcnow().isoformat()

    conn.execute(
        "UPDATE posts SET title = ?, content = ?, updated_at = ? WHERE id = ?",
        (title, content, now, post_id)
    )
    conn.commit()
    conn.close()

    return jsonify({
        "id": post_id,
        "title": title,
        "content": content,
        "message": "Post updated"
    }), 200


# DELETE POST (PROTECTED)
@app.route("/posts/<int:post_id>", methods=["DELETE"])
@jwt_required()
def delete_post(post_id):
    username = get_jwt_identity()

    conn = get_db_connection()

    post = conn.execute(
        "SELECT * FROM posts WHERE id = ?",
        (post_id,)
    ).fetchone()

    if post is None:
        conn.close()
        return jsonify({"error": "Post not found"}), 404

    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    # 🚨 ownership check
    if post["user_id"] != user["id"]:
        conn.close()
        return jsonify({"error": "Forbidden: not your post"}), 403

    conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    conn.commit()
    conn.close()

    return jsonify({"message": "Post deleted"}), 200

@app.route("/comments/<int:comment_id>", methods=["DELETE"])
@jwt_required()
def delete_comment(comment_id):
    username = get_jwt_identity()
    conn = get_db_connection()

    comment = conn.execute(
        "SELECT * FROM comments WHERE id = ?",
        (comment_id,)
    ).fetchone()

    if comment is None:
        conn.close()
        return jsonify({"error": "Comment not found"}), 404

    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if comment["user_id"] != user["id"]:
        conn.close()
        return jsonify({"error": "Forbidden: not your comment"}), 403

    conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    conn.commit()
    conn.close()

    return jsonify({"message": "Comment deleted"}), 200

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()

    if not data or "username" not in data or "password" not in data:
        return jsonify({"error": "Username and password required"}), 400

    username = data["username"]
    password = generate_password_hash(data["password"])  # 🔐 HASHED

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, password)
        )
        conn.commit()
    except:
        conn.close()
        return jsonify({"error": "User already exists"}), 400

    conn.close()
    return jsonify({"message": "User registered successfully"}), 201


@app.route("/posts/<int:post_id>/comments", methods=["POST"])
@jwt_required()
def add_comment(post_id):
    username = get_jwt_identity()
    data = request.get_json()

    if not data or "content" not in data:
        return jsonify({"error": "Content required"}), 400

    conn = get_db_connection()

    # check post exists
    post = conn.execute(
        "SELECT * FROM posts WHERE id = ?",
        (post_id,)
    ).fetchone()

    if post is None:
        conn.close()
        return jsonify({"error": "Post not found"}), 404

    # get user id
    user = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    now = datetime.utcnow().isoformat()

    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO comments (content, post_id, user_id, created_at) VALUES (?, ?, ?, ?)",
        (data["content"], post_id, user["id"], now)
    )
    conn.commit()

    comment_id = cursor.lastrowid
    conn.close()

    return jsonify({
        "id": comment_id,
        "content": data["content"],
        "post_id": post_id,
        "owner": username
    }), 201

# ----------------- RUN -----------------

import os

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)