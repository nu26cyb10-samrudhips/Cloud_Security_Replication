
# Purpose: Implement user registration and login using SQLite
# and PBKDF2-HMAC-SHA256 password hashing.

import sqlite3
import hashlib
import secrets
import hmac
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = (
    PROJECT_ROOT / "database" / "users.db"
)

ITERATIONS = 310000


def initialize_database():

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(DATABASE_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL
            )
        """)


def hash_password(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )


def register_user(username, password):

    initialize_database()

    username = username.strip()

    if not username or not password:
        return False, "Username and password are required."

    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    salt = secrets.token_bytes(16)
    password_hash = hash_password(password, salt)

    try:

        with sqlite3.connect(DATABASE_PATH) as connection:

            connection.execute(
                """
                INSERT INTO users (username, salt, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, salt, password_hash)
            )

        return True, "Registration successful."

    except sqlite3.IntegrityError:

        return False, "Username already exists."


def verify_user(username, password):

    initialize_database()

    with sqlite3.connect(DATABASE_PATH) as connection:

        cursor = connection.execute(
            """
            SELECT salt, password_hash
            FROM users
            WHERE username = ?
            """,
            (username.strip(),)
        )

        user = cursor.fetchone()

    if user is None:
        return False

    salt, stored_hash = user

    entered_hash = hash_password(password, salt)

    return hmac.compare_digest(
        stored_hash,
        entered_hash
    )
