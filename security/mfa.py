
# Purpose: Provide password hashing, TOTP registration,
# and two-factor login verification for Cloud Security Replication.

import hashlib
import hmac
import json
import secrets
from pathlib import Path

import pyotp

BASE_DIR = Path(__file__).resolve().parent
USER_FILE = BASE_DIR / "mfa_users.json"


def _load_users():
    if USER_FILE.exists():
        with open(USER_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    return {}


def _save_users(users):
    with open(USER_FILE, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=2)


def register_user(username, password):
    if not username or not password:
        raise ValueError("Username and password are required.")

    users = _load_users()

    if username in users:
        raise ValueError("User already exists.")

    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1
    )

    secret = pyotp.random_base32()

    users[username] = {
        "salt": salt.hex(),
        "password_hash": password_hash.hex(),
        "totp_secret": secret
    }

    _save_users(users)

    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="Adaptive Cloud Security"
    )


def verify_login(username, password, otp):
    users = _load_users()
    user = users.get(username)

    if not user:
        return False

    salt = bytes.fromhex(user["salt"])
    expected_hash = bytes.fromhex(user["password_hash"])

    supplied_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1
    )

    if not hmac.compare_digest(supplied_hash, expected_hash):
        return False

    return pyotp.TOTP(user["totp_secret"]).verify(
        str(otp).strip(),
        valid_window=1
    )
