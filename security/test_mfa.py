
# Purpose: Test successful and unsuccessful password-plus-TOTP
# authentication using the MFA functions in security/mfa.py.

import pyotp
from security.mfa import _load_users, verify_login

username = "demo_user"
password = "test password"

users = _load_users()

if username not in users:
    raise ValueError(
        "demo_user is not registered. Register the user first."
    )

# Generate the current six-digit TOTP for testing.
otp = pyotp.TOTP(users[username]["totp_secret"]).now()

print("Testing valid login...")

valid_login = verify_login(username, password, otp)
print("Valid login:", valid_login)

print("\nTesting incorrect password...")

wrong_password = verify_login(username, "wrong password", otp)
print("Wrong password rejected:", not wrong_password)

print("\nTesting incorrect OTP...")

wrong_otp = verify_login(username, password, "000000")
print("Wrong OTP rejected:", not wrong_otp)
