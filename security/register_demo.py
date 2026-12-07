
# Purpose: Register the demo account and generate its authenticator setup URI.

from security.mfa import register_user

username = "demo_user"
password = "test password"

try:
    setup_uri = register_user(username, password)
    print("Demo user registered successfully.")
    print("Authenticator setup URI:")
    print(setup_uri)
except ValueError as error:
    print(error)
