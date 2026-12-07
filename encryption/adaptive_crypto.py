
# Purpose: Implement adaptive AES-128-GCM and AES-256-GCM
# encryption and authenticated decryption for the cloud security IDS.

import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_data(plaintext, algorithm):
    """
    Encrypt text using the selected AES-GCM algorithm.

    Returns:
        encrypted_package: Contains algorithm, nonce and ciphertext.
        key: Secret encryption key. Keep it secure.
    """

    if algorithm == "AES-128-GCM":
        key = AESGCM.generate_key(bit_length=128)

    elif algorithm == "AES-256-GCM":
        key = AESGCM.generate_key(bit_length=256)

    else:
        raise ValueError("Unsupported encryption algorithm.")

    # Generate a unique 96-bit nonce
    nonce = os.urandom(12)

    # Initialize AES-GCM
    aesgcm = AESGCM(key)

    # Bind algorithm information to the authenticated ciphertext
    associated_data = algorithm.encode("utf-8")

    # Encrypt plaintext
    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        associated_data
    )

    # Prepare transportable encrypted package
    encrypted_package = {
        "algorithm": algorithm,
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8")
    }

    return encrypted_package, key


def decrypt_data(encrypted_package, key):
    """
    Authenticate and decrypt an AES-GCM encrypted package.
    """

    algorithm = encrypted_package["algorithm"]

    if algorithm not in ["AES-128-GCM", "AES-256-GCM"]:
        raise ValueError("Unsupported encryption algorithm.")

    expected_key_length = (
        16 if algorithm == "AES-128-GCM" else 32
    )

    if len(key) != expected_key_length:
        raise ValueError("Incorrect encryption key length.")

    nonce = base64.b64decode(encrypted_package["nonce"])
    ciphertext = base64.b64decode(encrypted_package["ciphertext"])

    aesgcm = AESGCM(key)

    associated_data = algorithm.encode("utf-8")

    # Decryption also verifies ciphertext integrity
    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        associated_data
    )

    return plaintext.decode("utf-8")
