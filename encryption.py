import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "secret.key"


def generate_key():
    """
    Generates a 256-bit (32-byte) AES key.
    """
    if not os.path.exists(KEY_FILE):
        key = AESGCM.generate_key(bit_length=256)

        with open(KEY_FILE, "wb") as f:
            f.write(key)


def load_key():
    with open(KEY_FILE, "rb") as f:
        return f.read()


generate_key()


def encrypt_data(plain_text):

    key = load_key()

    aesgcm = AESGCM(key)

    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plain_text.encode(),
        None
    )

    encrypted = nonce + ciphertext

    return base64.b64encode(encrypted).decode()


def decrypt_data(encrypted_text):

    key = load_key()

    aesgcm = AESGCM(key)

    encrypted = base64.b64decode(encrypted_text)

    nonce = encrypted[:12]

    ciphertext = encrypted[12:]

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode()