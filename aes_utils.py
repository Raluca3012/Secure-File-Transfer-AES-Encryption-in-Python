import os
from Crypto.Cipher import AES


def generate_key():
    return os.urandom(32)


def save_key(key, filename="secret.key"):
    with open(filename, "wb") as f:
        f.write(key)


def load_key(filename="secret.key"):
    with open(filename, "rb") as f:
        return f.read()


def encrypt_file(file_path, key):
    with open(file_path, "rb") as f:
        plaintext = f.read()

    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return cipher.nonce, tag, ciphertext


def decrypt_file(nonce, tag, ciphertext, key, output_path):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    with open(output_path, "wb") as f:
        f.write(plaintext)