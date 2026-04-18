from aes_utils import generate_key, save_key

key = generate_key()
save_key(key, "secret.key")

print("AES key generated and saved as secret.key")