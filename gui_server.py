import socket
import struct
import os
import threading
import tkinter as tk
from tkinter import scrolledtext, messagebox
from aes_utils import load_key, decrypt_file

HOST = "127.0.0.1"
PORT = 5001
KEY_FILE = "secret.key"


class ServerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer - Server")
        self.root.geometry("600x400")

        self.server_socket = None
        self.running = False

        tk.Label(root, text="Server Host:").pack(pady=5)
        self.host_entry = tk.Entry(root, width=30)
        self.host_entry.insert(0, HOST)
        self.host_entry.pack()

        tk.Label(root, text="Server Port:").pack(pady=5)
        self.port_entry = tk.Entry(root, width=30)
        self.port_entry.insert(0, str(PORT))
        self.port_entry.pack()

        self.start_button = tk.Button(root, text="Start Server", command=self.start_server)
        self.start_button.pack(pady=10)

        self.log_area = scrolledtext.ScrolledText(root, width=70, height=15)
        self.log_area.pack(pady=10)

    def log(self, message):
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.see(tk.END)

    def recvall(self, conn, length):
        data = b""
        while len(data) < length:
            packet = conn.recv(length - len(data))
            if not packet:
                return None
            data += packet
        return data

    def server_worker(self, host, port):
        if not os.path.exists(KEY_FILE):
            self.log("[SERVER] secret.key not found.")
            self.log("[SERVER] Please create the key first.")
            return

        key = load_key(KEY_FILE)

        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.bind((host, port))
            self.server_socket.listen(1)

            self.running = True
            self.log(f"[SERVER] Listening on {host}:{port}...")

            conn, addr = self.server_socket.accept()
            self.log(f"[SERVER] Connection from {addr}")

            nonce_len_data = self.recvall(conn, 4)
            if not nonce_len_data:
                raise Exception("Failed to receive nonce length.")
            nonce_len = struct.unpack("!I", nonce_len_data)[0]
            nonce = self.recvall(conn, nonce_len)

            tag_len_data = self.recvall(conn, 4)
            if not tag_len_data:
                raise Exception("Failed to receive tag length.")
            tag_len = struct.unpack("!I", tag_len_data)[0]
            tag = self.recvall(conn, tag_len)

            ciphertext_len_data = self.recvall(conn, 8)
            if not ciphertext_len_data:
                raise Exception("Failed to receive ciphertext length.")
            ciphertext_len = struct.unpack("!Q", ciphertext_len_data)[0]
            ciphertext = self.recvall(conn, ciphertext_len)

            output_file = "received_decrypted_file.txt"
            decrypt_file(nonce, tag, ciphertext, key, output_file)

            self.log("[SERVER] File received and decrypted successfully.")
            self.log(f"[SERVER] Saved as: {output_file}")

            conn.close()
            self.server_socket.close()
            self.running = False

        except Exception as e:
            self.log(f"[SERVER] Error: {e}")
            self.running = False

    def start_server(self):
        if self.running:
            messagebox.showinfo("Info", "Server is already running.")
            return

        host = self.host_entry.get().strip()
        port = int(self.port_entry.get().strip())

        thread = threading.Thread(target=self.server_worker, args=(host, port), daemon=True)
        thread.start()


if __name__ == "__main__":
    root = tk.Tk()
    app = ServerGUI(root)
    root.mainloop()