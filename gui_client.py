import socket
import struct
import os
import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox
from aes_utils import generate_key, save_key, encrypt_file

HOST = "127.0.0.1"
PORT = 5001
KEY_FILE = "secret.key"


class ClientGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Transfer - Client")
        self.root.geometry("650x450")

        self.selected_file = ""

        tk.Label(root, text="Server Host:").pack(pady=5)
        self.host_entry = tk.Entry(root, width=30)
        self.host_entry.insert(0, HOST)
        self.host_entry.pack()

        tk.Label(root, text="Server Port:").pack(pady=5)
        self.port_entry = tk.Entry(root, width=30)
        self.port_entry.insert(0, str(PORT))
        self.port_entry.pack()

        tk.Button(root, text="Choose File", command=self.choose_file).pack(pady=10)

        self.file_label = tk.Label(root, text="No file selected", fg="blue")
        self.file_label.pack()

        tk.Button(root, text="Send Encrypted File", command=self.send_file).pack(pady=10)

        self.log_area = scrolledtext.ScrolledText(root, width=75, height=15)
        self.log_area.pack(pady=10)

    def log(self, message):
        self.log_area.insert(tk.END, message + "\n")
        self.log_area.see(tk.END)

    def choose_file(self):
        file_path = filedialog.askopenfilename()
        if file_path:
            self.selected_file = file_path
            self.file_label.config(text=file_path)
            self.log(f"[CLIENT] Selected file: {file_path}")

    def send_file(self):
        if not self.selected_file:
            messagebox.showerror("Error", "Please choose a file first.")
            return

        host = self.host_entry.get().strip()
        port = int(self.port_entry.get().strip())

        try:
            if not os.path.exists(KEY_FILE):
                key = generate_key()
                save_key(key, KEY_FILE)
                self.log("[CLIENT] New AES key generated and saved.")
            else:
                with open(KEY_FILE, "rb") as f:
                    key = f.read()
                self.log("[CLIENT] Existing AES key loaded.")


            nonce, tag, ciphertext = encrypt_file(self.selected_file, key)
            self.log("[CLIENT] File encrypted successfully.")

            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((host, port))

            client_socket.sendall(struct.pack("!I", len(nonce)))
            client_socket.sendall(nonce)

            client_socket.sendall(struct.pack("!I", len(tag)))
            client_socket.sendall(tag)

            client_socket.sendall(struct.pack("!Q", len(ciphertext)))
            client_socket.sendall(ciphertext)

            client_socket.close()

            self.log("[CLIENT] Encrypted file sent successfully.")
            self.log(f"[CLIENT] Ciphertext size: {len(ciphertext)} bytes")

        except Exception as e:
            self.log(f"[CLIENT] Error: {e}")
            messagebox.showerror("Error", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = ClientGUI(root)
    root.mainloop()