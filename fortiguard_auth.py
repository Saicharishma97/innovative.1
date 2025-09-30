import tkinter as tk
from tkinter import messagebox
import sqlite3
import hashlib
import os

def hash_with_salt(value, salt=None):
    if salt is None:
        salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac('sha256', value.encode(), salt, 100000)
    return salt.hex(), hashed.hex()

def verify_hash(value, stored_hash, salt_hex):
    salt = bytes.fromhex(salt_hex)
    _, new_hash = hash_with_salt(value, salt)
    return new_hash == stored_hash

def initialize_database():
    conn = sqlite3.connect("secure_auth.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            salt TEXT,
            security_answer_hash TEXT,
            pattern_hash TEXT
        )
    """)
    conn.commit()
    conn.close()

def register_user():
    username = entry_username.get().strip()
    password = entry_password.get()
    answer = entry_answer.get()
    pattern = entry_pattern.get()

    if not username or not password or not answer or not pattern:
        messagebox.showerror("Missing Info", "All fields are required.")
        return

    salt, password_hash = hash_with_salt(password)
    _, answer_hash = hash_with_salt(answer, bytes.fromhex(salt))
    _, pattern_hash = hash_with_salt(pattern, bytes.fromhex(salt))

    try:
        conn = sqlite3.connect("secure_auth.db")
        cursor = conn.cursor()
        cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)",
                       (username, password_hash, salt, answer_hash, pattern_hash))
        conn.commit()
        messagebox.showinfo("Success", "User registered successfully.")
    except sqlite3.IntegrityError:
        messagebox.showerror("Error", "Username already exists.")
    finally:
        conn.close()

def login_user():
    username = entry_username.get().strip()
    password = entry_password.get()
    answer = entry_answer.get()
    pattern = entry_pattern.get()

    conn = sqlite3.connect("secure_auth.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user_data = cursor.fetchone()
    conn.close()

    if not user_data:
        messagebox.showerror("Login Failed", "User not found.")
        return

    db_username, db_pass_hash, db_salt, db_ans_hash, db_pattern_hash = user_data

    if not verify_hash(password, db_pass_hash, db_salt):
        messagebox.showerror("Login Failed", "Incorrect password.")
        return
    if not verify_hash(answer, db_ans_hash, db_salt):
        messagebox.showerror("Login Failed", "Incorrect security answer.")
        return
    if not verify_hash(pattern, db_pattern_hash, db_salt):
        messagebox.showerror("Login Failed", "Incorrect pattern.")
        return

    messagebox.showinfo("Login Success", "Welcome, access granted!")

def create_gui():
    global entry_username, entry_password, entry_answer, entry_pattern

    root = tk.Tk()
    root.title("FortiGuard: 3-Level Authentication")
    root.geometry("520x600")
    root.configure(bg="skyblue")

    tk.Label(root, text="FortiGuard Authentication", bg="skyblue", font=("Helvetica", 18, "bold")).pack(pady=15)

    def add_label_entry(label_text):
        tk.Label(root, text=label_text, bg="skyblue", font=("Arial", 12)).pack(pady=5)
        entry = tk.Entry(root, width=35, font=("Arial", 11))
        entry.pack(pady=2)
        return entry

    entry_username = add_label_entry("Username")
    entry_password = add_label_entry("Password")
    entry_password.config(show='*')
    entry_answer = add_label_entry("Security Answer")
    entry_pattern = add_label_entry("Pattern (e.g., 1478)")

    tk.Button(root, text="Register", command=register_user, bg="green", fg="white",
              font=("Arial", 11, "bold"), width=20).pack(pady=20)
    tk.Button(root, text="Login", command=login_user, bg="blue", fg="white",
              font=("Arial", 11, "bold"), width=20).pack(pady=5)

    tk.Label(root, text="© 2025 FortiGuard Inc.", bg="skyblue", font=("Arial", 9, "italic")).pack(side="bottom", pady=10)

    root.mainloop()

if __name__ == "__main__":
    initialize_database()
    create_gui()
