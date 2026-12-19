# DEMO SOURCE ONLY: scan this file; do not run it.
import sqlite3


def lookup_user():
    user_id = input("User ID: ")
    cursor = sqlite3.connect(":memory:").cursor()
    cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))
