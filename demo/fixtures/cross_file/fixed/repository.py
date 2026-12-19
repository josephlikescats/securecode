import sqlite3


def fetch_user(user_id):
    cursor = sqlite3.connect(":memory:").cursor()
    return cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))
