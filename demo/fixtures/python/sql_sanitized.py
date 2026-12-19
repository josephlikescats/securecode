# DEMO SOURCE ONLY: scan this file; do not run it.
import sqlite3


def lookup_user():
    user_id = int(input("Numeric user ID: "))
    cursor = sqlite3.connect(":memory:").cursor()
    cursor.execute("SELECT name FROM users WHERE id = " + str(user_id))
