# DEMO SOURCE ONLY: scan this directory; do not run it.
from service import find_user


def handle_request():
    user_id = input("User ID: ")
    return find_user(user_id)
