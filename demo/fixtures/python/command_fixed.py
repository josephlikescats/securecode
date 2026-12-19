# DEMO SOURCE ONLY: scan this file; do not run it.
from pathlib import Path


def list_directory(directory):
    return list(Path(directory).iterdir())


def main():
    directory = input("Directory: ")
    list_directory(directory)
