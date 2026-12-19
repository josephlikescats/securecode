# DEMO SOURCE ONLY: scan this file; do not run it.
import os


def list_directory(directory):
    os.system("dir " + directory)


def main():
    directory = input("Directory: ")
    list_directory(directory)
