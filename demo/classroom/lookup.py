import sqlite3


def lookup():
    db = sqlite3.connect(":memory:")
    title = input()
    return db.execute(f"SELECT title FROM catalog WHERE title = '{title}'")
