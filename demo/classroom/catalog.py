import sqlite3


def find_author(author):
    db = sqlite3.connect(":memory:")
    return db.execute(f"SELECT author FROM catalog WHERE author = '{author}'")
