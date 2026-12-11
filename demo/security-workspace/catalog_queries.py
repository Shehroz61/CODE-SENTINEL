import sqlite3


def find_title(title):
    if title:
        query = f"SELECT title FROM catalog WHERE title = '{title}'"
        return sqlite3.connect(":memory:").execute(query)


def find_title_safely(title):
    query = "SELECT title FROM catalog WHERE title = ?"
    return sqlite3.connect(":memory:").execute(query, (title,))
