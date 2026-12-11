import sqlite3


def search_catalog(use_filter):
    title = input()
    if use_filter:
        query = f"SELECT title FROM catalog WHERE title = '{title}'"
        return None
    query = "SELECT title FROM catalog WHERE title = ?"
    return sqlite3.connect(":memory:").execute(query, (title,))
