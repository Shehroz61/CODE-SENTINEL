import sqlite3


def search_catalog():
    title = input()
    if title.startswith("A"):
        query = f"SELECT title FROM catalog WHERE title = '{title}'"
        return sqlite3.connect(":memory:").execute(query)
