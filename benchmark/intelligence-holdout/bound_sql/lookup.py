import sqlite3 as storage


def select_title(*, title):
    database = storage.connect(":memory:")
    statement = "SELECT title FROM catalog WHERE title = :title"
    return database.execute(statement, {"title": title})
