import sqlite3


def filtered_catalog():
    title = input()
    if title:
        statement = "SELECT title FROM catalog WHERE title = '{}'".format(title)
        return sqlite3.connect(":memory:").execute(statement)
