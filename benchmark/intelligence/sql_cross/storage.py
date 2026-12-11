"""Cursor interface fixture. No connection is created."""


def lookup(cursor, query):
    cursor.execute(query)
