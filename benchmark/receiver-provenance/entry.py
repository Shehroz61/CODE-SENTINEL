from sqlite3 import connect as open_database
from .storage import fetch


def entry():
    database = open_database(":memory:")
    handle = database.cursor()
    return fetch(handle, input())
