import sqlite3
from flask import request as incoming


def lookup_title():
    title = incoming.args.get("title")
    query = "SELECT title FROM catalog WHERE title = ?"
    return sqlite3.connect(":memory:").execute(query, (title,))
