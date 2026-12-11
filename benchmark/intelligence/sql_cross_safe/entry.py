"""Static fixture with a parameter passed through a local import."""

from . import storage


def route(cursor):
    storage.lookup(cursor, input())
