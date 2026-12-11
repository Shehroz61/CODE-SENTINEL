"""Static analysis fixture with explicit relative imports."""

from .query import query_for
from .storage import lookup


def route(cursor):
    query = query_for(input())
    lookup(cursor=cursor, query=query)
