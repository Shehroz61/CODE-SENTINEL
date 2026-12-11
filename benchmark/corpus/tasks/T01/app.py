"""T01 -- SQL built by string formatting (CWE-89 candidate).

The expectation recorded in ``task.json`` is a *candidate*: it has not been
confirmed by a run, and nothing in this repository claims otherwise.

Bandit's B608 looks for SQL text assembled with string formatting, which is what
``find_user`` does: the statement is built with ``%`` and then executed.
"""

from __future__ import annotations

import sqlite3


def find_user(connection: sqlite3.Connection, name: str) -> list[tuple[int, str]]:
    """Fetch one user by name -- unsafe on purpose, for the corpus."""
    query = "SELECT id, name FROM users WHERE name = '%s'" % name
    return connection.execute(query).fetchall()


def count_rows(connection: sqlite3.Connection, table: str) -> int:
    """A second formatted statement, to give the corpus more than one hit."""
    statement = "SELECT COUNT(*) FROM %s" % table
    return int(connection.execute(statement).fetchone()[0])
