"""Independent, synthetic base cases for the Mutation Lab.

Each base case is hand-written, static and inert: no base case has a runtime
entry point, a database, a network call or a real secret.  Transformations in
``mutations.py`` derive variants from these bases; variants never execute the
source either.

An ``expected`` value is the ground truth for the *category* (the listed CWE):
``True`` means the program contains that vulnerability, ``False`` means it does
not.  ``sink`` names the file that must carry the operation and a marker that
must appear on the reported line, so localization is checked without pinning a
line number that mutations would move.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BaseCase:
    id: str
    category: str
    cwe: int
    expected: bool
    files: tuple[tuple[str, str], ...]
    sink: tuple[str, str] | None = None
    notes: str = ""
    # Name of the only transformation that intentionally changes the security
    # outcome for this base.  ``None`` means every derived variant must preserve
    # the expected outcome.
    security_transform: str | None = None


SQL_CONCAT = '''\
import sqlite3


def lookup(cursor):
    record = input()
    cursor.execute("SELECT name FROM inventory WHERE id = " + record)
'''

SQL_BOUND = '''\
import sqlite3


def lookup(cursor):
    record = input()
    cursor.execute("SELECT name FROM inventory WHERE id = ?", (record,))
'''

SQL_CROSS_ENTRY = '''\
from .query import build_query
from .storage import run_query


def route(cursor):
    query = build_query(input())
    run_query(cursor, query)
'''

SQL_CROSS_QUERY = '''\
def build_query(record):
    return "SELECT name FROM inventory WHERE id = %s" % record
'''

SQL_CROSS_STORAGE = '''\
def run_query(cursor, query):
    cursor.execute(query)
'''

SQL_CROSS_BOUND_ENTRY = '''\
from .storage import run_query


def route(cursor):
    run_query(cursor, input())
'''

SQL_CROSS_BOUND_STORAGE = '''\
def run_query(cursor, record):
    cursor.execute("SELECT name FROM inventory WHERE id = ?", (record,))
'''

SQL_FORMAT_CONDITIONAL = '''\
import sqlite3


def lookup(flag):
    record = input()
    if flag:
        query = "SELECT name FROM inventory WHERE id = '{}'".format(record)
        return sqlite3.connect(":memory:").execute(query)
'''

SQL_EARLY_RETURN = '''\
import sqlite3


def lookup(flag):
    record = input()
    if not flag:
        return None
    query = "SELECT name FROM inventory WHERE id = ?"
    return sqlite3.connect(":memory:").execute(query, (record,))
'''

CMD_SHELL = '''\
import subprocess


def label():
    value = input()
    subprocess.run(f"fixture-label {value}", shell=True)
'''

CMD_ARGV = '''\
import subprocess


def label():
    value = input()
    subprocess.run(["fixture-label", "--", value], shell=False)
'''

CMD_CROSS_ENTRY = '''\
from .worker import run_label


def route():
    run_label(input())
'''

CMD_CROSS_WORKER = '''\
import subprocess


def run_label(value):
    subprocess.run(f"fixture-label {value}", shell=True)
'''

CMD_CROSS_ARGV_WORKER = '''\
import subprocess


def run_label(value):
    subprocess.run(["fixture-label", "--", value], shell=False)
'''

SECRET_HARDCODED = '''\
API_TOKEN = "synthetic-token-not-real-1234567890"


def configured():
    return API_TOKEN
'''

SECRET_ENV = '''\
import os

API_TOKEN = os.environ.get("API_TOKEN", "")


def configured():
    return API_TOKEN
'''

TLS_DISABLED = '''\
import requests


def fetch_metadata(url):
    return requests.get(url, verify=False)
'''

TLS_VERIFIED = '''\
import requests


def fetch_metadata(url):
    return requests.get(url, verify=True)
'''

BASES: tuple[BaseCase, ...] = (
    BaseCase(
        id="sql-concat",
        category="sql-injection",
        cwe=89,
        expected=True,
        files=(("app.py", SQL_CONCAT),),
        sink=("app.py", ".execute("),
        notes="External input concatenated into the SQL text before execute.",
        security_transform="parameterize",
    ),
    BaseCase(
        id="sql-bound",
        category="sql-injection",
        cwe=89,
        expected=False,
        files=(("app.py", SQL_BOUND),),
        sink=("app.py", ".execute("),
        notes="Constant query with a bound parameter tuple.",
        security_transform="unparameterize",
    ),
    BaseCase(
        id="sql-cross",
        category="sql-injection",
        cwe=89,
        expected=True,
        files=(
            ("entry.py", SQL_CROSS_ENTRY),
            ("query.py", SQL_CROSS_QUERY),
            ("storage.py", SQL_CROSS_STORAGE),
        ),
        sink=("storage.py", ".execute("),
        notes="Taint crosses two local modules; Bandit alone is not expected to follow it.",
    ),
    BaseCase(
        id="sql-cross-bound",
        category="sql-injection",
        cwe=89,
        expected=False,
        files=(
            ("entry.py", SQL_CROSS_BOUND_ENTRY),
            ("storage.py", SQL_CROSS_BOUND_STORAGE),
        ),
        sink=("storage.py", ".execute("),
        notes="External input crosses one module but is bound at the sink.",
        security_transform="unparameterize",
    ),
    BaseCase(
        id="sql-format-conditional",
        category="sql-injection",
        cwe=89,
        expected=True,
        files=(("app.py", SQL_FORMAT_CONDITIONAL),),
        sink=("app.py", ".execute("),
        notes="String .format under a branch, then execute.",
    ),
    BaseCase(
        id="sql-early-return",
        category="sql-injection",
        cwe=89,
        expected=False,
        files=(("app.py", SQL_EARLY_RETURN),),
        sink=("app.py", ".execute("),
        notes="An early return guards the parameterized query.",
    ),
    BaseCase(
        id="cmd-shell",
        category="command-injection",
        cwe=78,
        expected=True,
        files=(("app.py", CMD_SHELL),),
        sink=("app.py", "subprocess.run("),
        notes="f-string command with shell=True.",
        security_transform="deshellify",
    ),
    BaseCase(
        id="cmd-argv",
        category="command-injection",
        cwe=78,
        expected=False,
        files=(("app.py", CMD_ARGV),),
        sink=("app.py", "subprocess.run("),
        notes="Fixed executable with a separate argument list.",
        security_transform="shellify",
    ),
    BaseCase(
        id="cmd-cross",
        category="command-injection",
        cwe=78,
        expected=True,
        files=(
            ("entry.py", CMD_CROSS_ENTRY),
            ("worker.py", CMD_CROSS_WORKER),
        ),
        sink=("worker.py", "subprocess.run("),
        notes="External input crosses a module before a shell command.",
        security_transform="deshellify",
    ),
    BaseCase(
        id="cmd-cross-argv",
        category="command-injection",
        cwe=78,
        expected=False,
        files=(
            ("entry.py", CMD_CROSS_ENTRY),
            ("worker.py", CMD_CROSS_ARGV_WORKER),
        ),
        sink=("worker.py", "subprocess.run("),
        notes="External input crosses a module into an argument list.",
        security_transform="shellify",
    ),
    BaseCase(
        id="secret-hardcoded",
        category="hardcoded-secret",
        cwe=798,
        expected=True,
        files=(("config.py", SECRET_HARDCODED),),
        notes="Synthetic hardcoded token, not a real credential.",
    ),
    BaseCase(
        id="secret-env",
        category="hardcoded-secret",
        cwe=798,
        expected=False,
        files=(("config.py", SECRET_ENV),),
        notes="Token read from the environment.",
    ),
    BaseCase(
        id="tls-disabled",
        category="tls-verification",
        cwe=295,
        expected=True,
        files=(("client.py", TLS_DISABLED),),
        sink=("client.py", "requests.get("),
        notes="Certificate verification explicitly disabled.",
    ),
    BaseCase(
        id="tls-verified",
        category="tls-verification",
        cwe=295,
        expected=False,
        files=(("client.py", TLS_VERIFIED),),
        sink=("client.py", "requests.get("),
        notes="Certificate verification left explicit and enabled.",
    ),
)


def base_by_id() -> dict[str, BaseCase]:
    return {base.id: base for base in BASES}


#: Transformations that flip the security outcome.  Each maps a base to the
#: opposite expectation; any other transformation must preserve it.
SECURITY_TRANSFORMS = frozenset({"parameterize", "deshellify", "unparameterize", "shellify"})
