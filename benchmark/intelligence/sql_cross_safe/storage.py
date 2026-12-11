"""Static fixture with a constant query at the sink."""


def lookup(cursor, record):
    cursor.execute("SELECT name FROM inventory WHERE id = ?", (record,))
