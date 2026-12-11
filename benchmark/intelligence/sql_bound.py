"""Static analysis fixture with a constant query and bound parameters."""


def lookup(cursor):
    record = input()
    cursor.execute("SELECT name FROM inventory WHERE id = ?", (record,))
