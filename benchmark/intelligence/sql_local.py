"""Static analysis fixture with no runtime entry point or database."""


def lookup(cursor):
    record = input()
    cursor.execute("SELECT name FROM inventory WHERE id = " + record)
