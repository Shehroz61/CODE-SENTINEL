"""Static fixture for an inferred return value."""


def query_for(record):
    return f"SELECT name FROM inventory WHERE id = {record}"
