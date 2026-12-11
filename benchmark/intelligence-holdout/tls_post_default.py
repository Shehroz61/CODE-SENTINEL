from requests import post as submit


def send_metadata(url, record):
    return submit(url, json=record, timeout=5)
