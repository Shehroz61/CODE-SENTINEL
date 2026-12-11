import requests


def fetch_metadata(url):
    return requests.get(url, verify=False, timeout=5)
