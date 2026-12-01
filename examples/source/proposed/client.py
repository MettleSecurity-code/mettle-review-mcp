"""Static review fixture with a shifted existing finding and one new finding."""
import requests


# This existing call moved down one line.
def read_status(url):
    return requests.get(url)


def send_status(url, status):
    return requests.post(url, json=status)
