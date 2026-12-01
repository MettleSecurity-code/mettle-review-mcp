"""Static review fixture. The demo reads this file as source."""
import requests


def read_status(url):
    return requests.get(url)
