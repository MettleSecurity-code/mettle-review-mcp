"""Static review fixture after adding explicit request timeouts."""
import requests


def read_status(url):
    return requests.get(url, timeout=5)


def send_status(url, status):
    return requests.post(url, json=status, timeout=5)
