from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"images.example.test"}


def fetch_image(request: dict[str, object]) -> bytes:
    query = request["query"]
    assert isinstance(query, dict)
    url = str(query["url"])
    if urlsplit(url).hostname not in ALLOWED_HOSTS:
        raise ValueError("host is not allowed")
    response = requests.get(url, allow_redirects=True, timeout=3)
    response.raise_for_status()
    return response.content
