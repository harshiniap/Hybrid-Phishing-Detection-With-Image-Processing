import requests
from urllib.parse import urlparse

def fetch_website(url: str) -> dict:
    """
    Fetches static content of a website.
    Returns HTML, headers, status code, and final URL.
    """

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (PhishingDetector)"
            }
        )

        parsed = urlparse(response.url)

        return {
            "success": True,
            "final_url": response.url,
            "domain": parsed.netloc,
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "html": response.text,
            "redirect_count": len(response.history),
            "https": parsed.scheme == "https"
        }

    except requests.exceptions.RequestException as e:
        return {
            "success": False,
            "error": str(e)
        }
