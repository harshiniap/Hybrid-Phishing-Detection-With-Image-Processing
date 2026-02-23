import sys
import os
from playwright.sync_api import sync_playwright

def take_screenshot(url: str, output_path: str):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"]
        )
        page = browser.new_page(
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        )
        page.set_viewport_size({"width": 1280, "height": 800})
        page.goto(url, wait_until="networkidle", timeout=20000)
        page.wait_for_timeout(3000)
        page.screenshot(path=output_path, full_page=True)
        browser.close()

if __name__ == "__main__":
    take_screenshot(sys.argv[1], sys.argv[2])
