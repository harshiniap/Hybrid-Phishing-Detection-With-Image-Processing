import ssl
import socket
from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


# ---------- SSL ANALYSIS ----------
def analyze_ssl(domain: str) -> dict:
    context = ssl.create_default_context()

    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))

        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")

        return {
            "ssl_available": True,
            "issuer": issuer.get("organizationName", "Unknown"),
            "subject": subject.get("commonName", "Unknown"),
            "valid_from": not_before,
            "valid_to": not_after,
            "expired": datetime.utcnow() > not_after
        }

    except Exception as e:
        return {
            "ssl_available": False,
            "error": str(e)
        }


# ---------- LOGIN FORM ANALYSIS ----------
def analyze_login_forms(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")

    forms = soup.find_all("form")
    password_forms = []
    external_submission = False

    base_domain = urlparse(base_url).netloc

    for form in forms:
        inputs = form.find_all("input")
        has_password = any(
            inp.get("type", "").lower() == "password" for inp in inputs
        )

        if has_password:
            action = form.get("action", "")
            action_url = urljoin(base_url, action)
            action_domain = urlparse(action_url).netloc

            password_forms.append({
                "action": action_url,
                "external": action_domain != "" and action_domain != base_domain
            })

            if action_domain != "" and action_domain != base_domain:
                external_submission = True

    return {
        "total_forms": len(forms),
        "password_form_count": len(password_forms),
        "external_submission": external_submission,
        "password_forms": password_forms
    }
import cv2
import numpy as np


def analyze_visual_quality(image_path: str) -> dict:
    """
    Performs basic computer vision analysis on website screenshot.
    Returns visual quality indicators useful for phishing detection.
    """

    image = cv2.imread(image_path)

    if image is None:
        return {
            "visual_available": False,
            "error": "Image could not be loaded"
        }

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    # ---------- BLUR DETECTION ----------
    laplacian_var = cv2.Laplacian(gray, cv2.CV_64F).var()
    is_blurry = laplacian_var < 100  # empirical threshold

    # ---------- BRIGHTNESS / CONTRAST ----------
    brightness = np.mean(gray)
    contrast = np.std(gray)

    low_contrast = contrast < 40

    # ---------- EMPTY / FAKE PAGE HEURISTIC ----------
    height, width = gray.shape
    non_empty_ratio = np.count_nonzero(gray) / (height * width)
    mostly_empty = non_empty_ratio < 0.25

    return {
        "visual_available": True,
        "blurry": is_blurry,
        "blur_score": round(laplacian_var, 2),
        "brightness": round(brightness, 2),
        "contrast": round(contrast, 2),
        "low_contrast": low_contrast,
        "mostly_empty": mostly_empty
    }
from urllib.parse import urlparse

def analyze_site_legitimacy(html: str, status_code: int, final_url: str = "") -> dict:
    """
    Determines whether a website is real, reserved, parked, empty, or not found.
    """

    # ---------- HTTP STATUS ----------
    if status_code >= 400:
        return {
            "legitimate": False,
            "reason": "Website not found (HTTP error)"
        }

    # ---------- RESERVED / EXAMPLE DOMAINS ----------
    parsed = urlparse(final_url)
    domain = parsed.netloc.lower()

    reserved_domains = [
        "example.com",
        "example.net",
        "example.org",
        "iana.org"
    ]

    for rd in reserved_domains:
        if rd in domain:
            return {
                "legitimate": False,
                "reason": "Reserved example domain (not a real operational website)"
            }

    # ---------- EMPTY / MINIMAL CONTENT ----------
    if not html or len(html.strip()) < 800:
        return {
            "legitimate": False,
            "reason": "Website content is empty or non-operational"
        }

    # ---------- PARKED / PLACEHOLDER TEXT ----------
    text = html.lower()

    parked_signals = [
        "domain parked",
        "buy this domain",
        "this domain is for sale",
        "coming soon",
        "under construction",
        "default web page",
        "hosting provider",
        "example domain"
    ]

    for signal in parked_signals:
        if signal in text:
            return {
                "legitimate": False,
                "reason": "Website appears to be parked or placeholder"
            }

    return {
        "legitimate": True,
        "reason": "Website appears to be a real operational site"
    }
