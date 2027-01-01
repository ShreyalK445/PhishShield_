"""Exact feature extractors matching the two URL MLP notebooks in c:\\Users\\User\\Desktop\\phishing.

Model 1 (16 features) — malicious-url-detection-using-mlp-99-6-accuracy.ipynb
Model 2 (19 features) — qr-code-malicious-url-detection.ipynb
"""
from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from app.core.safety import is_shortener_url, normalize_url_string
from app.engines.preprocess.url_parser import parse_url_details

# Exact column orders from the notebooks
MODEL1_FEATURE_NAMES = [
    "hostname_length",
    "path_length",
    "fd_length",
    "count-",
    "count@",
    "count?",
    "count%",
    "count.",
    "count=",
    "count-http",
    "count-https",
    "count-www",
    "count-digits",
    "count-letters",
    "count_dir",
    "use_of_ip",
]

MODEL2_FEATURE_NAMES = [
    "url_len",
    "@",
    "?",
    "-",
    "=",
    ".",
    "#",
    "%",
    "+",
    "$",
    "!",
    "*",
    ",",
    "//",
    "abnormal_url",
    "https",
    "digits",
    "letters",
    "Shortining_Service",
]

MODEL2_CLASSES = ["benign", "defacement", "phishing", "malware"]

_IP_PATTERN = re.compile(
    r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\."
    r"([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\/)|"
    r"((0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\."
    r"(0x[0-9a-fA-F]{1,2})\.(0x[0-9a-fA-F]{1,2})\/)|"
    r"(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}|"
    r"^(?:\d{1,3}\.){3}\d{1,3}$"
)

_SHORTENER_RE = re.compile(
    r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|"
    r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|"
    r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|"
    r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|lnkd\.in|"
    r"db\.tt|qr\.ae|adf\.ly|bitly\.com|cur\.lv|ity\.im|q\.gs|po\.st|bc\.vc|twitthis\.com|"
    r"u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|prettylinkpro\.com|scrnch\.me|"
    r"filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|link\.zip\.net|rb\.gy|cutt\.ly|"
    r"fz-short\.local|qr-go\.example",
    flags=re.IGNORECASE,
)


def _fd_length(url: str) -> int:
    urlpath = urlparse(normalize_url_string(url)).path
    try:
        return len(urlpath.split("/")[1])
    except Exception:
        return 0


def _having_ip_address(url: str) -> int:
    parsed = urlparse(normalize_url_string(url))
    host = parsed.hostname or ""
    return 1 if (_IP_PATTERN.search(url) or _IP_PATTERN.search(host)) else 0


def _abnormal_url(url: str) -> int:
    parsed = urlparse(normalize_url_string(url))
    hostname = str(parsed.hostname or "")
    if not hostname:
        return 0
    return 1 if re.search(re.escape(hostname), url) else 0


def extract_model1_features(url: str) -> List[float]:
    """Return the exact 16 lexical feature vector for Model 1 (Binary URL MLP)."""
    norm = normalize_url_string(url)
    parsed = urlparse(norm)
    hostname = parsed.netloc or ""
    path = parsed.path or ""

    return [
        float(len(hostname)),
        float(len(path)),
        float(_fd_length(norm)),
        float(url.count("-")),
        float(url.count("@")),
        float(url.count("?")),
        float(url.count("%")),
        float(url.count(".")),
        float(url.count("=")),
        float(url.lower().count("http")),
        float(url.lower().count("https")),
        float(url.lower().count("www")),
        float(sum(1 for c in url if c.isdigit())),
        float(sum(1 for c in url if c.isalpha())),
        float(path.count("/")),
        float(_having_ip_address(norm)),
    ]


def extract_model2_features(url: str) -> List[float]:
    """Return the exact 19 lexical feature vector for Model 2 (4-class QR/URL MLP)."""
    norm = normalize_url_string(url)
    parsed = urlparse(norm)
    scheme = (parsed.scheme or "").lower()
    digits = sum(1 for c in url if c.isdigit())
    letters = sum(1 for c in url if c.isalpha())
    shortening = 1 if (_SHORTENER_RE.search(url) or is_shortener_url(url)) else 0

    return [
        float(len(url)),
        float(url.count("@")),
        float(url.count("?")),
        float(url.count("-")),
        float(url.count("=")),
        float(url.count(".")),
        float(url.count("#")),
        float(url.count("%")),
        float(url.count("+")),
        float(url.count("$")),
        float(url.count("!")),
        float(url.count("*")),
        float(url.count(",")),
        float(url.count("//")),
        float(_abnormal_url(norm)),
        float(1 if scheme == "https" else 0),
        float(digits),
        float(letters),
        float(shortening),
    ]


def explain_url_signals(url: str, parsed: Dict[str, Any] | None = None) -> List[Dict[str, Any]]:
    """Produce human-readable heuristic evidence items for a URL string."""
    p = parsed or parse_url_details(url)
    ev: List[Dict[str, Any]] = []

    if p["is_ip_literal"]:
        ev.append({
            "source": "heuristic",
            "code": "ip_literal_host",
            "label": "IP-literal hostname instead of domain",
            "weight": 0.90,
            "detail": f"Host: {p['hostname']}",
        })
    if p["brand_in_subdomain"]:
        brands = ", ".join(p["brand_in_subdomain"][:3])
        ev.append({
            "source": "heuristic",
            "code": "brand_in_subdomain",
            "label": f"Brand token in subdomain ({brands})",
            "weight": 0.85,
            "detail": f"Registered domain '{p['registered_domain']}' does not match brand token",
        })
    if p["brand_in_path"] and not p["brand_in_subdomain"]:
        brands = ", ".join(p["brand_in_path"][:3])
        ev.append({
            "source": "heuristic",
            "code": "brand_in_path",
            "label": f"Brand keyword in URL path ({brands})",
            "weight": 0.55,
            "detail": p["path"][:80],
        })
    if p["is_punycode_or_homoglyph"]:
        ev.append({
            "source": "heuristic",
            "code": "punycode_homoglyph",
            "label": "Punycode / non-ASCII homoglyph characters in host",
            "weight": 0.88,
            "detail": p["hostname"],
        })
    if p.get("lookalike_brands"):
        brands = ", ".join(p["lookalike_brands"][:3])
        ev.append({
            "source": "heuristic",
            "code": "lookalike_brand",
            "label": f"Lookalike / typosquatted brand domain ({brands})",
            "weight": 0.86,
            "detail": f"Registered domain '{p['registered_domain']}' closely resembles {brands}",
        })
    if p["suspicious_tld"]:
        ev.append({
            "source": "heuristic",
            "code": "suspicious_tld",
            "label": f"High-risk TLD (.{p['tld']})",
            "weight": 0.72,
            "detail": "Frequently abused for disposable phishing infrastructure",
        })
    if p["excessive_subdomains"]:
        ev.append({
            "source": "heuristic",
            "code": "excessive_subdomains",
            "label": f"Excessive subdomain depth ({p['subdomain_count']} levels)",
            "weight": 0.65,
            "detail": p["hostname"],
        })
    if p["has_at_symbol"]:
        ev.append({
            "source": "heuristic",
            "code": "at_symbol_trick",
            "label": "URL contains '@' authority-confusion symbol",
            "weight": 0.82,
            "detail": "Browsers may ignore text before '@' in URLs",
        })
    if p["shortener_detected"]:
        detail = (
            f"Resolved locally (inert) to {p['final_url']}"
            if p["resolved_via_fixture"]
            else "Shortener masks final destination (never fetched live)"
        )
        ev.append({
            "source": "heuristic",
            "code": "url_shortener",
            "label": "URL shortening service detected",
            "weight": 0.62,
            "detail": detail,
        })
    if p["entropy"] >= 4.15:
        ev.append({
            "source": "heuristic",
            "code": "high_url_entropy",
            "label": f"High URL entropy ({p['entropy']})",
            "weight": 0.58,
            "detail": "Random/obfuscated tokens commonly appear in phishing links",
        })
    if p["url_length"] >= 75:
        ev.append({
            "source": "heuristic",
            "code": "long_url",
            "label": f"Unusually long URL ({p['url_length']} chars)",
            "weight": 0.50,
            "detail": "Long URLs are often used to hide real hostnames on mobile/QR scans",
        })
    if not p["is_https"]:
        ev.append({
            "source": "heuristic",
            "code": "no_https",
            "label": "Insecure HTTP scheme (no TLS)",
            "weight": 0.40,
            "detail": p["scheme"],
        })
    return ev
