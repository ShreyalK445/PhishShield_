"""Offline URL parser & structural risk analyzer (zero network calls)."""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List
from urllib.parse import urlparse

from app.core.safety import (
    assert_inert_mode,
    defang_url,
    is_shortener_url,
    normalize_url_string,
    resolve_shortener_inert,
)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov", "click",
    "link", "buzz", "work", "support", "rest", "cam", "cyou", "monster",
    "shop", "online", "site", "info", "live", "icu", "vip", "cfd",
}

TARGET_BRANDS = {
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "sbi",
    "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "uidai", "irctc",
    "login", "secure", "verify", "account", "bank", "office365", "outlook",
    "whatsapp", "instagram", "facebook", "linkedin", "github", "dropbox",
    "dhl", "fedex", "ups", "chase", "citibank", "wellsfargo", "aadhaar",
}

URL_REGEX = re.compile(
    r"(?i)\b((?:https?://|www\.)[^\s<>\"'\)\]]+|(?:[a-z0-9\-]+\.)+(?:com|org|net|in|co\.in|edu|gov|io|info|biz|xyz|top|tk|ml|ga|cf|gq|ly|me|cc|site|online|click|link|vip|br|ru|cn|support|local)(?:/[^\s<>\"'\)\]]*)?)"
)

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def extract_urls_from_text(text: str) -> List[str]:
    """Extract unique inert URL strings from arbitrary message text."""
    if not text:
        return []
    found = []
    seen = set()
    for match in URL_REGEX.findall(text):
        u = match.strip().rstrip(".,;:!?\"')")
        if len(u) < 5 or "@" in u and not u.lower().startswith("http"):
            # Skip bare email addresses like user@domain.com
            continue
        key = u.lower()
        if key not in seen:
            seen.add(key)
            found.append(u)
    return found


def has_homoglyph_or_non_ascii(host: str) -> bool:
    return any(ord(ch) > 127 for ch in host) or "xn--" in host.lower()


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def find_lookalike_brands(reg_domain: str) -> List[str]:
    """Detect typosquatting / lookalike domains against protected target brands."""
    if not reg_domain:
        return []
    # Normalize common leetspeak substitutions for comparison
    norm = reg_domain.lower().translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"}))
    hits: List[str] = []
    for brand in TARGET_BRANDS:
        if len(brand) < 4 or brand == reg_domain.lower():
            continue
        if brand in reg_domain.lower():
            continue
        if brand in norm or _levenshtein(reg_domain.lower(), brand) <= 1 or (len(brand) >= 6 and _levenshtein(norm, brand) <= 2):
            hits.append(brand)
    return sorted(hits)


def parse_url_details(raw_url: str) -> Dict[str, Any]:
    """Parse URL components and compute structural lexical signals safely."""
    assert_inert_mode()
    final_url, chain, resolved_via_fixture = resolve_shortener_inert(raw_url)
    norm = normalize_url_string(final_url)
    parsed = urlparse(norm)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = (parsed.scheme or "http").lower()

    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if labels else ""
    if len(labels) >= 2 and labels[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(tld) == 2:
        tld = f"{labels[-2]}.{tld}"
        reg_domain_idx = -3
    else:
        reg_domain_idx = -2

    subdomain_parts = labels[:reg_domain_idx] if len(labels) > abs(reg_domain_idx) else []
    subdomain_count = len(subdomain_parts)
    subdomain_text = ".".join(subdomain_parts)
    reg_domain = labels[reg_domain_idx] if len(labels) >= abs(reg_domain_idx) else hostname

    is_ip = bool(IPV4_RE.match(hostname)) or ":" in hostname
    is_punycode = "xn--" in hostname or has_homoglyph_or_non_ascii(hostname)
    suspicious_tld = tld.split(".")[-1] in SUSPICIOUS_TLDS
    lookalike_brands = find_lookalike_brands(reg_domain)

    brand_in_subdomain = [
        b for b in TARGET_BRANDS
        if b in subdomain_text and b not in reg_domain
    ]
    brand_in_path = [b for b in TARGET_BRANDS if b in path.lower() and b not in reg_domain]

    shortener_raw = is_shortener_url(raw_url)
    url_ent = shannon_entropy(final_url)
    host_ent = shannon_entropy(hostname)

    return {
        "raw_url": raw_url,
        "final_url": final_url,
        "defanged_url": defang_url(final_url),
        "scheme": scheme,
        "hostname": hostname,
        "registered_domain": reg_domain,
        "path": path,
        "query": query,
        "tld": tld,
        "subdomain_count": subdomain_count,
        "url_length": len(final_url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "entropy": url_ent,
        "host_entropy": host_ent,
        "is_https": scheme == "https",
        "is_ip_literal": is_ip,
        "is_punycode_or_homoglyph": is_punycode,
        "suspicious_tld": suspicious_tld,
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_path": brand_in_path,
        "lookalike_brands": lookalike_brands,
        "excessive_subdomains": subdomain_count >= 3,
        "has_at_symbol": "@" in final_url,
        "shortener_detected": shortener_raw,
        "redirect_chain": chain,
        "resolved_via_fixture": resolved_via_fixture,
    }
