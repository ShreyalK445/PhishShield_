"""Hard safety guards for PhishShield.

NON-NEGOTIABLE RULES:
1. Never open, fetch, resolve over DNS/HTTP, or visit any suspicious URL.
2. URL "unshortening" is performed ONLY via the local inert JSON redirect map.
3. Landing-page "sandbox" evidence is static and network-disabled.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.core.config import ALLOW_LIVE_NETWORK_FETCH, REDIRECT_MAP_PATH

# Known URL shortener hostnames (matched purely as strings)
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "short.link", "rb.gy", "cutt.ly", "shorturl.at", "qr.ae", "tiny.cc",
    "rebrand.ly", "s.id", "shorte.st", "adf.ly", "bit.do", "v.gd",
    "tr.im", "clck.ru", "x.co", "linktr.ee", "lnkd.in", "shrtco.de",
    "fz-short.local", "qr-go.example",
}

_LOCAL_MAP_CACHE: Optional[Dict[str, str]] = None


def load_redirect_map(path: Path = REDIRECT_MAP_PATH, force_reload: bool = False) -> Dict[str, str]:
    """Load the local inert redirect-map fixture (never calls the network)."""
    global _LOCAL_MAP_CACHE
    if _LOCAL_MAP_CACHE is not None and not force_reload:
        return _LOCAL_MAP_CACHE
    if not path.exists():
        _LOCAL_MAP_CACHE = {}
        return _LOCAL_MAP_CACHE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            _LOCAL_MAP_CACHE = {str(k).strip().lower(): str(v).strip() for k, v in data.items()}
        else:
            _LOCAL_MAP_CACHE = {}
    except Exception:
        _LOCAL_MAP_CACHE = {}
    return _LOCAL_MAP_CACHE


def assert_inert_mode() -> None:
    """Guarantee live network fetching remains disabled."""
    if ALLOW_LIVE_NETWORK_FETCH:
        raise RuntimeError("Safety violation: ALLOW_LIVE_NETWORK_FETCH must remain False.")


def defang_url(url: str) -> str:
    """Return a defanged display representation (e.g., hxxps://evil[.]example)."""
    if not url:
        return ""
    out = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out


def normalize_url_string(url: str) -> str:
    """Safely normalize a URL string without any DNS/socket lookup."""
    assert_inert_mode()
    cleaned = url.strip().strip("<>\"'(),;]")
    if cleaned and not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", cleaned):
        return f"http://{cleaned}"
    return cleaned


def is_shortener_url(url: str) -> bool:
    """Purely string-based check for known URL shortening services."""
    try:
        norm = normalize_url_string(url)
        host = (urlparse(norm).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        return host in SHORTENER_DOMAINS
    except Exception:
        return False


def resolve_shortener_inert(url: str, max_hops: int = 4) -> Tuple[str, List[str], bool]:
    """Resolve shortened URLs ONLY against the local JSON redirect map.

    Returns:
        (final_url, redirect_chain, resolved_via_fixture)
    """
    assert_inert_mode()
    rmap = load_redirect_map()
    chain = [url.strip()]
    current = url.strip()
    resolved = False

    for _ in range(max_hops):
        key = current.lower().rstrip("/")
        nxt = rmap.get(key) or rmap.get(current.lower())
        if not nxt:
            break
        if nxt in chain:
            break  # prevent cycles
        chain.append(nxt)
        current = nxt
        resolved = True

    return current, chain, resolved


def build_sandbox_snapshot(url: str, phishing_prob: float, evidence: List[str]) -> Dict:
    """Return a static, network-disabled landing-page sandbox evidence card.

    NEVER fetches or renders live HTML from any suspicious destination.
    """
    assert_inert_mode()
    norm = normalize_url_string(url)
    parsed = urlparse(norm)
    host = parsed.hostname or "unknown"
    is_high = phishing_prob >= 0.65
    return {
        "mode": "STATIC_OFFLINE_SANDBOX",
        "network_disabled": True,
        "visited_live": False,
        "safety_badge": "INERT — not visited",
        "simulated_host": host,
        "defanged_url": defang_url(url),
        "mock_title": (
            "Simulated Sign-In Portal (Blocked before render)"
            if is_high
            else "Static Preview Unavailable (Offline Mode)"
        ),
        "detected_form_indicators": (
            ["password_input_pattern (heuristic)", "brand_impersonation_cue", "credential_harvest_risk"]
            if is_high
            else ["no_high_risk_form_pattern"]
        ),
        "evidence_summary": evidence[:4],
    }
