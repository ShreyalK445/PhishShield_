"""Counterfactual 'What-If' feature perturbation explainer for the 3-model ensemble."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from app.engines.phishing.ensemble import ensemble


def explain_counterfactuals(
    url: Optional[str] = None,
    text: Optional[str] = None,
    from_qr: bool = False,
) -> Dict[str, Any]:
    """Run live counterfactual perturbations through the 3-model ensemble."""
    base = ensemble.analyze_combined(url=url, text=text, from_qr=from_qr)
    base_prob = float(base["probability"])
    scenarios: List[Dict[str, Any]] = []

    def _run_scenario(name: str, desc: str, mod_url: Optional[str], mod_text: Optional[str], mod_qr: bool):
        res = ensemble.analyze_combined(url=mod_url, text=mod_text, from_qr=mod_qr)
        new_prob = float(res["probability"])
        delta = round(new_prob - base_prob, 4)
        scenarios.append({
            "scenario": name,
            "description": desc,
            "baseline_probability": base_prob,
            "perturbed_probability": new_prob,
            "delta": delta,
            "new_severity": res["severity"],
        })

    if url:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        if parsed.scheme == "http":
            https_url = urlunparse(("https", parsed.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
            _run_scenario("Enforce HTTPS", "If destination used HTTPS instead of plaintext HTTP", https_url, text, from_qr)

        host = parsed.hostname or ""
        parts = host.split(".")
        if len(parts) >= 2 and parts[-1] not in ("com", "org", "edu", "gov"):
            clean_host = ".".join(parts[:-1] + ["com"])
            clean_url = urlunparse((parsed.scheme, clean_host, parsed.path, parsed.params, parsed.query, parsed.fragment))
            _run_scenario("Replace High-Risk TLD", f"If '.{parts[-1]}' TLD were a standard '.com' domain", clean_url, text, from_qr)

        if len(parts) >= 3:
            apex = ".".join(parts[-2:])
            apex_url = urlunparse((parsed.scheme, apex, parsed.path, parsed.params, parsed.query, parsed.fragment))
            _run_scenario("Remove Subdomain Spoofing", f"If deep subdomains were removed (apex '{apex}')", apex_url, text, from_qr)

        if parsed.path and len(parsed.path) > 15:
            short_path_url = urlunparse((parsed.scheme, parsed.netloc, "/home", "", "", ""))
            _run_scenario("Shorten Obfuscated Path", "If long/obfuscated URL path were a simple '/home'", short_path_url, text, from_qr)

    if from_qr:
        _run_scenario("Direct Link (Non-QR)", "If URL arrived as a normal text link instead of QR code", url, text, False)

    if text:
        neutral_text = re.sub(
            r"\b(urgent|immediately|suspended|locked|verify|kyc|otp|password|click|claim|expire[sd]?|final warning)\b",
            "update",
            text,
            flags=re.IGNORECASE,
        )
        if neutral_text != text:
            _run_scenario("Remove Urgency & Lure Language", "If NLP urgency/credential-harvest keywords were absent", url, neutral_text, from_qr)

    # Sort by largest risk reduction (most negative delta first)
    scenarios.sort(key=lambda s: s["delta"])

    return {
        "baseline_probability": base_prob,
        "baseline_label": base["label"],
        "baseline_severity": base["severity"],
        "counterfactuals": scenarios,
    }
