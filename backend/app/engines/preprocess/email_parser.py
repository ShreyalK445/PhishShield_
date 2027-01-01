"""Email / MIME (.eml) and raw message preprocessor."""
from __future__ import annotations

import email
import re
from email import policy
from email.header import decode_header
from html.parser import HTMLParser
from typing import Any, Dict, List, Tuple

from app.engines.preprocess.url_parser import extract_urls_from_text


class _HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: List[str] = []
        self.links: List[str] = []
        self._skip = False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip = True
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v.strip())

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = False
        if tag in ("p", "div", "br", "li", "tr"):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

    def get_text(self) -> str:
        return "".join(self.parts)


def _decode_mime_header(value: str) -> str:
    if not value:
        return ""
    decoded_parts = []
    for part, charset in decode_header(value):
        if isinstance(part, bytes):
            decoded_parts.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            decoded_parts.append(part)
    return "".join(decoded_parts).strip()


def detect_language_hint(text: str) -> str:
    """Lightweight unicode script detector for English vs Hindi/Marathi (Devanagari)."""
    if not text:
        return "en"
    devanagari = sum(1 for ch in text if "\u0900" <= ch <= "\u097F")
    if devanagari >= 3:
        # Distinguish basic Marathi cues vs Hindi cues
        marathi_markers = ("तुमचे", "खाते", "कृपया", "तातडीचे", "तात्काळ", "लिंक", "पडताळणी")
        if any(m in text for m in marathi_markers):
            return "mr"
        return "hi"
    return "en"


def clean_text(text: str) -> str:
    """Normalize whitespace while preserving unicode (Devanagari) and URLs."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def extract_email_address(header_val: str) -> str:
    match = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", header_val or "")
    return match.group(0).lower() if match else (header_val or "").strip().lower()


def _extract_domain(addr: str) -> str:
    addr = extract_email_address(addr)
    return addr.split("@", 1)[1].lower() if "@" in addr else ""


def _parse_auth_results(auth_header: str, received_spf: str) -> Dict[str, str]:
    combined = f"{auth_header} {received_spf}".lower()
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|neutral|temperror|permerror|none)", combined)
        out[mech] = m.group(1) if m else "unknown"
    return out


def analyze_email_headers(
    sender_raw: str,
    reply_to_raw: str = "",
    return_path_raw: str = "",
    auth_results_raw: str = "",
    received_spf_raw: str = "",
) -> Dict[str, Any]:
    """Analyze email headers for SPF/DKIM/DMARC failures and sender spoofing."""
    from_email = extract_email_address(sender_raw)
    from_domain = _extract_domain(from_email)
    reply_domain = _extract_domain(reply_to_raw)
    return_domain = _extract_domain(return_path_raw)
    auth = _parse_auth_results(auth_results_raw, received_spf_raw)

    findings: List[Dict[str, str]] = []
    score = 0.0

    for mech in ("spf", "dkim", "dmarc"):
        val = auth[mech]
        if val in ("fail", "softfail", "permerror"):
            score += 0.25
            findings.append({
                "code": f"{mech}_{val}",
                "label": f"{mech.upper()} check {val}",
                "detail": f"Authentication header reported {mech}={val}",
            })

    reply_mismatch = bool(reply_domain and from_domain and reply_domain != from_domain)
    if reply_mismatch:
        score += 0.25
        findings.append({
            "code": "reply_to_mismatch",
            "label": "Reply-To domain mismatch",
            "detail": f"From domain '{from_domain}' != Reply-To domain '{reply_domain}'",
        })

    return_mismatch = bool(return_domain and from_domain and return_domain != from_domain)
    if return_mismatch:
        score += 0.15
        findings.append({
            "code": "return_path_mismatch",
            "label": "Return-Path domain mismatch",
            "detail": f"From domain '{from_domain}' != Return-Path domain '{return_domain}'",
        })

    # Display name spoofing: e.g. "Microsoft Security <evil@attacker.tk>"
    display_name = sender_raw.split("<", 1)[0].strip().strip('"').lower() if "<" in sender_raw else ""
    display_spoof = False
    if display_name and from_domain:
        embedded_addr = extract_email_address(display_name)
        if "@" in embedded_addr and _extract_domain(embedded_addr) != from_domain:
            display_spoof = True
            score += 0.35
            findings.append({
                "code": "display_name_email_spoof",
                "label": "Display name contains spoofed email",
                "detail": f"Display name '{display_name}' hides actual sender '{from_email}'",
            })
        else:
            brand_hits = [b for b in ("paypal", "microsoft", "apple", "amazon", "sbi", "hdfc", "icici", "google", "bank", "it support", "hr") if b in display_name]
            if brand_hits and not any(b.replace(" ", "") in from_domain for b in brand_hits):
                display_spoof = True
                score += 0.30
                findings.append({
                    "code": "display_name_brand_spoof",
                    "label": "Display name brand impersonation",
                    "detail": f"Display name references '{brand_hits[0]}' but sender domain is '{from_domain}'",
                })

    return {
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "from_domain": from_domain,
        "reply_to_domain": reply_domain,
        "return_path_domain": return_domain,
        "reply_to_mismatch": reply_mismatch,
        "return_path_mismatch": return_mismatch,
        "display_name_spoof": display_spoof,
        "spoofing_risk_score": round(min(1.0, score), 3),
        "findings": findings,
    }


def parse_eml_bytes(raw_bytes: bytes, fallback_recipient: str = "analyst@corp.local") -> Dict[str, Any]:
    """Parse an .eml MIME message into text, URLs, metadata, and embedded image bytes."""
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    subject = _decode_mime_header(str(msg.get("Subject", "")))
    sender_raw = _decode_mime_header(str(msg.get("From", "")))
    recipient_raw = _decode_mime_header(str(msg.get("To", "")))
    date_header = str(msg.get("Date", "")).strip()

    plain_parts: List[str] = []
    html_parts: List[str] = []
    html_links: List[str] = []
    images: List[Tuple[str, bytes]] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            disp = (part.get_content_disposition() or "").lower()
            fname = part.get_filename() or ""

            if ctype.startswith("image/") or fname.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".webp")):
                payload = part.get_payload(decode=True)
                if payload:
                    images.append((fname or f"{disp or 'inline'}_{len(images)+1}.png", payload))
            elif ctype == "text/plain" and disp != "attachment":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    plain_parts.append(payload.decode(charset, errors="replace"))
            elif ctype == "text/html" and disp != "attachment":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    html_parts.append(payload.decode(charset, errors="replace"))
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace") if payload else str(msg.get_payload() or "")
        if ctype == "text/html":
            html_parts.append(text)
        else:
            plain_parts.append(text)

    if html_parts:
        for h in html_parts:
            extractor = _HTMLTextExtractor()
            try:
                extractor.feed(h)
                if not plain_parts:
                    plain_parts.append(extractor.get_text())
                html_links.extend(extractor.links)
            except Exception:
                pass

    body = clean_text("\n".join(plain_parts))
    urls = extract_urls_from_text(body)
    seen = {u.lower() for u in urls}
    for link in html_links:
        clean_link = link.strip()
        if clean_link.lower().startswith(("http://", "https://")) and clean_link.lower() not in seen:
            seen.add(clean_link.lower())
            urls.append(clean_link)

    return {
        "subject": subject or "(No Subject)",
        "sender": sender_raw or "unknown@sender.local",
        "sender_email": extract_email_address(sender_raw),
        "recipient": recipient_raw or fallback_recipient,
        "recipient_email": extract_email_address(recipient_raw) or fallback_recipient,
        "date": date_header,
        "body_text": body,
        "urls": urls,
        "images": images,
        "language_hint": detect_language_hint(f"{subject} {body}"),
        "headers": {
            "subject": subject,
            "from": sender_raw,
            "to": recipient_raw,
            "date": date_header,
            "reply_to": str(msg.get("Reply-To", "")),
            "message_id": str(msg.get("Message-ID", "")),
            "return_path": str(msg.get("Return-Path", "")),
            "authentication_results": str(msg.get("Authentication-Results", "")),
            "received_spf": str(msg.get("Received-SPF", "")),
        },
        "header_analysis": analyze_email_headers(
            sender_raw=sender_raw,
            reply_to_raw=str(msg.get("Reply-To", "")),
            return_path_raw=str(msg.get("Return-Path", "")),
            auth_results_raw=str(msg.get("Authentication-Results", "")),
            received_spf_raw=str(msg.get("Received-SPF", "")),
        ),
    }


def parse_raw_text_message(
    raw_text: str,
    subject: str = "Pasted Message",
    sender: str = "unknown@external.example",
    recipient: str = "aarav.sharma@corp.local",
) -> Dict[str, Any]:
    """Parse pasted email/SMS text cleanly without MIME headers."""
    body = clean_text(raw_text)
    urls = extract_urls_from_text(body)
    return {
        "subject": subject,
        "sender": sender,
        "sender_email": extract_email_address(sender),
        "recipient": recipient,
        "recipient_email": extract_email_address(recipient) or recipient,
        "date": "",
        "body_text": body,
        "urls": urls,
        "images": [],
        "language_hint": detect_language_hint(f"{subject} {body}"),
        "headers": {"subject": subject, "from": sender, "to": recipient},
        "header_analysis": analyze_email_headers(sender_raw=sender),
    }
