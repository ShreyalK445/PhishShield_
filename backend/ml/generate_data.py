"""Seeded synthetic dataset generator mirroring the 3 notebook schemas.

IMPORTANT:
All records generated here are clearly labeled SYNTHETIC + RULE-DERIVED prototype
data used because no raw Kaggle CSVs or exported Kaggle weight files were present.
Swap in real datasets (urldata.csv / malicious_phish.csv / Spam_SMS.csv) or drop
original trained weights into `backend/ml/artifacts/` at any time.
"""
from __future__ import annotations

import random
from typing import List, Tuple

import pandas as pd

from app.core.config import RANDOM_SEED, SYNTHETIC_DATA_DIR

_BENIGN_DOMAINS = [
    "google.com", "github.com", "wikipedia.org", "stackoverflow.com", "microsoft.com",
    "python.org", "mozilla.org", "bbc.co.uk", "nytimes.com", "apple.com",
    "linkedin.com", "amazon.in", "iitb.ac.in", "gnu.org", "cloudflare.com",
    "fastapi.tiangolo.com", "flutter.dev", "dart.dev", "arxiv.org", "kaggle.com",
]
_BENIGN_PATHS = [
    "", "/docs/getting-started", "/about", "/wiki/Cybersecurity", "/en/products",
    "/blog/2026/release-notes", "/support/faq", "/courses/ml", "/news/tech",
    "/research/papers", "/events/incursion", "/profile/settings", "/help/center",
]

_BRANDS = ["paypal", "microsoft", "hdfcbank", "sbi", "office365", "google", "apple", "icici", "paytm", "uidai"]
_BAD_TLDS = ["tk", "xyz", "click", "top", "site", "info", "vip", "online", "support", "cfd"]
_SHORTENERS = ["bit.ly", "tinyurl.com", "rb.gy", "cutt.ly", "is.gd", "fz-short.local"]
_PHISH_PATHS = [
    "/login/verify?session={n}&token={h}",
    "/secure/account-update.php?id={n}&redirect=true",
    "/kyc/confirm-otp?user={n}&urgent=1",
    "/signin/reset-password?ref={h}%20verify",
    "/mfa/re-enroll?account={n}&src=qr",
    "/billing/suspended?inv={n}&hash={h}",
]
_DEFACE_PATHS = [
    "/index.php?option=com_content&view=article&id={n}",
    "/news/archive-{n}.html?lang=en",
    "/gallery/item-{n}?cat=main&p={h}",
    "/portal/page.php?id={n}&mode=view",
]
_MALWARE_PATHS = [
    "/dl/setup_{n}.exe?k={h}",
    "/update/flash_installer_{n}.bin",
    "/patch/win64_{h}.zip?dl=1&v={n}",
    "/assets/payload_{n}.apk?ref={h}",
]


def _rand_hex(rng: random.Random, k: int = 8) -> str:
    return "".join(rng.choices("0123456789abcdef", k=k))


def generate_url_dataset(n_per_class: int = 260, seed: int = RANDOM_SEED) -> pd.DataFrame:
    """Generate 4-class URL dataset (`benign`, `defacement`, `phishing`, `malware`)."""
    rng = random.Random(seed)
    rows: List[Tuple[str, str, int]] = []  # (url, type, binary_label)

    for _ in range(n_per_class):
        # Benign
        dom = rng.choice(_BENIGN_DOMAINS)
        path = rng.choice(_BENIGN_PATHS)
        sub = "www." if rng.random() < 0.45 else ("docs." if rng.random() < 0.25 else "")
        scheme = "https://" if rng.random() < 0.88 else "http://"
        # Add realistic mild noise (some benign URLs have query params or hyphens)
        if rng.random() < 0.14:
            path = f"{path}?page={rng.randint(1, 20)}&ref=nav"
        rows.append((f"{scheme}{sub}{dom}{path}", "benign", 0))

    for _ in range(n_per_class):
        # Phishing (includes shortened URLs, brand-in-subdomain, IP literal, '@' tricks)
        mode = rng.choice(["brand_sub", "ip", "short", "at_trick", "long_token"])
        n = rng.randint(10000, 999999)
        h = _rand_hex(rng, 10)
        p = rng.choice(_PHISH_PATHS).format(n=n, h=h)
        if mode == "brand_sub":
            brand = rng.choice(_BRANDS)
            tld = rng.choice(_BAD_TLDS)
            host = f"{brand}.verify-account-{rng.randint(10, 99)}.secure-login.{tld}"
            scheme = "http://" if rng.random() < 0.72 else "https://"
            rows.append((f"{scheme}{host}{p}", "phishing", 1))
        elif mode == "ip":
            ip = f"{rng.randint(45, 198)}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            rows.append((f"http://{ip}{p}", "phishing", 1))
        elif mode == "short":
            sh = rng.choice(_SHORTENERS)
            rows.append((f"http://{sh}/{_rand_hex(rng, 6)}", "phishing", 1))
        elif mode == "at_trick":
            brand = rng.choice(_BRANDS)
            tld = rng.choice(_BAD_TLDS)
            rows.append((f"http://{brand}.com@login-check-{n}.{tld}/verify?x={h}", "phishing", 1))
        else:
            brand = rng.choice(_BRANDS)
            tld = rng.choice(_BAD_TLDS)
            rows.append((f"https://{brand}-security-alert-{n}-update.{tld}{p}&extra={_rand_hex(rng, 12)}", "phishing", 1))

    for _ in range(n_per_class):
        # Defacement (HTTP legacy CMS patterns, query parameters, no shortener)
        n = rng.randint(10, 9999)
        h = _rand_hex(rng, 6)
        dom = f"{rng.choice(['garage', 'club', 'town', 'music', 'clinic', 'studio'])}-{rng.choice(['info', 'net', 'web', 'portal'])}.{rng.choice(['be', 'org', 'net', 'de', 'br', 'info'])}"
        p = rng.choice(_DEFACE_PATHS).format(n=n, h=h)
        rows.append((f"http://www.{dom}{p}", "defacement", 1))

    for _ in range(n_per_class):
        # Malware (executable / binary downloads, high digit counts, suspicious ports/IPs)
        n = rng.randint(100, 99999)
        h = _rand_hex(rng, 10)
        p = rng.choice(_MALWARE_PATHS).format(n=n, h=h)
        if rng.random() < 0.5:
            ip = f"{rng.randint(23, 210)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            rows.append((f"http://{ip}:{rng.choice([8080, 80, 4444, 8443])}{p}", "malware", 1))
        else:
            tld = rng.choice(_BAD_TLDS)
            rows.append((f"http://cdn-update-{rng.randint(10, 999)}.{tld}{p}", "malware", 1))

    rng.shuffle(rows)
    df = pd.DataFrame(rows, columns=["url", "type", "binary_label"])
    # Map matching Model 2 notebook category encoding: benign=0, defacement=1, phishing=2, malware=3
    cat_map = {"benign": 0, "defacement": 1, "phishing": 2, "malware": 3}
    df["category"] = df["type"].map(cat_map)
    return df


def generate_sms_email_dataset(seed: int = RANDOM_SEED) -> pd.DataFrame:
    """Generate English + Hindi/Marathi ham/spam-phishing text dataset."""
    rng = random.Random(seed)

    ham_templates = [
        "Hey, are we still meeting for lunch today at 1 PM?",
        "Please find attached the quarterly engineering sprint summary.",
        "Reminder: team standup moved to Conference Room B at 10:30 AM.",
        "Thanks for submitting the pull request, I left two minor review comments.",
        "Your parcel has been delivered to the front desk reception.",
        "Can you review the architecture slide deck before Friday's demo?",
        "Happy birthday! Hope you have a wonderful evening with family.",
        "The lab server maintenance window is scheduled for Sunday 2 AM.",
        "Invoice #4821 for office supplies is archived in the finance folder.",
        "Great job on the hackathon presentation yesterday!",
        "Please bring your laptop charger to the workshop session.",
        "Let me know when you push the latest Flutter build to the branch.",
        "Hi team, attached are the minutes from Tuesday's security sync.",
        "Don't forget to submit your travel reimbursement by end of month.",
        "नमस्कार, उद्याची प्रोजेक्ट मीटिंग सकाळी ११ वाजता आहे.",
        "आज शाम की क्लास ऑनलाइन होगी, कृपया समय पर जुड़ें।",
        "मी डॉक्युमेंट ड्राइव्हवर अपलोड केले आहे, कृपया तपासून पहा.",
        "Meeting notes shared on internal wiki. No action required today.",
        "Your library book due date has been extended by seven days.",
        "Coffee break in the cafeteria in ten minutes?",
    ]

    spam_templates = [
        "URGENT! Your corporate account has been suspended. Scan the QR code below immediately to verify your password.",
        "Final Warning: Action required within 24 hours. Confirm your KYC and OTP to prevent account deactivation.",
        "Congratulations! You have won a free voucher worth 50,000. Click the link now to claim your prize.",
        "Security Alert: Unusual sign-in detected. Reset your Office365 password using the attached QR code.",
        "Your bank account is temporarily locked due to incomplete KYC. Update credentials immediately.",
        "HR Notice: Mandatory payroll MFA re-enrollment. Scan the embedded QR code with your phone camera now.",
        "Immediate action needed: Verify your netbanking PIN and CVV to release your pending tax refund.",
        "IT Helpdesk: Your mailbox quota is exceeded and will be deleted today. Verify account login now.",
        "Claim your instant cash reward! Call now or open the short link to redeem before midnight.",
        "Payment failed for your cloud subscription. Enter card details immediately to avoid service interruption.",
        "तातडीचे: तुमचे बँक खाते २४ तासांत बंद केले जाईल. कृपया QR कोड स्कॅन करून KYC पडताळणी तात्काळ पूर्ण करा.",
        "चेतावनी: आपका खाता निलंबित हो गया है। तुरंत ओटीपी और पासवर्ड सत्यापित करने के लिए लिंक खोलें।",
        "अभिनंदन! तुम्ही २५,००० रुपयांचे इनाम जिंकले आहे. आत्ताच दावा करण्यासाठी लिंकवर क्लिक करा.",
        "महत्वपूर्ण सूचना: केवाईसी अपडेट नहीं करने पर आपका यूपीआई खाता आज बंद कर दिया जाएगा।",
        "Your VPN certificate expires in 2 hours. Scan QR below and enter your corporate login password.",
        "Wire transfer verification required urgently. Reply with OTP code to authorize vendor payout.",
        "Free gift card waiting! Confirm your phone number and PIN at the verification portal.",
        "Account compromise alert: Authenticate via the mobile QR pass immediately to keep access.",
    ]

    modifiers_ham = ["", " Cheers,", " Best regards,", " Thanks!", " FYI:", " Update:"]
    modifiers_spam = ["", " [ACTION REQUIRED]", " [SECURITY NOTICE]", " Do not ignore.", " Expires tonight!"]

    rows: List[Tuple[str, int, str]] = []
    for _ in range(180):
        base = rng.choice(ham_templates)
        mod = rng.choice(modifiers_ham)
        lang = "devanagari" if any("\u0900" <= c <= "\u097F" for c in base) else "en"
        txt = f"{mod} {base} ref-{rng.randint(100,999)}".strip() if rng.random() < 0.35 else f"{mod} {base}".strip()
        rows.append((txt, 0, lang))

    for _ in range(180):
        base = rng.choice(spam_templates)
        mod = rng.choice(modifiers_spam)
        lang = "devanagari" if any("\u0900" <= c <= "\u097F" for c in base) else "en"
        txt = f"{base} {mod} ID:{rng.randint(1000,9999)}".strip()
        rows.append((txt, 1, lang))

    # Add a few realistic borderline examples so metrics reflect honest uncertainty
    borderline = [
        ("Please verify your attendance for tomorrow's team lunch.", 0, "en"),
        ("Password policy reminder: never share your OTP with anyone.", 0, "en"),
        ("Urgent meeting rescheduled to 3 PM today — no links attached.", 0, "en"),
        ("Quick survey: claim your free coffee coupon from the cafeteria desk.", 0, "en"),
        ("Internal IT check: update your device passcode in Settings by Friday.", 1, "en"),
        ("Reminder: review your pending account statement in the portal.", 1, "en"),
    ]
    rows.extend(borderline * 3)

    rng.shuffle(rows)
    return pd.DataFrame(rows, columns=["text", "label", "lang"])


def save_synthetic_datasets() -> Tuple[pd.DataFrame, pd.DataFrame]:
    url_df = generate_url_dataset()
    sms_df = generate_sms_email_dataset()
    url_df.to_csv(SYNTHETIC_DATA_DIR / "synthetic_urls.csv", index=False)
    sms_df.to_csv(SYNTHETIC_DATA_DIR / "synthetic_messages.csv", index=False)
    return url_df, sms_df


if __name__ == "__main__":
    u, s = save_synthetic_datasets()
    print(f"Generated synthetic_urls.csv ({len(u)} rows) & synthetic_messages.csv ({len(s)} rows)")
