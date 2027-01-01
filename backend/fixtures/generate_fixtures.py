"""Generate completely offline, inert demo fixtures for Firewall Zero (FZ-1)."""
from __future__ import annotations

import csv
import json
from email.message import EmailMessage
from io import BytesIO
from pathlib import Path
import sys

import qrcode

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import FIXTURES_DIR, ORGANIZER_TEST_DIR


def _make_qr_png(payload: str) -> bytes:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_all_fixtures() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    ORGANIZER_TEST_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Local inert redirect map (NO live HTTP unshortening ever!)
    redirect_map = {
        "http://fz-short.local/mfa-reset-91": "http://microsoft.verify-account-74.secure-login.tk/login/verify?session=894213&src=qr",
        "http://fz-short.local/kyc-hi-44": "http://sbi.kyc-update-92.secure-alert.xyz/kyc/confirm-otp?user=441209&urgent=1",
        "http://bit.ly/demo-corp-mfa": "http://office365.mfa-check-55.login-portal.click/signin/reset-password?ref=9a8b7c",
    }
    (FIXTURES_DIR / "redirect_map.json").write_text(json.dumps(redirect_map, indent=2), encoding="utf-8")

    # 2. Locally generated QR image (inert fictional URL)
    demo_qr_payload = "http://fz-short.local/mfa-reset-91"
    qr_bytes = _make_qr_png(demo_qr_payload)
    (FIXTURES_DIR / "qr_sample.png").write_bytes(qr_bytes)

    # 3. English phishing/quishing email (.eml) with embedded QR attachment
    eml = EmailMessage()
    eml["Subject"] = "URGENT: Mandatory MFA Re-Enrollment Required Within 24 Hours"
    eml["From"] = "IT Security Helpdesk <security-alert@corp-verify-portal.tk>"
    eml["To"] = "aarav.sharma@corp.local"
    eml["Date"] = "2026-12-30T10:15:00"
    eml["Message-ID"] = "<fz-demo-quish-001@corp-verify-portal.tk>"
    eml.set_content(
        "Dear Aarav,\n\n"
        "URGENT! Your corporate Office365 account has been temporarily flagged for MFA expiry.\n"
        "Action required within 24 hours to prevent account suspension.\n\n"
        "Scan the attached QR code below with your mobile camera to verify your password and confirm your identity.\n\n"
        "If the QR code does not load, open: http://fz-short.local/mfa-reset-91\n\n"
        "— IT Security Operations (Automated Notice)"
    )
    eml.add_attachment(qr_bytes, maintype="image", subtype="png", filename="mfa_qr_verify.png")
    (FIXTURES_DIR / "phishing_quishing.eml").write_bytes(eml.as_bytes())

    # 4. Regional Marathi/Hindi quishing sample (.eml)
    hi_qr_bytes = _make_qr_png("http://fz-short.local/kyc-hi-44")
    hi_eml = EmailMessage()
    hi_eml["Subject"] = "तातडीचे: तुमचे बँक खाते पडताळणी (KYC) २४ तासांत पूर्ण करा"
    hi_eml["From"] = "KYC Verification <alerts@sbi-kyc-update.xyz>"
    hi_eml["To"] = "priya.kulkarni@corp.local"
    hi_eml["Date"] = "2026-12-30T11:20:00"
    hi_eml.set_content(
        "प्रिय ग्राहक,\n\n"
        "तातडीचे: तुमचे खाते बंद होण्यापासून वाचवण्यासाठी कृपया खालील QR कोड स्कॅन करा आणि OTP सह KYC पडताळणी तात्काळ पूर्ण करा.\n"
        "तुरंत लिंकवर क्लिक करा: http://fz-short.local/kyc-hi-44\n"
    )
    hi_eml.add_attachment(hi_qr_bytes, maintype="image", subtype="png", filename="kyc_qr.png")
    (FIXTURES_DIR / "phishing_hindi.eml").write_bytes(hi_eml.as_bytes())

    # 5. Clean benign email (.eml)
    benign = EmailMessage()
    benign["Subject"] = "Weekly Engineering Sprint Summary"
    benign["From"] = "pm-team@corp.local"
    benign["To"] = "aarav.sharma@corp.local"
    benign["Date"] = "2026-12-30T09:00:00"
    benign.set_content(
        "Hi Aarav,\n\n"
        "Here are this week's release notes and documentation updates:\n"
        "https://docs.github.com/en/get-started\n"
        "https://flutter.dev/docs\n\n"
        "See you at tomorrow's standup!"
    )
    (FIXTURES_DIR / "benign_newsletter.eml").write_bytes(benign.as_bytes())

    # 6. Simulated auth logs (normal baseline + impossible travel + odd-hour + credential stuffing)
    log_rows = [
        # Normal activity — aarav.sharma@corp.local (Pune, IN, 09:00-19:00, Windows-Chrome)
        ["2026-12-29T09:18:00", "aarav.sharma@corp.local", "login", "success", "103.21.44.12", "IN", "Pune", 18.5204, 73.8567, "Windows-Chrome", "Mozilla/5.0", 0, 9, 19, "IN", "Pune", "Windows-Chrome"],
        ["2026-12-29T14:05:00", "aarav.sharma@corp.local", "vpn_auth", "success", "103.21.44.12", "IN", "Pune", 18.5204, 73.8567, "Windows-Chrome", "Mozilla/5.0", 0, 9, 19, "IN", "Pune", "Windows-Chrome"],
        ["2026-12-30T09:22:00", "aarav.sharma@corp.local", "login", "success", "103.21.44.12", "IN", "Pune", 18.5204, 73.8567, "Windows-Chrome", "Mozilla/5.0", 0, 9, 19, "IN", "Pune", "Windows-Chrome"],
        # Normal activity — priya.kulkarni@corp.local
        ["2026-12-30T09:45:00", "priya.kulkarni@corp.local", "login", "success", "103.21.44.38", "IN", "Mumbai", 19.0760, 72.8777, "MacBook-Safari", "Mozilla/5.0", 0, 9, 19, "IN", "Mumbai", "MacBook-Safari"],
        ["2026-12-30T13:10:00", "priya.kulkarni@corp.local", "sso_token", "success", "103.21.44.38", "IN", "Mumbai", 19.0760, 72.8777, "MacBook-Safari", "Mozilla/5.0", 0, 9, 19, "IN", "Mumbai", "MacBook-Safari"],
        # Normal activity — rohan.desai@corp.local
        ["2026-12-30T10:12:00", "rohan.desai@corp.local", "login", "success", "103.21.44.91", "IN", "Pune", 18.5204, 73.8567, "Linux-Firefox", "Mozilla/5.0", 0, 9, 19, "IN", "Pune", "Linux-Firefox"],
        ["2026-12-30T16:40:00", "rohan.desai@corp.local", "login", "success", "103.21.44.91", "IN", "Pune", 18.5204, 73.8567, "Linux-Firefox", "Mozilla/5.0", 0, 9, 19, "IN", "Pune", "Linux-Firefox"],
        # ATTACK 1: Post-quishing impossible travel for aarav.sharma@corp.local (Pune -> Frankfurt in 45 min after email!)
        ["2026-12-30T10:48:00", "aarav.sharma@corp.local", "login", "success", "185.220.101.47", "DE", "Frankfurt", 50.1109, 8.6821, "Linux-TorBrowser", "Mozilla/5.0 (X11; Linux)", 0, 9, 19, "IN", "Pune", "Windows-Chrome"],
        # ATTACK 2: Odd-hour + credential-stuffing burst for aarav.sharma@corp.local
        ["2026-12-31T02:14:00", "aarav.sharma@corp.local", "login", "failed", "185.220.101.52", "DE", "Frankfurt", 50.1109, 8.6821, "Unknown-CLI", "curl/8.4.0", 6, 9, 19, "IN", "Pune", "Windows-Chrome"],
        # ATTACK 3: Post-quishing anomaly for priya.kulkarni@corp.local (Mumbai -> Amsterdam odd-hour)
        ["2026-12-30T23:35:00", "priya.kulkarni@corp.local", "login", "success", "194.165.16.11", "NL", "Amsterdam", 52.3676, 4.9041, "Android-WebView", "Mozilla/5.0", 0, 9, 19, "IN", "Mumbai", "MacBook-Safari"],
    ]
    header = [
        "timestamp", "user", "action", "status", "src_ip", "country", "city", "lat", "lon",
        "device", "user_agent", "failure_streak",
        "baseline_work_start", "baseline_work_end", "baseline_country", "baseline_city", "baseline_device",
    ]
    with (FIXTURES_DIR / "auth_logs.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(log_rows)

    # 7. Organizer test set drop-in note
    (ORGANIZER_TEST_DIR / "README.md").write_text(
        "# Organizer Test Set Slot\n\n"
        "Place the official labeled organizer CSV here and re-run `python ml/train.py`.\n"
        "Until a CSV is placed here, all metrics are explicitly labeled **Internal Synthetic Benchmark (20% stratified holdout)**.\n",
        encoding="utf-8",
    )

    print("Generated all fixtures in", FIXTURES_DIR)


if __name__ == "__main__":
    generate_all_fixtures()
