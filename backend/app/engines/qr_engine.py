"""Offline QR code decoding engine using OpenCV + pyzbar (zero network access).

Supports multiple QR codes per image, preprocessing fallback (grayscale, adaptive
threshold, upscale) for noisy/embedded email QR images, and thumbnail export.
"""
from __future__ import annotations

import base64
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image

from app.core.safety import assert_inert_mode, defang_url, is_shortener_url, resolve_shortener_inert

try:
    from pyzbar import pyzbar as _pyzbar
    PYZBAR_AVAILABLE = True
except Exception:
    _pyzbar = None
    PYZBAR_AVAILABLE = False


def make_thumbnail_b64(image_bytes: bytes, max_size: int = 180) -> str:
    try:
        im = Image.open(BytesIO(image_bytes)).convert("RGB")
        im.thumbnail((max_size, max_size))
        buf = BytesIO()
        im.save(buf, format="PNG")
        return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return ""


def _decode_bytes_to_cv(image_bytes: bytes) -> Optional[np.ndarray]:
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is not None:
        return img
    # Fallback via Pillow
    try:
        pil_img = Image.open(BytesIO(image_bytes)).convert("RGB")
        return cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
    except Exception:
        return None


def _try_pyzbar(img: np.ndarray) -> List[Tuple[str, float, Optional[List[List[int]]]]]:
    if not PYZBAR_AVAILABLE or _pyzbar is None:
        return []
    out = []
    try:
        decoded = _pyzbar.decode(img)
        for obj in decoded:
            data = obj.data.decode("utf-8", errors="replace").strip()
            if not data:
                continue
            pts = [[int(p.x), int(p.y)] for p in obj.polygon] if obj.polygon else None
            # Quality proxy from pyzbar (higher quality = higher confidence)
            conf = min(0.99, max(0.75, 0.85 + 0.002 * min(getattr(obj, "quality", 50), 70)))
            out.append((data, round(conf, 3), pts))
    except Exception:
        pass
    return out


def _try_opencv_qr(img: np.ndarray) -> List[Tuple[str, float, Optional[List[List[int]]]]]:
    detector = cv2.QRCodeDetector()
    out = []
    try:
        ok, decoded_info, points, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_info:
            for idx, data in enumerate(decoded_info):
                txt = (data or "").strip()
                if not txt:
                    continue
                pts = None
                if points is not None and idx < len(points):
                    pts = [[int(p[0]), int(p[1])] for p in points[idx]]
                out.append((txt, 0.92, pts))
    except Exception:
        pass
    if not out:
        try:
            data, pts_arr, _ = detector.detectAndDecode(img)
            txt = (data or "").strip()
            if txt:
                pts = [[int(p[0]), int(p[1])] for p in pts_arr[0]] if pts_arr is not None else None
                out.append((txt, 0.90, pts))
        except Exception:
            pass
    return out


def decode_qr_images(image_bytes: bytes, source_part: str = "image_upload") -> List[Dict[str, Any]]:
    """Decode one or more QR codes completely offline from raw image bytes."""
    assert_inert_mode()
    img = _decode_bytes_to_cv(image_bytes)
    if img is None:
        return []

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    candidates: List[Tuple[str, np.ndarray, float]] = [
        ("original", img, 1.0),
        ("grayscale", gray, 0.96),
        ("adaptive_thresh", cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 5), 0.93),
    ]
    h, w = gray.shape[:2]
    if min(h, w) < 400:
        scaled = cv2.resize(gray, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)
        candidates.append(("upscaled_2x", scaled, 0.91))

    seen = set()
    results: List[Dict[str, Any]] = []

    for variant_name, variant_img, conf_factor in candidates:
        hits = _try_pyzbar(variant_img)
        decoder_name = "pyzbar"
        if not hits:
            hits = _try_opencv_qr(variant_img)
            decoder_name = "opencv_qr_detector"

        for payload, base_conf, bbox in hits:
            if payload in seen:
                continue
            seen.add(payload)
            final_url, chain, resolved = resolve_shortener_inert(payload)
            results.append({
                "qr_index": len(results),
                "payload": payload,
                "final_payload": final_url,
                "defanged_payload": defang_url(payload),
                "decoder": f"{decoder_name} ({variant_name})",
                "confidence": round(min(0.99, base_conf * conf_factor), 3),
                "source_part": source_part,
                "bounding_box": bbox,
                "safety": {
                    "inert": True,
                    "visited_live": False,
                    "badge": "INERT — not visited",
                    "defanged_url": defang_url(final_url),
                    "shortener_detected": is_shortener_url(payload),
                    "redirect_chain": chain,
                    "resolved_via_fixture": resolved,
                },
            })
        if results and variant_name == "original":
            break  # fast path

    return results
