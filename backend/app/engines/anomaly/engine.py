"""Log Anomaly Detection Engine: Isolation Forest + deterministic SOC rules."""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import IMPOSSIBLE_TRAVEL_KMH, RANDOM_SEED
from app.core.schemas import LogEventIn


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def parse_timestamp(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    clean = ts.strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            if fmt is None:
                return datetime.fromisoformat(clean)
            return datetime.strptime(clean, fmt)
        except ValueError:
            continue
    return None


def _hour_deviation(hour: int, start: int, end: int) -> float:
    if start <= hour <= end:
        return 0.0
    dist_start = min(abs(hour - start), 24 - abs(hour - start))
    dist_end = min(abs(hour - end), 24 - abs(hour - end))
    return float(min(dist_start, dist_end))


def _severity_from_score(score: float, rule_flags: List[str]) -> str:
    if "impossible_travel" in rule_flags or score >= 0.82:
        return "CRITICAL"
    if len(rule_flags) >= 2 or score >= 0.62:
        return "HIGH"
    if rule_flags or score >= 0.42:
        return "MEDIUM"
    return "LOW"


def analyze_log_events(events: List[LogEventIn]) -> List[Dict[str, Any]]:
    """Run Isolation Forest + deterministic impossible-travel / geo / off-hour rules."""
    if not events:
        return []

    # Sort chronologically for geo-velocity calculation
    indexed = list(enumerate(events))
    indexed.sort(key=lambda item: (item[1].user, item[1].timestamp))

    last_seen_by_user: Dict[str, Tuple[datetime, LogEventIn]] = {}
    feature_rows: List[List[float]] = []
    meta_per_item: List[Dict[str, Any]] = []

    for orig_idx, ev in indexed:
        dt = parse_timestamp(ev.timestamp)
        hour = dt.hour if dt else 12
        b_start = ev.baseline_work_start if ev.baseline_work_start is not None else 9
        b_end = ev.baseline_work_end if ev.baseline_work_end is not None else 19
        b_country = (ev.baseline_country or "IN").upper()
        b_city = ev.baseline_city or "Pune"
        b_device = ev.baseline_device or "Windows-Chrome"

        off_hours_dev = _hour_deviation(hour, b_start, b_end)
        new_country = ev.country.upper() != b_country
        new_device = ev.device.lower() != b_device.lower()

        velocity_kmh = 0.0
        travel_info: Optional[Dict[str, Any]] = None
        if ev.user in last_seen_by_user and dt is not None:
            prev_dt, prev_ev = last_seen_by_user[ev.user]
            dist_km = haversine_km(prev_ev.lat, prev_ev.lon, ev.lat, ev.lon)
            elapsed_h = max(0.05, abs((dt - prev_dt).total_seconds()) / 3600.0)
            if dist_km > 25:
                velocity_kmh = dist_km / elapsed_h
                travel_info = {
                    "from_city": prev_ev.city,
                    "from_country": prev_ev.country,
                    "from_lat": prev_ev.lat,
                    "from_lon": prev_ev.lon,
                    "from_time": prev_ev.timestamp,
                    "to_city": ev.city,
                    "to_country": ev.country,
                    "to_lat": ev.lat,
                    "to_lon": ev.lon,
                    "to_time": ev.timestamp,
                    "distance_km": round(dist_km, 1),
                    "elapsed_minutes": round(elapsed_h * 60.0, 1),
                    "speed_kmh": round(velocity_kmh, 1),
                    "threshold_kmh": IMPOSSIBLE_TRAVEL_KMH,
                    "is_impossible": velocity_kmh > IMPOSSIBLE_TRAVEL_KMH,
                }

        if dt is not None and ev.status == "success":
            last_seen_by_user[ev.user] = (dt, ev)

        feature_rows.append([
            float(hour),
            float(off_hours_dev),
            float(min(velocity_kmh, 15000.0)),
            float(1 if new_country else 0),
            float(1 if new_device else 0),
            float(ev.failure_streak),
            float(1 if ev.status == "failed" else 0),
        ])
        meta_per_item.append({
            "orig_idx": orig_idx,
            "event": ev,
            "hour": hour,
            "off_hours_dev": off_hours_dev,
            "new_country": new_country,
            "new_device": new_device,
            "velocity_kmh": velocity_kmh,
            "travel_info": travel_info,
            "baseline_comparison": {
                "baseline_hours": f"{b_start:02d}:00–{b_end:02d}:00",
                "event_hour": f"{hour:02d}:00",
                "baseline_geo": f"{b_city}, {b_country}",
                "event_geo": f"{ev.city}, {ev.country}",
                "baseline_device": b_device,
                "event_device": ev.device,
            },
        })

    # Fit Isolation Forest on the batch (works cleanly even for small demo batches)
    x = np.array(feature_rows, dtype=np.float32)
    iso_scores = np.zeros(len(feature_rows), dtype=np.float32)
    if len(feature_rows) >= 5:
        iso = IsolationForest(
            n_estimators=100,
            contamination=min(0.25, max(0.05, 2.0 / len(feature_rows))),
            random_state=RANDOM_SEED,
        )
        iso.fit(x)
        raw = -iso.score_samples(x)  # higher = more anomalous
        mn, mx = float(raw.min()), float(raw.max())
        iso_scores = (raw - mn) / (mx - mn + 1e-6)
    else:
        iso_scores = np.clip(x[:, 1] / 6.0 + x[:, 2] / 2000.0 + x[:, 3] * 0.4 + x[:, 5] / 10.0, 0.0, 1.0)

    results_by_orig: Dict[int, Dict[str, Any]] = {}
    for idx, meta in enumerate(meta_per_item):
        ev: LogEventIn = meta["event"]
        reasons: List[str] = []
        rule_flags: List[str] = []

        ti = meta["travel_info"]
        if ti and ti["is_impossible"]:
            rule_flags.append("impossible_travel")
            reasons.append(
                f"Impossible travel: {ti['from_city']} ({ti['from_country']}) → {ti['to_city']} ({ti['to_country']}) "
                f"— {ti['distance_km']} km in {ti['elapsed_minutes']} min ({ti['speed_kmh']} km/h > {int(IMPOSSIBLE_TRAVEL_KMH)} km/h)"
            )
        if meta["new_country"]:
            rule_flags.append("new_country")
            reasons.append(
                f"New-country login from {ev.country} (baseline: {meta['baseline_comparison']['baseline_geo']})"
            )
        if meta["off_hours_dev"] >= 2.0:
            rule_flags.append("off_hours")
            reasons.append(
                f"Off-hours login at {meta['baseline_comparison']['event_hour']} "
                f"(baseline: {meta['baseline_comparison']['baseline_hours']})"
            )
        if meta["new_device"]:
            rule_flags.append("new_device")
            reasons.append(
                f"Unrecognized device '{ev.device}' (baseline: '{meta['baseline_comparison']['baseline_device']}')"
            )
        if ev.failure_streak >= 4:
            rule_flags.append("credential_stuffing_burst")
            reasons.append(f"High failure streak ({ev.failure_streak} consecutive failed logins)")

        rule_score = min(
            1.0,
            (0.55 if "impossible_travel" in rule_flags else 0.0)
            + (0.28 if "new_country" in rule_flags else 0.0)
            + (0.20 if "off_hours" in rule_flags else 0.0)
            + (0.14 if "new_device" in rule_flags else 0.0)
            + (0.25 if "credential_stuffing_burst" in rule_flags else 0.0),
        )
        iso_s = float(iso_scores[idx])
        combined_score = round(min(0.99, max(rule_score, 0.52 * rule_score + 0.48 * iso_s)), 4)

        if iso_s >= 0.72 and not rule_flags:
            reasons.append(f"Isolation Forest outlier score {iso_s:.2f} (deviates from login baseline)")
        elif iso_s >= 0.65:
            reasons.append(f"Confirmed by Isolation Forest (normalized outlier score {iso_s:.2f})")

        is_anomaly = bool(rule_flags) or iso_s >= 0.78
        severity = _severity_from_score(combined_score, rule_flags) if is_anomaly else "LOW"

        results_by_orig[meta["orig_idx"]] = {
            "timestamp": ev.timestamp,
            "user": ev.user,
            "action": ev.action,
            "status": ev.status,
            "src_ip": ev.src_ip,
            "country": ev.country,
            "city": ev.city,
            "lat": ev.lat,
            "lon": ev.lon,
            "device": ev.device,
            "failure_streak": ev.failure_streak,
            "is_anomaly": is_anomaly,
            "anomaly_score": combined_score,
            "severity": severity,
            "reasons": reasons,
            "rule_flags": rule_flags,
            "travel_info": ti,
            "baseline_comparison": meta["baseline_comparison"],
        }

    return [results_by_orig[i] for i in range(len(events))]
