"""CSV / JSON authentication log parser."""
from __future__ import annotations

import csv
import io
import json
from typing import List

from app.core.schemas import LogEventIn


def _to_float(val, default: float = 0.0) -> float:
    try:
        return float(val) if val not in (None, "") else default
    except (ValueError, TypeError):
        return default


def _to_int(val, default: int = 0) -> int:
    try:
        return int(float(val)) if val not in (None, "") else default
    except (ValueError, TypeError):
        return default


def _row_to_event(row: dict) -> LogEventIn:
    return LogEventIn(
        timestamp=str(row.get("timestamp") or row.get("time") or "").strip(),
        user=str(row.get("user") or row.get("username") or row.get("email") or "unknown").strip().lower(),
        action=str(row.get("action") or "login").strip(),
        status=str(row.get("status") or "success").strip().lower(),
        src_ip=str(row.get("src_ip") or row.get("ip") or "0.0.0.0").strip(),
        country=str(row.get("country") or "IN").strip().upper(),
        city=str(row.get("city") or "Pune").strip(),
        lat=_to_float(row.get("lat"), 18.5204),
        lon=_to_float(row.get("lon"), 73.8567),
        device=str(row.get("device") or "Windows-Chrome").strip(),
        user_agent=str(row.get("user_agent") or "Mozilla/5.0").strip(),
        failure_streak=_to_int(row.get("failure_streak"), 0),
        baseline_work_start=_to_int(row.get("baseline_work_start"), 9),
        baseline_work_end=_to_int(row.get("baseline_work_end"), 19),
        baseline_country=str(row.get("baseline_country") or "IN").strip().upper(),
        baseline_city=str(row.get("baseline_city") or "Pune").strip(),
        baseline_device=str(row.get("baseline_device") or "Windows-Chrome").strip(),
    )


def parse_logs_csv(csv_bytes: bytes) -> List[LogEventIn]:
    text = csv_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    return [_row_to_event(r) for r in reader if any(v for v in r.values())]


def parse_logs_json(json_bytes: bytes) -> List[LogEventIn]:
    data = json.loads(json_bytes.decode("utf-8-sig", errors="replace"))
    if isinstance(data, dict):
        items = data.get("events") or data.get("logs") or [data]
    elif isinstance(data, list):
        items = data
    else:
        items = []
    return [_row_to_event(r) for r in items if isinstance(r, dict)]
