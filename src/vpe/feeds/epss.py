import json
import math
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import requests

from vpe.feeds.config import load_feed_config

DEFAULT_TIMEOUT = 30
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def fetch_epss_scores(
    cve_ids: list[str],
    session: requests.Session | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    url: str | None = None,
) -> dict[str, dict[str, float | str] | None]:
    """Fetch and validate EPSS scores for the supplied CVE IDs."""
    if not cve_ids:
        raise ValueError("At least one CVE ID must be provided")

    normalized_ids = list(dict.fromkeys(cve_ids))

    for cve_id in normalized_ids:
        if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    client = session or requests

    feed_url = url or load_feed_config().epss_url

    response = client.get(
        feed_url,
        params={"cve": ",".join(normalized_ids)},
        timeout=timeout,
    )
    response.raise_for_status()

    try:
        payload = response.json()
    except ValueError as exc:
        raise ValueError("EPSS response is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise ValueError("EPSS response must be a JSON object")

    if payload.get("status") != "OK":
        raise ValueError("EPSS API returned an unsuccessful status")

    records = payload.get("data")

    if not isinstance(records, list):
        raise ValueError("EPSS response has no valid data list")

    requested_ids = set(normalized_ids)
    scores: dict[str, dict[str, float | str] | None] = {cve_id: None for cve_id in normalized_ids}

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"Invalid EPSS record at index {index}")

        cve_id = record.get("cve")

        if not isinstance(cve_id, str) or cve_id not in requested_ids:
            raise ValueError(f"Unexpected or invalid CVE ID in EPSS record at index {index}")

        if scores[cve_id] is not None:
            raise ValueError(f"Duplicate EPSS record for {cve_id}")

        try:
            epss_score = float(record["epss"])
            percentile = float(record["percentile"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid EPSS values for {cve_id}") from exc

        if not math.isfinite(epss_score) or not 0 <= epss_score <= 1:
            raise ValueError(f"EPSS score out of range for {cve_id}")

        if not math.isfinite(percentile) or not 0 <= percentile <= 1:
            raise ValueError(f"EPSS percentile out of range for {cve_id}")

        score_date = record.get("date")

        if not isinstance(score_date, str):
            raise ValueError(f"Missing EPSS date for {cve_id}")

        try:
            date.fromisoformat(score_date)
        except ValueError as exc:
            raise ValueError(f"Invalid EPSS date for {cve_id}") from exc

        scores[cve_id] = {
            "epss_score": epss_score,
            "epss_percentile": percentile,
            "epss_snapshot_date": score_date,
        }

    return scores


def save_epss_snapshot(
    scores: dict[str, dict[str, float | str] | None],
    output_path: str | Path,
    snapshot_date: date | None = None,
) -> Path:
    """Save EPSS scores with the date on which they were captured."""
    if not isinstance(scores, dict):
        raise ValueError("EPSS scores must be a dictionary")

    captured_date = snapshot_date or datetime.now(UTC).date()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    snapshot = {
        "snapshot_date": captured_date.isoformat(),
        "scores": scores,
    }

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    try:
        temporary_path.write_text(
            json.dumps(snapshot, indent=2),
            encoding="utf-8",
        )
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)

    return path


def load_epss_snapshot(input_path: str | Path) -> dict[str, Any]:
    """Load a saved EPSS snapshot without making a network request."""
    path = Path(input_path)

    with path.open("r", encoding="utf-8") as file:
        snapshot = json.load(file)

    if not isinstance(snapshot, dict):
        raise ValueError("EPSS snapshot must be a JSON object")

    if not isinstance(snapshot.get("snapshot_date"), str):
        raise ValueError("EPSS snapshot is missing snapshot_date")

    try:
        date.fromisoformat(snapshot["snapshot_date"])
    except ValueError as exc:
        raise ValueError("EPSS snapshot has an invalid snapshot_date") from exc

    if not isinstance(snapshot.get("scores"), dict):
        raise ValueError("EPSS snapshot is missing its scores")

    return snapshot
