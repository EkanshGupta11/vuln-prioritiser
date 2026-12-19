import json
import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import requests

from vpe.feeds.config import load_feed_config

DEFAULT_TIMEOUT = 30
MAX_CVES_PER_REQUEST = 100
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

CVSS_METRIC_FIELDS = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


def _extract_cvss(metrics: dict[str, Any]) -> dict[str, Any]:
    """Extract the highest available CVSS version, preferring primary metrics."""
    for field, version in CVSS_METRIC_FIELDS:
        entries = metrics.get(field)

        if not isinstance(entries, list) or not entries:
            continue

        valid_entries = [
            entry
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("cvssData"), dict)
        ]

        if not valid_entries:
            continue

        primary_entries = [entry for entry in valid_entries if entry.get("type") == "Primary"]
        selected = (primary_entries or valid_entries)[0]
        cvss_data = selected["cvssData"]

        score = cvss_data.get("baseScore")
        vector = cvss_data.get("vectorString")

        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
            continue

        return {
            "cvss_score": float(score),
            "cvss_version": version,
            "cvss_vector": vector if isinstance(vector, str) else None,
        }

    return {
        "cvss_score": None,
        "cvss_version": None,
        "cvss_vector": None,
    }


def _extract_cwe_ids(weaknesses: Any) -> list[str]:
    """Extract unique CWE identifiers from NVD weakness data."""
    cwe_ids = []

    if not isinstance(weaknesses, list):
        return cwe_ids

    for weakness in weaknesses:
        if not isinstance(weakness, dict):
            continue

        descriptions = weakness.get("description", [])

        if not isinstance(descriptions, list):
            continue

        for description in descriptions:
            if not isinstance(description, dict):
                continue

            value = description.get("value")

            if isinstance(value, str) and re.fullmatch(r"CWE-\d+", value):
                if value not in cwe_ids:
                    cwe_ids.append(value)

    return cwe_ids


def _extract_description(descriptions: Any) -> str | None:
    """Return the English CVE description when available."""
    if not isinstance(descriptions, list):
        return None

    for description in descriptions:
        if (
            isinstance(description, dict)
            and description.get("lang") == "en"
            and isinstance(description.get("value"), str)
        ):
            return description["value"]

    return None


def _parse_cve_record(record: dict[str, Any]) -> dict[str, Any]:
    """Convert one NVD CVE record into the project's vulnerability fields."""
    cve = record.get("cve")

    if not isinstance(cve, dict):
        raise ValueError("NVD vulnerability entry is missing its CVE object")

    cve_id = cve.get("id")

    if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError("NVD record contains an invalid CVE ID")

    published = cve.get("published")
    published_date = None

    if isinstance(published, str):
        try:
            published_date = date.fromisoformat(published[:10])
        except ValueError:
            published_date = None

    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        metrics = {}

    result = {
        "cve_id": cve_id,
        "description": _extract_description(cve.get("descriptions")),
        "published_date": published_date,
        "cwe_ids": _extract_cwe_ids(cve.get("weaknesses")),
    }
    result.update(_extract_cvss(metrics))

    return result


def fetch_nvd_cves(
    cve_ids: list[str],
    session: requests.Session | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    api_key: str | None = None,
    url: str | None = None,
) -> dict[str, dict[str, Any] | None]:
    """Fetch and parse NVD CVE records for the supplied CVE IDs."""
    if not cve_ids:
        raise ValueError("At least one CVE ID must be provided")

    normalized_ids = list(dict.fromkeys(cve_ids))

    for cve_id in normalized_ids:
        if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
            raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    client = session or requests
    headers = {"apiKey": api_key} if api_key else {}

    results: dict[str, dict[str, Any] | None] = {cve_id: None for cve_id in normalized_ids}

    for start in range(0, len(normalized_ids), MAX_CVES_PER_REQUEST):
        batch = normalized_ids[start : start + MAX_CVES_PER_REQUEST]

        feed_url = url or load_feed_config().nvd_url

        response = client.get(
            feed_url,
            params={"cveIds": ",".join(batch)},
            headers=headers,
            timeout=timeout,
        )
        response.raise_for_status()

        try:
            payload = response.json()
        except ValueError as exc:
            raise ValueError("NVD response is not valid JSON") from exc

        if not isinstance(payload, dict):
            raise ValueError("NVD response must be a JSON object")

        vulnerabilities = payload.get("vulnerabilities")

        if not isinstance(vulnerabilities, list):
            raise ValueError("NVD response has no valid vulnerabilities list")

        for index, entry in enumerate(vulnerabilities):
            if not isinstance(entry, dict):
                raise ValueError(f"Invalid NVD vulnerability entry at index {index}")

            parsed = _parse_cve_record(entry)
            cve_id = parsed["cve_id"]

            if cve_id not in batch:
                raise ValueError(f"NVD returned an unexpected CVE ID: {cve_id}")

            if results[cve_id] is not None:
                raise ValueError(f"NVD returned a duplicate record for {cve_id}")

            results[cve_id] = parsed

    return results


def save_nvd_snapshot(
    records: dict[str, dict[str, Any] | None],
    output_path: str | Path,
    snapshot_date: date | None = None,
) -> Path:
    """Save parsed NVD records with the date on which they were captured."""
    if not isinstance(records, dict):
        raise ValueError("NVD records must be a dictionary")

    captured_date = snapshot_date or datetime.now(UTC).date()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    snapshot = {
        "snapshot_date": captured_date.isoformat(),
        "records": records,
    }

    temporary_path = path.with_suffix(path.suffix + ".tmp")

    try:
        temporary_path.write_text(
            json.dumps(snapshot, indent=2, default=str),
            encoding="utf-8",
        )
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)

    return path


def load_nvd_snapshot(input_path: str | Path) -> dict[str, Any]:
    """Load a saved NVD snapshot without making a network request."""
    path = Path(input_path)

    with path.open("r", encoding="utf-8") as file:
        snapshot = json.load(file)

    if not isinstance(snapshot, dict):
        raise ValueError("NVD snapshot must be a JSON object")

    if not isinstance(snapshot.get("snapshot_date"), str):
        raise ValueError("NVD snapshot is missing snapshot_date")

    try:
        date.fromisoformat(snapshot["snapshot_date"])
    except ValueError as exc:
        raise ValueError("NVD snapshot has an invalid snapshot_date") from exc

    if not isinstance(snapshot.get("records"), dict):
        raise ValueError("NVD snapshot is missing its records")

    return snapshot
