import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import requests

from vpe.feeds.config import load_feed_config

DEFAULT_TIMEOUT = 30


def fetch_kev_catalogue(
    session: requests.Session | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    url: str | None = None,
) -> dict[str, Any]:
    """Fetch and validate the CISA KEV catalogue."""
    client = session or requests
    feed_url = url or load_feed_config().kev_url

    response = client.get(feed_url, timeout=timeout)
    response.raise_for_status()

    try:
        catalogue = response.json()
    except ValueError as exc:
        raise ValueError("CISA KEV response is not valid JSON") from exc

    if not isinstance(catalogue, dict):
        raise ValueError("CISA KEV response must be a JSON object")

    vulnerabilities = catalogue.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError("CISA KEV catalogue has no valid vulnerabilities list")

    for index, vulnerability in enumerate(vulnerabilities):
        if not isinstance(vulnerability, dict):
            raise ValueError(f"Invalid KEV entry at index {index}")

        cve_id = vulnerability.get("cveID")

        if not isinstance(cve_id, str) or not cve_id.strip():
            raise ValueError(f"Missing cveID in KEV entry at index {index}")

    return catalogue


def save_kev_snapshot(
    catalogue: dict[str, Any],
    output_path: str | Path,
    snapshot_date: date | None = None,
) -> Path:
    """Save the raw catalogue with the date on which it was captured."""
    if not isinstance(catalogue, dict):
        raise ValueError("Catalogue must be a dictionary")

    if not isinstance(catalogue.get("vulnerabilities"), list):
        raise ValueError("Catalogue must contain a vulnerabilities list")

    captured_date = snapshot_date or datetime.now(UTC).date()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    snapshot = {
        "snapshot_date": captured_date.isoformat(),
        "catalogue": catalogue,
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


def load_kev_snapshot(input_path: str | Path) -> dict[str, Any]:
    """Load a previously saved KEV snapshot without making a network request."""
    path = Path(input_path)

    with path.open("r", encoding="utf-8") as file:
        snapshot = json.load(file)

    if not isinstance(snapshot, dict):
        raise ValueError("KEV snapshot must be a JSON object")

    if not isinstance(snapshot.get("snapshot_date"), str):
        raise ValueError("KEV snapshot is missing snapshot_date")

    if not isinstance(snapshot.get("catalogue"), dict):
        raise ValueError("KEV snapshot is missing its catalogue")

    return snapshot
