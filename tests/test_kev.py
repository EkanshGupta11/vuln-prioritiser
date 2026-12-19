import json
from datetime import date

import pytest
import requests

from vpe.feeds.config import load_feed_config
from vpe.feeds.kev import (
    fetch_kev_catalogue,
    load_kev_snapshot,
    save_kev_snapshot,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.called_with = None

    def get(self, url, timeout):
        self.called_with = (url, timeout)
        return self.response


def sample_catalogue():
    return {
        "catalogVersion": "1.0",
        "dateReleased": "2026-12-18",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-1234",
                "vendorProject": "Example",
                "product": "Example Product",
                "dateAdded": "2026-12-01",
                "dueDate": "2026-12-20",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }


def test_fetch_kev_catalogue():
    session = FakeSession(FakeResponse(sample_catalogue()))

    result = fetch_kev_catalogue(session=session)

    assert result["count"] == 1
    assert result["vulnerabilities"][0]["cveID"] == "CVE-2026-1234"
    assert session.called_with == (load_feed_config().kev_url, 30)


def test_fetch_uses_explicit_url():
    session = FakeSession(FakeResponse(sample_catalogue()))
    custom_url = "https://example.com/custom-kev.json"

    fetch_kev_catalogue(session=session, url=custom_url)

    assert session.called_with == (custom_url, 30)


def test_fetch_rejects_non_object_response():
    session = FakeSession(FakeResponse(["invalid"]))

    with pytest.raises(ValueError, match="JSON object"):
        fetch_kev_catalogue(session=session)


def test_fetch_rejects_missing_vulnerabilities():
    session = FakeSession(FakeResponse({"count": 0}))

    with pytest.raises(ValueError, match="vulnerabilities list"):
        fetch_kev_catalogue(session=session)


def test_fetch_rejects_entry_without_cve_id():
    session = FakeSession(FakeResponse({"vulnerabilities": [{"vendorProject": "Example"}]}))

    with pytest.raises(ValueError, match="cveID"):
        fetch_kev_catalogue(session=session)


def test_save_and_load_kev_snapshot(tmp_path):
    catalogue = sample_catalogue()
    output_path = tmp_path / "kev.json"

    saved_path = save_kev_snapshot(
        catalogue,
        output_path,
        snapshot_date=date(2026, 12, 18),
    )

    assert saved_path == output_path
    assert output_path.exists()

    snapshot = load_kev_snapshot(output_path)

    assert snapshot["snapshot_date"] == "2026-12-18"
    assert snapshot["catalogue"] == catalogue


def test_load_kev_snapshot_does_not_change_saved_data(tmp_path):
    output_path = tmp_path / "kev.json"
    catalogue = sample_catalogue()

    save_kev_snapshot(catalogue, output_path)
    original = json.loads(output_path.read_text(encoding="utf-8"))

    loaded = load_kev_snapshot(output_path)

    assert loaded == original


def test_http_errors_are_propagated():
    class FailedSession:
        def get(self, url, timeout):
            response = requests.Response()
            response.status_code = 503
            raise requests.HTTPError("Service unavailable")

    with pytest.raises(requests.HTTPError):
        fetch_kev_catalogue(session=FailedSession())
