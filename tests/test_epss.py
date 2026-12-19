from datetime import date
from pathlib import Path

import pytest
import requests

from vpe.feeds.config import load_feed_config
from vpe.feeds.epss import (
    fetch_epss_scores,
    load_epss_snapshot,
    save_epss_snapshot,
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
        self.request_args = None

    def get(self, url, params, timeout):
        self.request_args = {
            "url": url,
            "params": params,
            "timeout": timeout,
        }
        return self.response


def test_fetch_epss_scores():
    session = FakeSession(
        FakeResponse(
            {
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2021-44228",
                        "epss": "0.975000000",
                        "percentile": "0.999000000",
                        "date": "2026-12-17",
                    }
                ],
            }
        )
    )

    scores = fetch_epss_scores(
        ["CVE-2021-44228", "CVE-2020-0001"],
        session=session,
    )

    assert scores["CVE-2021-44228"] == {
        "epss_score": 0.975,
        "epss_percentile": 0.999,
        "epss_snapshot_date": "2026-12-17",
    }
    assert scores["CVE-2020-0001"] is None
    assert session.request_args["params"] == {"cve": "CVE-2021-44228,CVE-2020-0001"}
    assert session.request_args["url"] == load_feed_config().epss_url
    assert session.request_args["timeout"] == 30


def test_fetch_uses_explicit_url():
    session = FakeSession(FakeResponse({"status": "OK", "data": []}))

    fetch_epss_scores(
        ["CVE-2021-44228"],
        session=session,
        url="https://example.com/custom-epss",
    )

    assert session.request_args["url"] == "https://example.com/custom-epss"


def test_fetch_rejects_empty_cve_list():
    with pytest.raises(ValueError, match="At least one CVE ID"):
        fetch_epss_scores([])


def test_fetch_rejects_invalid_cve_id():
    with pytest.raises(ValueError, match="Invalid CVE ID"):
        fetch_epss_scores(["not-a-cve"])


def test_fetch_rejects_non_object_response():
    session = FakeSession(FakeResponse([]))

    with pytest.raises(ValueError, match="JSON object"):
        fetch_epss_scores(["CVE-2021-44228"], session=session)


def test_fetch_rejects_unsuccessful_status():
    session = FakeSession(FakeResponse({"status": "ERROR", "data": []}))

    with pytest.raises(ValueError, match="unsuccessful status"):
        fetch_epss_scores(["CVE-2021-44228"], session=session)


def test_fetch_rejects_out_of_range_score():
    session = FakeSession(
        FakeResponse(
            {
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2021-44228",
                        "epss": "1.5",
                        "percentile": "0.9",
                        "date": "2026-12-17",
                    }
                ],
            }
        )
    )

    with pytest.raises(ValueError, match="EPSS score out of range"):
        fetch_epss_scores(["CVE-2021-44228"], session=session)


def test_fetch_rejects_unexpected_cve():
    session = FakeSession(
        FakeResponse(
            {
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2020-0001",
                        "epss": "0.5",
                        "percentile": "0.8",
                        "date": "2026-12-17",
                    }
                ],
            }
        )
    )

    with pytest.raises(ValueError, match="Unexpected or invalid CVE ID"):
        fetch_epss_scores(["CVE-2021-44228"], session=session)


def test_save_and_load_epss_snapshot(tmp_path: Path):
    scores = {
        "CVE-2021-44228": {
            "epss_score": 0.975,
            "epss_percentile": 0.999,
            "epss_snapshot_date": "2026-12-17",
        },
        "CVE-2020-0001": None,
    }

    output_path = tmp_path / "snapshots" / "epss.json"

    saved_path = save_epss_snapshot(
        scores,
        output_path,
        snapshot_date=date(2026, 12, 18),
    )

    snapshot = load_epss_snapshot(saved_path)

    assert snapshot["snapshot_date"] == "2026-12-18"
    assert snapshot["scores"] == scores


def test_load_epss_snapshot_does_not_change_saved_data(tmp_path: Path):
    scores = {
        "CVE-2021-44228": {
            "epss_score": 0.975,
            "epss_percentile": 0.999,
            "epss_snapshot_date": "2026-12-17",
        }
    }

    path = tmp_path / "epss.json"
    save_epss_snapshot(scores, path, date(2026, 12, 18))

    original_content = path.read_text(encoding="utf-8")

    load_epss_snapshot(path)

    assert path.read_text(encoding="utf-8") == original_content


def test_http_errors_are_propagated():
    class ErrorResponse:
        def raise_for_status(self):
            raise requests.HTTPError("Server error")

    class ErrorSession:
        def get(self, url, params, timeout):
            return ErrorResponse()

    with pytest.raises(requests.HTTPError):
        fetch_epss_scores(["CVE-2021-44228"], session=ErrorSession())
