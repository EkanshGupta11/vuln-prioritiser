from datetime import date
from pathlib import Path

import pytest
import requests

from vpe.feeds.config import load_feed_config
from vpe.feeds.nvd import (
    fetch_nvd_cves,
    load_nvd_snapshot,
    save_nvd_snapshot,
)


def make_nvd_record(
    cve_id="CVE-2021-44228",
    score=10.0,
    version="3.1",
):
    metric_field = {
        "4.0": "cvssMetricV40",
        "3.1": "cvssMetricV31",
        "3.0": "cvssMetricV30",
        "2.0": "cvssMetricV2",
    }[version]

    return {
        "cve": {
            "id": cve_id,
            "published": "2021-12-10T10:15:00.000",
            "descriptions": [{"lang": "en", "value": "Example vulnerability description."}],
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
            "metrics": {
                metric_field: [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": version,
                            "baseScore": score,
                            "vectorString": f"CVSS:{version}/TEST",
                        },
                    }
                ]
            },
        }
    }


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def get(self, url, params, headers, timeout):
        self.requests.append(
            {
                "url": url,
                "params": params,
                "headers": headers,
                "timeout": timeout,
            }
        )
        return self.responses.pop(0)


def test_fetch_nvd_cves():
    session = FakeSession(
        [
            FakeResponse(
                {
                    "vulnerabilities": [
                        make_nvd_record(),
                    ]
                }
            )
        ]
    )

    records = fetch_nvd_cves(
        ["CVE-2021-44228", "CVE-2020-0001"],
        session=session,
    )

    assert records["CVE-2021-44228"] == {
        "cve_id": "CVE-2021-44228",
        "description": "Example vulnerability description.",
        "published_date": date(2021, 12, 10),
        "cwe_ids": ["CWE-502"],
        "cvss_score": 10.0,
        "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/TEST",
    }
    assert records["CVE-2020-0001"] is None
    assert session.requests[0]["url"] == load_feed_config().nvd_url
    assert session.requests[0]["timeout"] == 30


def test_fetch_uses_explicit_url():
    session = FakeSession([FakeResponse({"vulnerabilities": []})])

    fetch_nvd_cves(
        ["CVE-2021-44228"],
        session=session,
        url="https://example.com/custom-nvd",
    )

    assert session.requests[0]["url"] == "https://example.com/custom-nvd"


def test_fetch_rejects_empty_cve_list():
    with pytest.raises(ValueError, match="At least one CVE ID"):
        fetch_nvd_cves([])


def test_fetch_rejects_invalid_cve_id():
    with pytest.raises(ValueError, match="Invalid CVE ID"):
        fetch_nvd_cves(["not-a-cve"])


def test_fetch_rejects_non_object_response():
    session = FakeSession([FakeResponse([])])

    with pytest.raises(ValueError, match="JSON object"):
        fetch_nvd_cves(["CVE-2021-44228"], session=session)


def test_fetch_rejects_missing_vulnerabilities():
    session = FakeSession([FakeResponse({"totalResults": 0})])

    with pytest.raises(ValueError, match="vulnerabilities list"):
        fetch_nvd_cves(["CVE-2021-44228"], session=session)


def test_fetch_rejects_unexpected_cve():
    session = FakeSession([FakeResponse({"vulnerabilities": [make_nvd_record("CVE-2020-0001")]})])

    with pytest.raises(ValueError, match="unexpected CVE ID"):
        fetch_nvd_cves(["CVE-2021-44228"], session=session)


def test_fetch_supports_cvss_versions():
    for version in ("4.0", "3.1", "3.0", "2.0"):
        session = FakeSession(
            [FakeResponse({"vulnerabilities": [make_nvd_record(version=version)]})]
        )

        records = fetch_nvd_cves(
            ["CVE-2021-44228"],
            session=session,
        )

        assert records["CVE-2021-44228"]["cvss_version"] == version


def test_fetch_prefers_primary_metric():
    record = make_nvd_record()
    record["cve"]["metrics"]["cvssMetricV31"].insert(
        0,
        {
            "type": "Secondary",
            "cvssData": {
                "version": "3.1",
                "baseScore": 5.0,
                "vectorString": "SECONDARY",
            },
        },
    )

    session = FakeSession([FakeResponse({"vulnerabilities": [record]})])

    result = fetch_nvd_cves(["CVE-2021-44228"], session=session)

    assert result["CVE-2021-44228"]["cvss_score"] == 10.0


def test_fetch_sends_api_key():
    session = FakeSession([FakeResponse({"vulnerabilities": [make_nvd_record()]})])

    fetch_nvd_cves(
        ["CVE-2021-44228"],
        session=session,
        api_key="test-api-key",
    )

    assert session.requests[0]["headers"] == {"apiKey": "test-api-key"}


def test_fetch_batches_more_than_100_cves():
    cve_ids = [f"CVE-2020-{number:04d}" for number in range(1, 102)]

    session = FakeSession(
        [
            FakeResponse({"vulnerabilities": []}),
            FakeResponse({"vulnerabilities": []}),
        ]
    )

    result = fetch_nvd_cves(cve_ids, session=session)

    assert len(result) == 101
    assert len(session.requests) == 2
    assert len(session.requests[0]["params"]["cveIds"].split(",")) == 100
    assert len(session.requests[1]["params"]["cveIds"].split(",")) == 1


def test_save_and_load_nvd_snapshot(tmp_path: Path):
    records = {
        "CVE-2021-44228": {
            "cve_id": "CVE-2021-44228",
            "published_date": date(2021, 12, 10),
            "cvss_score": 10.0,
        },
        "CVE-2020-0001": None,
    }

    path = tmp_path / "snapshots" / "nvd.json"

    saved_path = save_nvd_snapshot(
        records,
        path,
        snapshot_date=date(2026, 12, 18),
    )

    snapshot = load_nvd_snapshot(saved_path)

    assert snapshot["snapshot_date"] == "2026-12-18"
    assert snapshot["records"]["CVE-2021-44228"]["published_date"] == ("2021-12-10")
    assert snapshot["records"]["CVE-2020-0001"] is None


def test_http_errors_are_propagated():
    class ErrorResponse:
        def raise_for_status(self):
            raise requests.HTTPError("Server error")

    class ErrorSession:
        def get(self, url, params, headers, timeout):
            return ErrorResponse()

    with pytest.raises(requests.HTTPError):
        fetch_nvd_cves(
            ["CVE-2021-44228"],
            session=ErrorSession(),
        )
