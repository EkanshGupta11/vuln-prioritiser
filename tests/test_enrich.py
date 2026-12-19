from datetime import date
from pathlib import Path

from vpe.enrich.enrich import enrich_findings
from vpe.feeds.epss import save_epss_snapshot
from vpe.feeds.kev import save_kev_snapshot
from vpe.feeds.nvd import save_nvd_snapshot
from vpe.ingest.schemas import Finding


def make_cache(
    tmp_path: Path,
    kev_catalogue: dict | None = None,
    epss_scores: dict | None = None,
    nvd_records: dict | None = None,
):
    class FakeCache:
        kev_path = tmp_path / "kev.json"
        epss_path = tmp_path / "epss.json"
        nvd_path = tmp_path / "nvd.json"

        def __init__(self):
            self.calls = []

        def get_kev_catalogue(self):
            self.calls.append("kev")
            return catalogue

        def get_epss_scores(self, cve_ids):
            self.calls.append(("epss", cve_ids))
            return scores

        def get_nvd_cves(self, cve_ids, api_key=None):
            self.calls.append(("nvd", cve_ids))
            return records

    catalogue = kev_catalogue or {"vulnerabilities": []}
    scores = epss_scores or {}
    records = nvd_records or {}

    cache = FakeCache()

    save_kev_snapshot(
        catalogue,
        cache.kev_path,
        snapshot_date=date(2026, 12, 18),
    )
    save_epss_snapshot(
        scores,
        cache.epss_path,
        snapshot_date=date(2026, 12, 18),
    )
    save_nvd_snapshot(
        records,
        cache.nvd_path,
        snapshot_date=date(2026, 12, 18),
    )

    return cache


def test_enrich_findings_with_all_feed_data(tmp_path):
    cve_id = "CVE-2021-44228"

    cache = make_cache(
        tmp_path,
        kev_catalogue={
            "vulnerabilities": [
                {
                    "cveID": cve_id,
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        },
        epss_scores={
            cve_id: {
                "epss_score": 0.99999,
                "epss_percentile": 1.0,
                "epss_snapshot_date": "2026-12-18",
            }
        },
        nvd_records={
            cve_id: {
                "cvss_score": 10.0,
                "cvss_version": "3.1",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cwe_ids": ["CWE-502"],
                "description": "Test vulnerability",
                "published_date": "2021-12-10",
            }
        },
    )

    findings = [
        Finding(
            finding_id="F-001",
            asset_id="ASSET-001",
            cve_id=cve_id,
        )
    ]

    result = enrich_findings(findings, cache=cache)

    assert len(result) == 1

    vulnerability = result[0].vulnerability

    assert vulnerability.cve_id == cve_id
    assert vulnerability.cvss_score == 10.0
    assert vulnerability.cvss_version == "3.1"
    assert vulnerability.epss_score == 0.99999
    assert vulnerability.epss_percentile == 1.0
    assert vulnerability.is_kev is True
    assert vulnerability.kev_date_added == date(2021, 12, 10)
    assert vulnerability.kev_due_date == date(2021, 12, 24)
    assert vulnerability.kev_ransomware_campaign_use is True
    assert vulnerability.nvd_snapshot_date == date(2026, 12, 18)
    assert vulnerability.epss_snapshot_date == date(2026, 12, 18)
    assert vulnerability.kev_snapshot_date == date(2026, 12, 18)
    assert result[0].data_flags == []


def test_enrich_preserves_missing_feed_data(tmp_path):
    cve_id = "CVE-2023-44487"

    cache = make_cache(tmp_path)

    findings = [
        Finding(
            finding_id="F-002",
            asset_id="ASSET-002",
            cve_id=cve_id,
        )
    ]

    result = enrich_findings(findings, cache=cache)

    vulnerability = result[0].vulnerability

    assert vulnerability.cvss_score is None
    assert vulnerability.epss_score is None
    assert vulnerability.epss_percentile is None
    assert vulnerability.is_kev is False
    assert "nvd_record_missing" in result[0].data_flags
    assert "epss_missing" in result[0].data_flags
    assert vulnerability.nvd_snapshot_date == date(2026, 12, 18)
    assert vulnerability.epss_snapshot_date == date(2026, 12, 18)


def test_enrich_deduplicates_cve_requests(tmp_path):
    cve_id = "CVE-2021-44228"
    cache = make_cache(tmp_path)

    findings = [
        Finding(
            finding_id="F-001",
            asset_id="ASSET-001",
            cve_id=cve_id,
        ),
        Finding(
            finding_id="F-002",
            asset_id="ASSET-002",
            cve_id=cve_id,
        ),
    ]

    result = enrich_findings(findings, cache=cache)

    assert len(result) == 2
    assert [finding.finding_id for finding in result] == ["F-001", "F-002"]
    assert cache.calls == [
        "kev",
        ("epss", [cve_id]),
        ("nvd", [cve_id]),
    ]


def test_enrich_empty_findings_does_not_fetch_feeds(tmp_path):
    cache = make_cache(tmp_path)

    assert enrich_findings([], cache=cache) == []
    assert cache.calls == []
