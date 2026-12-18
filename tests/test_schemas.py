import pytest
from pydantic import ValidationError

from vpe.ingest.schemas import Asset, EnrichedFinding, Finding, Vulnerability


def test_valid_asset():
    asset = Asset(
        asset_id="ASSET001",
        asset_name="Web Server",
        asset_type="IT",
        criticality_score=0.8,
        exposure_score=1.0,
        vendor="Example Vendor",
        product="Web Server",
        product_version="2.4",
        zone="internet_edge",
    )

    assert asset.asset_type == "IT"
    assert asset.product_version == "2.4"


def test_asset_allows_unknown_inventory_values():
    asset = Asset(
        asset_id="ASSET002",
        asset_name="Legacy PLC",
        asset_type="OT",
    )

    assert asset.criticality_score is None
    assert asset.exposure_score is None
    assert asset.patching_feasible is None


def test_asset_rejects_out_of_range_criticality():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="ASSET001",
            asset_name="Web Server",
            asset_type="IT",
            criticality_score=1.1,
        )


def test_asset_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        Asset(
            asset_id="ASSET001",
            asset_name="Web Server",
            asset_type="IT",
            criticality_score=0.8,
            unexpected_field="value",
        )


def test_vulnerability_keeps_missing_feed_values_unknown():
    vulnerability = Vulnerability(cve_id="CVE-2026-1234")

    assert vulnerability.cvss_score is None
    assert vulnerability.epss_score is None
    assert vulnerability.is_kev is None


def test_vulnerability_rejects_invalid_cvss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-1234",
            cvss_score=11,
        )


def test_vulnerability_rejects_invalid_epss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-1234",
            epss_score=1.5,
        )


def test_vulnerability_rejects_invalid_cve_id():
    with pytest.raises(ValidationError):
        Vulnerability(cve_id="not-a-cve")


def test_valid_finding():
    finding = Finding(
        finding_id="F001",
        asset_id="ASSET001",
        cve_id="CVE-2026-1234",
        patching_feasible=False,
    )

    assert finding.patching_feasible is False


def test_enriched_finding_keeps_missing_data_explicit():
    finding = EnrichedFinding(
        finding_id="F001",
        asset_id="ASSET001",
        cve_id="CVE-2026-1234",
        vulnerability=Vulnerability(cve_id="CVE-2026-1234"),
        data_flags=["missing_cvss", "missing_epss"],
    )

    assert finding.vulnerability.cvss_score is None
    assert finding.vulnerability.epss_score is None
    assert finding.vulnerability.is_kev is None
    assert finding.data_flags == ["missing_cvss", "missing_epss"]


def test_enriched_finding_rejects_mismatched_cve():
    with pytest.raises(ValidationError):
        EnrichedFinding(
            finding_id="F001",
            asset_id="ASSET001",
            cve_id="CVE-2026-1234",
            vulnerability=Vulnerability(cve_id="CVE-2026-5678"),
        )
