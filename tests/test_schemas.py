
import pytest
from pydantic import ValidationError

from vpe.ingest.schemas import Asset, Finding, Vulnerability


def test_valid_asset():
    asset = Asset(
        asset_id="ASSET001",
        asset_name="Web Server",
        asset_type="IT",
        criticality_score=0.8,
        exposure_score=1.0,
    )

    assert asset.asset_type == "IT"


def test_invalid_cvss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-0001",
            cvss_score=11,
            epss_score=0.5,
        )


def test_invalid_epss_score():
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2026-0001",
            cvss_score=8.5,
            epss_score=1.5,
        )


def test_valid_finding():
    finding = Finding(
        finding_id="F001",
        asset_id="ASSET001",
        cve_id="CVE-2026-0001",
        patching_feasible=False,
    )

    assert finding.patching_feasible is False
