import json

import pytest

from vpe.ingest.loaders import (
    IngestionError,
    load_assets_csv,
    load_assets_json,
    load_findings_csv,
    load_findings_json,
)


def test_load_assets_csv(tmp_path):
    path = tmp_path / "assets.csv"
    path.write_text(
        "asset_id,asset_name,asset_type,safety_critical\n"
        "A001,Web Server,IT,false\n"
        "A002,PLC,OT,true\n",
        encoding="utf-8",
    )

    assets = load_assets_csv(path)

    assert len(assets) == 2
    assert assets[0].asset_id == "A001"
    assert assets[0].safety_critical is False
    assert assets[1].asset_type == "OT"
    assert assets[1].safety_critical is True


def test_load_assets_json(tmp_path):
    path = tmp_path / "assets.json"
    path.write_text(
        json.dumps(
            [
                {
                    "asset_id": "A001",
                    "asset_name": "Web Server",
                    "asset_type": "IT",
                }
            ]
        ),
        encoding="utf-8",
    )

    assets = load_assets_json(path)

    assert len(assets) == 1
    assert assets[0].asset_id == "A001"


def test_load_findings_csv(tmp_path):
    path = tmp_path / "findings.csv"
    path.write_text(
        "finding_id,asset_id,cve_id,patching_feasible\nF001,A001,CVE-2021-44228,true\n",
        encoding="utf-8",
    )

    findings = load_findings_csv(path)

    assert len(findings) == 1
    assert findings[0].finding_id == "F001"
    assert findings[0].patching_feasible is True


def test_load_findings_json(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text(
        json.dumps(
            [
                {
                    "finding_id": "F001",
                    "asset_id": "A001",
                    "cve_id": "CVE-2021-44228",
                }
            ]
        ),
        encoding="utf-8",
    )

    findings = load_findings_json(path)

    assert len(findings) == 1
    assert findings[0].cve_id == "CVE-2021-44228"


def test_invalid_asset_reports_row_and_field(tmp_path):
    path = tmp_path / "assets.csv"
    path.write_text(
        "asset_id,asset_name,asset_type\nA001,Web Server,INVALID\n",
        encoding="utf-8",
    )

    with pytest.raises(IngestionError) as exc_info:
        load_assets_csv(path)

    error = str(exc_info.value)
    assert "row 2" in error
    assert "asset_type" in error


def test_invalid_finding_reports_row_and_field(tmp_path):
    path = tmp_path / "findings.csv"
    path.write_text(
        "finding_id,asset_id,cve_id\nF001,A001,INVALID-CVE\n",
        encoding="utf-8",
    )

    with pytest.raises(IngestionError) as exc_info:
        load_findings_csv(path)

    error = str(exc_info.value)
    assert "row 2" in error
    assert "cve_id" in error


def test_json_root_must_be_array(tmp_path):
    path = tmp_path / "assets.json"
    path.write_text(
        json.dumps({"asset_id": "A001"}),
        encoding="utf-8",
    )

    with pytest.raises(IngestionError, match="root must be an array"):
        load_assets_json(path)


def test_unknown_fields_are_rejected(tmp_path):
    path = tmp_path / "assets.json"
    path.write_text(
        json.dumps(
            [
                {
                    "asset_id": "A001",
                    "asset_name": "Server",
                    "asset_type": "IT",
                    "unknown_field": "unexpected",
                }
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(IngestionError, match="unknown_field"):
        load_assets_json(path)


def test_invalid_rows_are_not_silently_skipped(tmp_path):
    path = tmp_path / "findings.csv"
    path.write_text(
        "finding_id,asset_id,cve_id\nF001,A001,CVE-2021-44228\nF002,A002,INVALID\n",
        encoding="utf-8",
    )

    with pytest.raises(IngestionError, match="row 3"):
        load_findings_csv(path)


def test_csv_extra_columns_are_rejected(tmp_path):
    path = tmp_path / "assets.csv"
    path.write_text(
        "asset_id,asset_name,asset_type\nA001,Server,IT,unexpected\n",
        encoding="utf-8",
    )

    with pytest.raises(IngestionError, match="extra columns"):
        load_assets_csv(path)
