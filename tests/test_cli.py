import csv
from datetime import date

from vpe.enrich import cli
from vpe.ingest.loaders import IngestionError, RowError
from vpe.ingest.schemas import EnrichedFinding, Finding, Vulnerability


def make_enriched_finding() -> EnrichedFinding:
    finding = Finding(
        finding_id="F-001",
        asset_id="ASSET-001",
        cve_id="CVE-2021-44228",
        patching_feasible=True,
    )

    vulnerability = Vulnerability(
        cve_id="CVE-2021-44228",
        cvss_score=10.0,
        cvss_version="3.1",
        epss_score=0.99999,
        epss_percentile=1.0,
        is_kev=True,
        nvd_snapshot_date=date(2026, 12, 18),
        epss_snapshot_date=date(2026, 12, 18),
        kev_snapshot_date=date(2026, 12, 18),
    )

    return EnrichedFinding(
        **finding.model_dump(),
        vulnerability=vulnerability,
        data_flags=[],
    )


def test_export_enriched_findings_writes_all_fields(tmp_path):
    output = tmp_path / "nested" / "enriched.csv"

    cli.export_enriched_findings([make_enriched_finding()], output)

    with output.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["finding_id"] == "F-001"
    assert rows[0]["cve_id"] == "CVE-2021-44228"
    assert rows[0]["cvss_score"] == "10.0"
    assert rows[0]["epss_score"] == "0.99999"
    assert rows[0]["is_kev"] == "True"
    assert rows[0]["nvd_snapshot_date"] == "2026-12-18"
    assert rows[0]["epss_snapshot_date"] == "2026-12-18"
    assert rows[0]["kev_snapshot_date"] == "2026-12-18"
    assert rows[0]["data_flags"] == ""


def test_main_enriches_and_exports_findings(tmp_path, monkeypatch, capsys):
    input_path = tmp_path / "findings.csv"
    output_path = tmp_path / "enriched.csv"

    input_path.write_text(
        "finding_id,asset_id,cve_id\nF-001,ASSET-001,CVE-2021-44228\n",
        encoding="utf-8",
    )

    enriched = [make_enriched_finding()]
    calls = {}

    def fake_enrich(findings, api_key=None):
        calls["findings"] = findings
        calls["api_key"] = api_key
        return enriched

    monkeypatch.setattr(cli, "enrich_findings", fake_enrich)
    monkeypatch.setattr(
        cli,
        "load_findings_csv",
        lambda path: [
            Finding(
                finding_id="F-001",
                asset_id="ASSET-001",
                cve_id="CVE-2021-44228",
            )
        ],
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "vpe.enrich.cli",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ],
    )
    monkeypatch.setenv("NVD_API_KEY", "test-key")

    assert cli.main() == 0
    assert calls["api_key"] == "test-key"
    assert len(calls["findings"]) == 1
    assert output_path.is_file()
    assert "Findings processed: 1" in capsys.readouterr().out


def test_main_rejects_empty_input(tmp_path, monkeypatch, capsys):
    input_path = tmp_path / "empty.csv"
    input_path.write_text(
        "finding_id,asset_id,cve_id\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(cli, "load_findings_csv", lambda path: [])
    monkeypatch.setattr(
        "sys.argv",
        [
            "vpe.enrich.cli",
            "--input",
            str(input_path),
            "--output",
            str(tmp_path / "output.csv"),
        ],
    )

    assert cli.main() == 1
    assert "Input CSV contains no findings" in capsys.readouterr().err


def test_main_reports_invalid_input(tmp_path, monkeypatch, capsys):
    def raise_ingestion_error(path):
        raise IngestionError([RowError(str(path), 2, "cve_id: invalid CVE ID")])

    monkeypatch.setattr(
        cli,
        "load_findings_csv",
        raise_ingestion_error,
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "vpe.enrich.cli",
            "--input",
            str(tmp_path / "invalid.csv"),
            "--output",
            str(tmp_path / "output.csv"),
        ],
    )

    assert cli.main() == 1
    assert "Enrichment failed:" in capsys.readouterr().err
