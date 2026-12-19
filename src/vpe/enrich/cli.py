import argparse
import csv
import os
import sys
from pathlib import Path

import requests

from vpe.enrich.enrich import enrich_findings
from vpe.ingest.loaders import IngestionError, load_findings_csv
from vpe.ingest.schemas import EnrichedFinding

OUTPUT_FIELDS = [
    "finding_id",
    "asset_id",
    "cve_id",
    "patching_feasible",
    "cvss_score",
    "cvss_version",
    "cvss_vector",
    "cwe_ids",
    "published_date",
    "epss_score",
    "epss_percentile",
    "is_kev",
    "kev_date_added",
    "kev_due_date",
    "kev_ransomware_campaign_use",
    "nvd_snapshot_date",
    "epss_snapshot_date",
    "kev_snapshot_date",
    "data_flags",
]


def _format_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ";".join(str(item) for item in value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def export_enriched_findings(
    findings: list[EnrichedFinding],
    output_path: str | Path,
) -> None:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    temporary = output.with_name(f"{output.name}.tmp")

    try:
        with temporary.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=OUTPUT_FIELDS)
            writer.writeheader()

            for finding in findings:
                vulnerability = finding.vulnerability
                row = {
                    "finding_id": finding.finding_id,
                    "asset_id": finding.asset_id,
                    "cve_id": finding.cve_id,
                    "patching_feasible": finding.patching_feasible,
                    **vulnerability.model_dump(),
                    "data_flags": finding.data_flags,
                }

                writer.writerow({field: _format_value(row.get(field)) for field in OUTPUT_FIELDS})

        temporary.replace(output)
    finally:
        if temporary.exists():
            temporary.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enrich findings with NVD, EPSS and CISA KEV data."
    )
    parser.add_argument("--input", required=True, help="Input findings CSV")
    parser.add_argument("--output", required=True, help="Output enriched CSV")
    args = parser.parse_args()

    try:
        findings = load_findings_csv(args.input)

        if not findings:
            raise ValueError("Input CSV contains no findings")

        enriched = enrich_findings(
            findings,
            api_key=os.getenv("NVD_API_KEY"),
        )

        export_enriched_findings(enriched, args.output)

    except (IngestionError, OSError, ValueError, requests.RequestException) as exc:
        print(f"Enrichment failed: {exc}", file=sys.stderr)
        return 1

    print(f"Findings processed: {len(enriched)}")
    print(f"Output: {Path(args.output)}")
    print("Enrichment completed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
