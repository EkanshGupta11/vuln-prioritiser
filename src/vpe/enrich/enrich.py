from datetime import date
from typing import Any, Iterable

from vpe.feeds.cache import FeedCache
from vpe.feeds.epss import load_epss_snapshot
from vpe.feeds.kev import load_kev_snapshot
from vpe.feeds.nvd import load_nvd_snapshot
from vpe.ingest.schemas import EnrichedFinding, Finding, Vulnerability


def _parse_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, date):
        return value
    return date.fromisoformat(value)


def _parse_ransomware_use(value: str | None) -> bool | None:
    if value == "Known":
        return True
    if value == "No":
        return False
    return None


def enrich_findings(
    findings: Iterable[Finding],
    cache: FeedCache | None = None,
    api_key: str | None = None,
) -> list[EnrichedFinding]:
    """Enrich findings with NVD, EPSS and CISA KEV data."""
    finding_list = list(findings)

    if not finding_list:
        return []

    if not all(isinstance(finding, Finding) for finding in finding_list):
        raise TypeError("All records must be Finding instances")

    feed_cache = cache if cache is not None else FeedCache()
    cve_ids = list(dict.fromkeys(finding.cve_id for finding in finding_list))

    kev_catalogue = feed_cache.get_kev_catalogue()
    epss_scores = feed_cache.get_epss_scores(cve_ids)
    nvd_records = feed_cache.get_nvd_cves(cve_ids, api_key=api_key)

    kev_snapshot = load_kev_snapshot(feed_cache.kev_path)
    epss_snapshot = load_epss_snapshot(feed_cache.epss_path)
    nvd_snapshot = load_nvd_snapshot(feed_cache.nvd_path)

    kev_snapshot_date = _parse_date(kev_snapshot["snapshot_date"])
    epss_snapshot_date = _parse_date(epss_snapshot["snapshot_date"])
    nvd_snapshot_date = _parse_date(nvd_snapshot["snapshot_date"])

    kev_entries = {
        entry["cveID"]: entry
        for entry in kev_catalogue["vulnerabilities"]
        if isinstance(entry, dict) and isinstance(entry.get("cveID"), str)
    }

    enriched_findings = []

    for finding in finding_list:
        cve_id = finding.cve_id
        nvd_record = nvd_records.get(cve_id)
        epss_record = epss_scores.get(cve_id)
        kev_record = kev_entries.get(cve_id)

        data_flags = []

        if nvd_record is None:
            data_flags.append("nvd_record_missing")
        elif nvd_record.get("cvss_score") is None:
            data_flags.append("cvss_missing")

        if epss_record is None or epss_record.get("epss_score") is None:
            data_flags.append("epss_missing")

        vulnerability = Vulnerability(
            cve_id=cve_id,
            cvss_score=nvd_record.get("cvss_score") if nvd_record else None,
            cvss_version=nvd_record.get("cvss_version") if nvd_record else None,
            cvss_vector=nvd_record.get("cvss_vector") if nvd_record else None,
            cwe_ids=nvd_record.get("cwe_ids", []) if nvd_record else [],
            description=nvd_record.get("description") if nvd_record else None,
            published_date=_parse_date(nvd_record.get("published_date") if nvd_record else None),
            epss_score=epss_record.get("epss_score") if epss_record else None,
            epss_percentile=(epss_record.get("epss_percentile") if epss_record else None),
            is_kev=kev_record is not None,
            kev_date_added=(_parse_date(kev_record.get("dateAdded")) if kev_record else None),
            kev_due_date=(_parse_date(kev_record.get("dueDate")) if kev_record else None),
            kev_ransomware_campaign_use=(
                _parse_ransomware_use(kev_record.get("knownRansomwareCampaignUse"))
                if kev_record
                else None
            ),
            nvd_snapshot_date=nvd_snapshot_date,
            epss_snapshot_date=(
                _parse_date(epss_record.get("epss_snapshot_date"))
                if epss_record
                else epss_snapshot_date
            ),
            kev_snapshot_date=kev_snapshot_date,
        )

        enriched_findings.append(
            EnrichedFinding(
                **finding.model_dump(),
                vulnerability=vulnerability,
                data_flags=data_flags,
            )
        )

    return enriched_findings
