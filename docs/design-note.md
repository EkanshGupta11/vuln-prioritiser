# Design Note: Risk-Based Vulnerability Prioritisation Engine for CII

**Status:** Draft for mentor review  
**Project:** Risk-Based Vulnerability Prioritisation Engine for Critical Information Infrastructure  
**Coverage:** IT and OT environments

## 1. Objective and scope

The project aims to help Critical Information Infrastructure (CII) asset owners prioritise vulnerabilities by producing a ranked remediation list. The system is intended to help determine which vulnerabilities require attention first, how urgently they should be addressed, and when operational constraints make compensating controls more appropriate than immediate patching.

The engine uses publicly available vulnerability intelligence and synthetic asset and finding inventories for development and validation.

The project considers the following inputs:

- CVSS severity from NVD.
- EPSS exploitation probability.
- CISA Known Exploited Vulnerabilities (KEV) catalogue membership.
- Asset criticality.
- Network exposure.
- IT or OT asset context and patching feasibility.

The project is a decision-support and prioritisation system. It does not perform vulnerability scanning or automatically patch systems.

## 2. Architecture

The system is organised into separate components:

1. **Feed connectors:** Retrieve vulnerability information from NVD, FIRST EPSS and the CISA KEV catalogue.
2. **Feed cache:** Store dated local snapshots, reuse fresh data and refresh expired or incomplete data.
3. **Ingestion and validation:** Load asset inventories and vulnerability findings from CSV or JSON and validate records against the defined schemas.
4. **Enrichment:** Join findings with NVD, EPSS and KEV information, preserving missing values explicitly.
5. **Scoring and prioritisation:** Consume enriched findings and asset context to calculate risk and produce remediation priorities. This component is developed separately.
6. **Validation and reporting:** Evaluate prioritisation against synthetic ground truth and present results through reports and other project outputs.

The architecture separates external data retrieval, input validation, enrichment, prioritisation and evaluation so that each component can be tested independently.

## 3. Data flow

The planned data flow is:

1. Load asset and finding records from CSV or JSON.
2. Validate each record against the ingestion schemas.
3. Extract unique CVE IDs from the findings.
4. Retrieve the corresponding NVD, EPSS and KEV information.
5. Reuse valid cached snapshots where possible and refresh data when snapshots expire or do not cover the requested CVEs.
6. Enrich each finding with the available vulnerability information and snapshot dates.
7. Pass enriched findings and asset context to the prioritisation component.
8. Evaluate the resulting priorities against the synthetic ground-truth dataset and generate project outputs.

Missing upstream information is represented as missing. It is not silently replaced with a score of zero.

## 4. Data schemas

The ingestion layer uses Pydantic models to validate structured input.

### Asset

The asset schema represents IT and OT infrastructure. It captures asset identification and classification, criticality, exposure and relevant operational or patching context.

### Finding

A finding links a vulnerability to an asset. Its core fields are:

- `finding_id`
- `asset_id`
- `cve_id`
- `patching_feasible` (optional)

### Vulnerability

The vulnerability schema represents information associated with a CVE, including:

- CVSS score, version and vector.
- CWE identifiers.
- Description and publication date.
- EPSS score and percentile.
- KEV membership, date added, due date and ransomware campaign information.
- NVD, EPSS and KEV snapshot dates.

### Enriched finding

An enriched finding combines the original finding with its vulnerability information and data-quality flags. These flags identify missing NVD records, missing CVSS information and missing EPSS information.

Unknown or unavailable values remain explicitly unknown.

## 5. Feed integration and caching

The project uses the following public sources:

| Source | Information |
|---|---|
| NVD CVE API 2.0 | CVE descriptions, CVSS metrics, CWE identifiers and publication dates |
| FIRST EPSS API | EPSS scores, percentiles and score dates |
| CISA KEV catalogue | Known-exploited CVEs and associated catalogue metadata |

Feed URLs and refresh intervals are maintained in `config/feeds.yaml`.

The cache stores local snapshots for offline reuse. A snapshot is reused while it is fresh and contains the requested data. Expired or incomplete snapshots trigger a refresh. If a live refresh fails, a previously valid snapshot may be used with a warning; if no suitable snapshot exists, the failure is surfaced.

Snapshot dates are retained in enriched vulnerability records so that the source-data version used for a result can be identified.

## 6. IT and OT considerations

The project covers both IT and OT assets.

IT environments generally allow remediation to be planned around vulnerability severity, exploitation likelihood and exposure.

OT environments may have additional operational and safety constraints. Patch feasibility and the asset's operational context therefore need to be considered when deciding the appropriate remediation path.

The prioritisation system is intended to support remediation decisions. It does not assume that every vulnerability can be patched immediately, and it does not automatically modify assets.

## 7. Prioritisation model and component boundaries

The prioritisation component consumes vulnerability intelligence and asset context to calculate risk and rank findings.

The scoring implementation, its configurable parameters and the compensating-control recommendation component are maintained as separate project responsibilities. The feed and enrichment components provide validated input data; they do not independently implement the final risk formula or control recommendations.

This separation allows the data-enrichment pipeline to be verified independently from the scoring and recommendation logic.

## 8. Synthetic data and validation plan

Development and evaluation use synthetic IT and OT inventories rather than confidential organisational data.

The planned synthetic dataset includes:

- At least 1,000 assets.
- At least 20,000 vulnerability findings.
- IT and OT environment templates, including a power utility and a bank or telecom environment.
- Reproducible generation using a defined seed.
- Eight planted scenarios.
- A ground-truth dataset for evaluating prioritisation results.

Validation will include schema and loader tests, feed connector tests, cache and enrichment tests, and evaluation of prioritisation results against the synthetic ground truth.

Evaluation metrics and reporting will follow the project specification.

## 9. Initial implementation and test plan

The implementation is divided into independently testable stages:

1. Validate asset, finding and vulnerability schemas.
2. Test CSV and JSON ingestion, including invalid records and row-level error reporting.
3. Test NVD, EPSS and KEV connectors and snapshot handling.
4. Test cache freshness, automatic refresh and offline fallback.
5. Test enrichment with available and missing feed information.
6. Run an end-to-end enrichment workflow using a CSV containing 50 CVE findings.
7. Generate the synthetic dataset and ground truth.
8. Validate prioritisation results and prepare the required reports and outputs.

Unit tests may isolate external services using controlled test fixtures. Separate live integration checks verify connectivity to the actual public feeds.

## 10. Data and security policy

Only public vulnerability intelligence and synthetic development inventories are intended for repository use.

Confidential asset inventories, private vulnerability scans, credentials, API keys and other sensitive organisational information must not be committed to the repository.

API keys, where required, are supplied through environment variables rather than hardcoded in source files.

---

**Review status:** This document is a design draft and requires mentor review and approval.
