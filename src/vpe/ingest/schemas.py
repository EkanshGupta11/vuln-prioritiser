from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Asset(StrictModel):
    asset_id: str = Field(min_length=1)
    asset_name: str = Field(min_length=1)
    asset_type: Literal["IT", "OT"]

    vendor: str | None = None
    product: str | None = None
    product_version: str | None = None
    operating_system: str | None = None
    zone: str | None = None

    criticality_score: float | None = Field(default=None, ge=0, le=1)
    exposure_score: float | None = Field(default=None, ge=0, le=1)
    criticality_level: int | None = Field(default=None, ge=1, le=5)

    safety_critical: bool = False
    internet_exposed: bool | None = None
    reachable_from_corporate_it: bool | None = None
    remote_access_enabled: bool | None = None

    patching_feasible: bool | None = None
    maintenance_window: str | None = None


class Vulnerability(StrictModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")

    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_version: Literal["2.0", "3.0", "3.1", "4.0"] | None = None
    cvss_vector: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    description: str | None = None
    published_date: date | None = None

    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)

    is_kev: bool | None = None
    kev_date_added: date | None = None
    kev_due_date: date | None = None
    kev_ransomware_campaign_use: bool | None = None

    nvd_snapshot_date: date | None = None
    epss_snapshot_date: date | None = None
    kev_snapshot_date: date | None = None


class Finding(StrictModel):
    finding_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    patching_feasible: bool | None = None


class EnrichedFinding(Finding):
    vulnerability: Vulnerability
    data_flags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_vulnerability_reference(self):
        if self.cve_id != self.vulnerability.cve_id:
            raise ValueError("finding cve_id must match the enriched vulnerability cve_id")
        return self
