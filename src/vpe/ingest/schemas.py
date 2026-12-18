
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1)
    asset_name: str = Field(min_length=1)
    asset_type: Literal["IT", "OT"]

    # Normalised asset criticality and network exposure (0–1)
    criticality_score: float = Field(ge=0, le=1)
    exposure_score: float = Field(ge=0, le=1)

    safety_critical: bool = False


class Vulnerability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(min_length=1)
    cvss_score: float = Field(ge=0, le=10)
    epss_score: float = Field(ge=0, le=1)
    is_kev: bool = False


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    cve_id: str = Field(min_length=1)

    # Whether immediate patching is operationally feasible
    patching_feasible: bool = True
