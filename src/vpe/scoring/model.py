"""Composite Risk Priority Score and ranking pipeline (spec 9.5, FR-3.x)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from vpe.scoring.components import (
    criticality,
    exposure,
    likelihood,
    load_scoring_config,
    severity,
)
from vpe.scoring.overrides import apply_overrides
from vpe.scoring.tiers import tier_action, tier_from_score, tier_label


def score_one(
    finding: dict[str, Any],
    asset: dict[str, Any],
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score a single asset-CVE finding. Returns score, tier, explanation, flags."""
    if cfg is None:
        cfg = load_scoring_config()
    weights = cfg.get("weights") or {
        "severity": 0.20,
        "likelihood": 0.35,
        "criticality": 0.25,
        "exposure": 0.20,
    }
    wS = float(weights.get("severity", 0.20))
    wL = float(weights.get("likelihood", 0.35))
    wC = float(weights.get("criticality", 0.25))
    wE = float(weights.get("exposure", 0.20))

    cvss = finding.get("cvss_score")
    S, s_meta = severity(cvss if cvss is not None else finding.get("cvss"))
    L, l_meta = likelihood(
        epss_score=finding.get("epss_score"),
        kev=bool(finding.get("kev")),
        ransomware=bool(finding.get("ransomware") or finding.get("known_ransomware")),
        cvss_score=cvss,
        epss_percentile=finding.get("epss_percentile"),
        cfg=cfg,
    )
    crit_level = asset.get("criticality")
    if crit_level is None:
        crit_level = asset.get("criticality_level")
    safety = bool(asset.get("safety_impact") or asset.get("safety_critical"))
    C, c_meta = criticality(crit_level, safety_impact=safety, cfg=cfg)

    zone = asset.get("network_zone") or asset.get("zone")
    E, e_meta = exposure(
        network_zone=zone,
        internet_exposed=asset.get("internet_exposed"),
        reachable_from_corporate_it=asset.get("reachable_from_corporate_it"),
        remote_access_enabled=asset.get("remote_access_enabled"),
        attack_vector=finding.get("attack_vector") or finding.get("cvss_attack_vector"),
        cfg=cfg,
    )

    mode = (cfg.get("formula_mode") or "additive").lower()
    if mode == "multiplicative":
        product = S * L * C * E
        score = float(cfg.get("multiplicative_scale", 100.0)) * product
    else:
        score = 100.0 * (wS * S + wL * L + wC * C + wE * E)

    score = max(0.0, min(100.0, round(score, 4)))
    base_tier = tier_from_score(score, cfg)
    tier, fired = apply_overrides(base_tier, finding, asset)

    flags: list[str] = []
    for meta in (s_meta, l_meta, c_meta, e_meta):
        flags.extend(meta.get("flags") or [])

    explanation = {
        "formula_mode": mode,
        "components": {
            "severity": {
                "value": S,
                "weight": wS,
                "contribution": round(wS * S * 100, 4) if mode == "additive" else S,
                **{k: v for k, v in s_meta.items() if k != "value"},
            },
            "likelihood": {
                "value": L,
                "weight": wL,
                "contribution": round(wL * L * 100, 4) if mode == "additive" else L,
                **{k: v for k, v in l_meta.items() if k != "value"},
            },
            "criticality": {
                "value": C,
                "weight": wC,
                "contribution": round(wC * C * 100, 4) if mode == "additive" else C,
                **{k: v for k, v in c_meta.items() if k != "value"},
            },
            "exposure": {
                "value": E,
                "weight": wE,
                "contribution": round(wE * E * 100, 4) if mode == "additive" else E,
                **{k: v for k, v in e_meta.items() if k != "value"},
            },
        },
        "base_score": score,
        "base_tier": base_tier,
        "fired_overrides": fired,
        "final_tier": tier,
        "tier_label": tier_label(tier, cfg),
        "target_action": tier_action(tier, cfg),
        "flags": sorted(set(flags)),
    }

    return {
        "score": score,
        "tier": tier,
        "tier_label": explanation["tier_label"],
        "target_action": explanation["target_action"],
        "explanation": explanation,
        "S": S,
        "L": L,
        "C": C,
        "E": E,
        "flags": explanation["flags"],
        "fired_overrides": fired,
    }


def _parse_existing_controls(val: Any) -> list[str]:
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return []
    if isinstance(val, list):
        return [str(x) for x in val]
    s = str(val).strip()
    if not s:
        return []
    if s.startswith("["):
        try:
            import ast

            parsed = ast.literal_eval(s)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except Exception:
            pass
    return [x.strip() for x in s.split(";") if x.strip()]


def score_dataframe(
    findings: pd.DataFrame,
    assets: pd.DataFrame,
    cfg: dict[str, Any] | None = None,
) -> pd.DataFrame:
    """Vector-friendly loop scoring joined findings+assets. Deterministic ranking."""
    if cfg is None:
        cfg = load_scoring_config()

    # Build a normal dictionary once instead of performing a Pandas
    # index lookup for every finding. Keep the first row for duplicate IDs.
    asset_lookup: dict[Any, dict[str, Any]] = {}
    for asset_row in assets.to_dict(orient="records"):
        asset_lookup.setdefault(asset_row.get("asset_id"), asset_row)

    rows: list[dict[str, Any]] = []

    for f in findings.to_dict(orient="records"):
        aid = f.get("asset_id")
        asset = asset_lookup.get(aid)
        if asset is None:
            continue
        result = score_one(f, asset, cfg)
        rows.append(
            {
                "finding_id": f.get("finding_id"),
                "asset_id": aid,
                "cve_id": f.get("cve_id"),
                "asset_class": asset.get("asset_class"),
                "asset_type": asset.get("asset_type"),
                "asset_name": asset.get("asset_name"),
                "network_zone": asset.get("network_zone") or asset.get("zone"),
                "criticality": asset.get("criticality") or asset.get("criticality_level"),
                "safety_impact": bool(asset.get("safety_impact") or asset.get("safety_critical")),
                "internet_exposed": asset.get("internet_exposed"),
                "patchable": asset.get("patchable"),
                "patching_feasible": asset.get("patching_feasible"),
                "existing_controls": _parse_existing_controls(asset.get("existing_controls")),
                "owner": asset.get("owner"),
                "sector": asset.get("sector"),
                "site_id": asset.get("site_id"),
                "cvss_score": f.get("cvss_score"),
                "epss_score": f.get("epss_score"),
                "epss_percentile": f.get("epss_percentile"),
                "kev": bool(f.get("kev")),
                "status": f.get("status"),
                "score": result["score"],
                "tier": result["tier"],
                "tier_label": result["tier_label"],
                "target_action": result["target_action"],
                "S": result["S"],
                "L": result["L"],
                "C": result["C"],
                "E": result["E"],
                "fired_overrides": result["fired_overrides"],
                "flags": result["flags"],
                "explanation": result["explanation"],
            }
        )

    out = pd.DataFrame(rows)
    if out.empty:
        return out

    # Deterministic ranking: score desc, then KEV, EPSS, criticality, CVE ID
    out["_kev_sort"] = out["kev"].astype(int)
    out["_crit_sort"] = pd.to_numeric(out["criticality"], errors="coerce").fillna(0)
    out["_epss_sort"] = pd.to_numeric(out["epss_score"], errors="coerce").fillna(0)
    out = out.sort_values(
        by=["score", "_kev_sort", "_epss_sort", "_crit_sort", "cve_id"],
        ascending=[False, False, False, False, True],
        kind="mergesort",  # stable
    ).reset_index(drop=True)
    out["rank"] = out.index + 1
    out = out.drop(columns=["_kev_sort", "_crit_sort", "_epss_sort"])
    return out


def aggregate_by_asset(ranked: pd.DataFrame) -> pd.DataFrame:
    """Asset-level view: max score and count of findings (FR-3.4)."""
    if ranked.empty:
        return ranked
    g = (
        ranked.groupby("asset_id", as_index=False)
        .agg(
            asset_name=("asset_name", "first"),
            asset_class=("asset_class", "first"),
            max_score=("score", "max"),
            sum_score=("score", "sum"),
            finding_count=("finding_id", "count"),
            p1_count=("tier", lambda s: (s == "P1").sum()),
            p2_count=("tier", lambda s: (s == "P2").sum()),
            top_cve=("cve_id", "first"),
            top_tier=("tier", "first"),
        )
        .sort_values("max_score", ascending=False)
        .reset_index(drop=True)
    )
    g["rank"] = g.index + 1
    return g


def aggregate_by_cve(ranked: pd.DataFrame) -> pd.DataFrame:
    """CVE-level view: how many assets affected (FR-3.4)."""
    if ranked.empty:
        return ranked
    g = (
        ranked.groupby("cve_id", as_index=False)
        .agg(
            max_score=("score", "max"),
            mean_score=("score", "mean"),
            asset_count=("asset_id", "nunique"),
            kev=("kev", "max"),
            cvss_score=("cvss_score", "first"),
            epss_score=("epss_score", "first"),
            top_tier=("tier", "first"),
        )
        .sort_values(["asset_count", "max_score"], ascending=[False, False])
        .reset_index(drop=True)
    )
    g["rank"] = g.index + 1
    return g


def run_scoring(
    assets_path: str | Path,
    findings_path: str | Path,
    enrichment_path: str | Path | None = None,
    config_path: str | Path | None = None,
) -> pd.DataFrame:
    """Load CSVs, optionally join enrichment, score, return ranked frame."""
    cfg = load_scoring_config(config_path)
    assets = pd.read_csv(assets_path)
    findings = pd.read_csv(findings_path)

    if enrichment_path and Path(enrichment_path).exists():
        enrich = pd.read_csv(enrichment_path)
        # Avoid column collisions
        overlap = set(findings.columns) & set(enrich.columns) - {"cve_id"}
        enrich = enrich.drop(columns=[c for c in overlap if c in enrich.columns], errors="ignore")
        findings = findings.merge(enrich, on="cve_id", how="left")

    # Only open findings by default
    if "status" in findings.columns:
        open_mask = findings["status"].fillna("open").str.lower().isin(["open", ""])
        findings = findings.loc[open_mask].copy()

    return score_dataframe(findings, assets, cfg)
