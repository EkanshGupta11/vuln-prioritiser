# Scoring Model — CII Vulnerability Prioritisation Engine

## 1. Purpose

The scoring model produces a transparent risk-priority score for each
open asset-vulnerability finding. It supports remediation decisions for
simulated IT and OT assets.

Risk priority and patching feasibility are separate decisions.
An unpatchable OT finding retains its risk ranking; its remediation
recommendation changes instead.

## 2. Inputs

The model uses five signals:

- CVSS: technical vulnerability severity.
- EPSS: exploitation probability.
- CISA KEV: evidence that the vulnerability is known to be exploited.
- Asset criticality: business/process impact.
- Network exposure: reachability and network location.

## 3. Baseline formula

R = 100 × (0.20S + 0.35L + 0.25C + 0.20E)

Where:

- S = CVSS base score divided by 10.
- L = EPSS likelihood after the documented transformation and KEV handling.
- C = asset criticality mapped from 1–5 to 0.2–1.0.
- E = network exposure mapped to 0–1.

Safety impact applies the configured criticality uplift, capped at 1.0.

## 4. Exploitation likelihood

The implementation uses the configured EPSS transformation.

The current configuration uses the square-root transform. KEV findings
receive the configured likelihood floor. Known ransomware use receives
the configured ransomware likelihood value.

Missing EPSS data must remain flagged. It must not be silently treated
as zero. The configured fallback policy must be applied and documented.

## 5. Exposure

Exposure is derived from network-zone mappings and relevant reachability
attributes. Attack-vector modifiers may adjust exposure where supported.

Unknown exposure uses the documented fail-safe default and is flagged.

## 6. Priority tiers

The current thresholds are maintained in config/scoring.yaml.

The current configuration is authoritative for the executable model.
Do not copy threshold values into code or this document without checking
that they match the configuration.

The tiers are P1, P2, P3 and P4.

## 7. Overrides

Overrides are applied after the base score and are recorded in the
finding explanation.

The current configuration includes KEV, criticality, low-likelihood
high-CVSS, safety and OT reachability rules.

## 8. Deterministic ranking

Tie-breaking is configured in config/scoring.yaml.

The current order is KEV status, EPSS, criticality and CVE identifier.

## 9. Alternatives and validation

The project compares the proposed model against:

- B1: CVSS-only.
- B2: EPSS-only.
- B3: CVSS plus KEV.
- B4: Proposed composite model.

The validation report records workload reduction, KEV coverage,
ground-truth results, risk-reduction curves, sensitivity and performance.

## 10. Limitations

The results are based on public vulnerability intelligence and
synthetic IT/OT data. They are not a production risk assessment.

The EPSS transformation, thresholds and overrides are configurable.
Their measured performance depends on the synthetic dataset and
must not be interpreted as universal predictive accuracy.

## 11. Source of truth

- config/scoring.yaml
- docs/decisions.md
- docs/validation-report.md
