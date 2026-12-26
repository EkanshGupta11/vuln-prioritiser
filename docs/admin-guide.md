# Administrator Guide

## 1. Purpose

This guide covers installation, configuration, data management,
offline operation, validation and maintenance of the CII
Vulnerability Prioritisation Engine.

## 2. Environment

Required:
- Python 3.11 or later
- Git
- pip

For container deployment:
- Docker
- Docker Compose

## 3. Installation

Clone the repository and enter its root directory.

Create a virtual environment:

    python -m venv .venv

Windows PowerShell:

    .\.venv\Scripts\Activate.ps1

Install the project:

    python -m pip install --upgrade pip
    python -m pip install -e ".[dev]"

Set the source path:

    $env:PYTHONPATH = "src"

## 4. Configuration

Review these files before running the application:

- config/feeds.yaml
- config/scoring.yaml
- config/synthetic.yaml
- config/controls.yaml

Do not modify scoring weights, thresholds or overrides without
recording the reason in docs/decisions.md and re-running validation.

## 5. Data management

The repository uses public vulnerability intelligence and synthetic
asset and finding data.

Do not commit confidential asset inventories, credentials or
private vulnerability scan results.

Keep feed snapshot dates and dataset-generation seeds with the
release evidence.

## 6. Offline operation

Use the locally cached NVD, EPSS and KEV snapshots.

Verify that the required snapshots exist before disconnecting
from the network.

Run the enrichment and ranking workflows using the cached data.

Record the snapshot dates used for the final release.

## 7. Validation

Run:

    python -m ruff check .
    python -m pytest -q
    make validate

Review:

- docs/validation-report.md
- data/synthetic/validation/
- data/synthetic/ground_truth.csv

Do not report proxy-generated agreement as domain-expert review.

## 8. Docker operation

Build and start the services:

    docker compose up --build -d

Inspect service status:

    docker compose ps

Inspect logs:

    docker compose logs --tail 100

Stop services:

    docker compose down

Database backup and restore instructions must be added after
the PostgreSQL persistence implementation is merged.

## 9. Release procedure

Before release:

1. Run tests and lint.
2. Run the full validation workflow.
3. Run dependency and security checks.
4. Verify Docker startup.
5. Perform a clean-machine installation test.
6. Freeze the dataset, configuration and feed snapshots.
7. Update the acceptance checklist.
8. Create the release tag only after all release checks pass.

## 10. Troubleshooting

For installation and import errors, verify that the virtual
environment is active and the project was installed from the
repository root.

For feed errors, verify network availability and local cache
snapshots.

For empty rankings, verify that the sample findings exist and
that the scoring workflow completed successfully.

For Docker errors, inspect docker compose ps and docker compose logs.
