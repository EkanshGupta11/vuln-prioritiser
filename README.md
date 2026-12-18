\# Vulnerability Prioritisation Engine



A risk-based vulnerability prioritisation engine for Critical Information Infrastructure (CII), covering both IT and OT assets.



\## Objective



The project aims to generate a ranked vulnerability remediation list to help determine:



\- Which vulnerabilities should be addressed first.

\- How urgently each vulnerability should be remediated.

\- When compensating controls should be recommended instead of immediate patching.



The engine considers:



\- CVSS severity

\- EPSS exploitation probability

\- CISA Known Exploited Vulnerabilities (KEV)

\- Asset criticality

\- Network exposure



\## Risk Scoring



The scoring model follows the project specification:



\*\*R = 100 × (0.20 × S + 0.35 × L + 0.25 × C + 0.20 × E)\*\*



Where:



\- \*\*S:\*\* Normalised vulnerability severity (CVSS).

\- \*\*L:\*\* Exploitation likelihood (EPSS, adjusted for KEV).

\- \*\*C:\*\* Asset criticality, including safety considerations.

\- \*\*E:\*\* Network exposure.



The resulting score is used to rank vulnerabilities by remediation priority.



\## IT and OT Considerations



The engine distinguishes between IT and OT assets.



\- \*\*IT assets:\*\* Prioritise remediation and patching based on risk.

\- \*\*OT assets:\*\* Consider operational and safety constraints before recommending patching.



When immediate patching is not feasible, the engine recommends suitable compensating controls.



\## Technology Stack



\- Python

\- Pandas

\- Pydantic

\- FastAPI

\- Streamlit

\- Plotly

\- PyYAML

\- Pytest



\## Project Structure



```text

vuln-prioritiser/

├── config/

│   ├── scoring.yaml

│   └── controls.yaml

├── data/

│   ├── raw/

│   └── synthetic/

├── src/

│   └── vpe/

│       ├── feeds/

│       ├── ingest/

│       ├── enrich/

│       ├── scoring/

│       ├── controls/

│       ├── reports/

│       ├── api/

│       ├── ui/

│       ├── synth/

│       └── validation/

├── tests/

├── docs/

├── pyproject.toml

└── README.md

```



\## Setup



\### Requirements



\- Python 3.11 or later

\- pip



\### Installation



Clone the repository:



```bash

git clone <repository-url>

cd vuln-prioritiser

```



Create and activate a virtual environment:



```bash

python -m venv .venv

```



Windows PowerShell:



```powershell

.\\.venv\\Scripts\\Activate.ps1

```



Install dependencies:



```bash

python -m pip install -e ".\[dev]"

```



Run tests:



```bash

python -m pytest

```



\## Testing and Code Quality



Run tests:



```bash

python -m pytest

```



Run linting:



```bash

python -m ruff check .

```



\## Data Policy



Development and testing will use synthetic datasets and publicly available vulnerability information.



Confidential organisational inventories, credentials, private vulnerability scans, and other sensitive information must not be committed to the repository.



\## Project Status



Currently under development.



The repository structure and initial configuration are being established. Data ingestion, enrichment, scoring, compensating-control recommendations, validation, API, and dashboard functionality will be implemented incrementally.



\## Contributors



\- Ekansh Gupta

\- Amey Sharma

