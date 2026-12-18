\# Project Decision Log



This document records important technical and architectural decisions for the CII Vulnerability Prioritisation Engine.



\## Decision 001 — Project Scope



\*\*Status:\*\* Accepted



The project will generate a ranked vulnerability remediation list.



It will not automatically patch vulnerabilities or perform active scanning of live infrastructure.



\## Decision 002 — Risk Scoring Formula



\*\*Status:\*\* Accepted



The initial scoring model follows the project specification:



R = 100 × (0.20S + 0.35L + 0.25C + 0.20E)



Where:



\- S: Normalised CVSS severity.

\- L: EPSS likelihood, adjusted for KEV.

\- C: Asset criticality, including safety considerations.

\- E: Network exposure.



\## Decision 003 — IT and OT Handling



\*\*Status:\*\* Accepted



IT and OT assets will be handled differently when generating remediation recommendations.



OT operational and safety constraints must be considered before recommending immediate patching.



Compensating controls will be recommended when patching is not feasible.



\## Decision 004 — Development Dataset



\*\*Status:\*\* Accepted



Development and testing will use synthetic asset inventories and publicly available vulnerability intelligence.



No confidential organisational data will be committed.



\## Decision 005 — Technology Stack



\*\*Status:\*\* Accepted



\- Python for application development.

\- Pydantic for data validation.

\- Pandas for data processing.

\- FastAPI for the backend.

\- Streamlit for the dashboard.

\- Pytest for testing.

\- Ruff for linting and formatting.

\- Docker for application packaging.



\## Decision 006 — Development Workflow



\*\*Status:\*\* Accepted



\- GitHub will be used for source control.

\- GitHub Actions will run automated checks.

\- Pre-commit will enforce code quality.

\- Changes require review by the other project member before merging.

\- Completed tasks must have verification evidence.



\## Future Decisions



Additional decisions will be recorded here as the project develops.

