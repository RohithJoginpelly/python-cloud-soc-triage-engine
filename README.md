# AI SOC Copilot

[![SOC Pipeline Validation](https://github.com/RohithJoginpelly/python-cloud-soc-triage-engine/actions/workflows/test.yml/badge.svg)](https://github.com/RohithJoginpelly/python-cloud-soc-triage-engine/actions/workflows/test.yml)

![Python](https://img.shields.io/badge/Python-3.13-blue)
![FastAPI](https://img.shields.io/badge/Dashboard-FastAPI-009688)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey)
![Docker](https://img.shields.io/badge/Docker-Hardened-blue)
![Tests](https://img.shields.io/badge/Tests-413%20Passing-brightgreen)
![Release](https://img.shields.io/badge/Release-v2.0.1-success)

## Overview

AI SOC Copilot is a multi-source, evidence-grounded security investigation platform built for blue-team and SOC analyst workflows.

The platform ingests and normalizes AWS CloudTrail, Wazuh, and Snort telemetry; correlates related activity; calculates deterministic risk; maps findings to MITRE ATT&CK; generates validated Copilot assistance; and stores investigations in a secure case-management workflow.

The project runs locally with sanitized sample telemetry and a deterministic fallback Copilot provider, so reviewers can reproduce the complete workflow without an AWS account, paid service, or external AI credentials.

## Project Impact

| Capability | Verified result |
|---|---|
| Telemetry sources | AWS CloudTrail, Wazuh, and Snort |
| Multi-source demo events | 5 normalized events |
| Cross-source correlation | 1 SSH compromise finding |
| Risk prioritization | P1 critical, 100/100 |
| MITRE ATT&CK coverage | T1595, T1110.001, and T1078 |
| Persistent case workflow | Status, assignment, notes, and audit trail |
| Copilot behavior | Evidence-grounded output with explicit uncertainty |
| Automated tests | 413 passing tests |
| Deployment | Hardened non-root Docker container |
| Runtime model | Offline fallback by default; optional external provider |

## SOC Workflow

1. Ingest CloudTrail, Wazuh, and Snort telemetry.
2. Validate and normalize events into a common schema.
3. Correlate related endpoint, authentication, and network activity.
4. Calculate deterministic severity and risk.
5. Map evidence to MITRE ATT&CK techniques.
6. Build an evidence-backed triage packet.
7. Generate validated Copilot summaries, investigation steps, and draft notes.
8. Store the incident in SQLite with append-only audit history.
9. Authenticate analysts and enforce role-based access.
10. Assign, investigate, update, resolve, and close cases through the FastAPI dashboard.

## Why This Project Stands Out

This project goes beyond alert generation. It demonstrates how a SOC platform can connect detection engineering, cross-source correlation, explainable risk scoring, MITRE ATT&CK, AI safety, analyst workflows, auditability, API security, automated testing, and hardened deployment in one reproducible system.

The Copilot does not automatically contain threats or treat untrusted log content as instructions. Analysts remain responsible for validation and response decisions.

## Platform Screenshots

### Security Case Queue

![AI SOC Copilot security case queue](docs/images/case-queue.png)

### Correlated Incident and MITRE ATT&CK Mapping

![Correlated SSH incident and MITRE ATT&CK mapping](docs/images/incident-mitre.png)

### Evidence-Grounded Copilot Assessment

![Evidence-grounded Copilot assessment](docs/images/copilot-assessment.png)

### Append-Only Audit Timeline

![SOC case audit timeline](docs/images/audit-timeline.png)

## Demo Video

Watch the complete AI SOC Copilot V2 demonstration:

[View the AI SOC Copilot v2.0.1 demo](https://github.com/RohithJoginpelly/ai-soc-copilot/releases/tag/v2.0.1)

The demonstration covers multi-source event correlation, deterministic risk scoring, MITRE ATT&CK mapping, evidence-grounded Copilot assistance, case management, and audit history.

## Architecture

```text
CloudTrail, Wazuh, and Snort telemetry
                 |
                 v
Input validation and normalization
                 |
                 v
Cross-source correlation
                 |
                 v
Deterministic risk scoring and MITRE ATT&CK mapping
                 |
                 v
Evidence-grounded Copilot assistance
                 |
                 v
Persistent SOC case management and audit trail
                 |
                 v
Authenticated FastAPI analyst dashboard
```

## Key Features

* Parses AWS CloudTrail-style JSON logs
* Detects suspicious IAM, root, S3, CloudTrail, and security group activity
* Detects multi-step cloud compromise behavior using correlation logic
* Maps detections to MITRE ATT&CK tactics and techniques
* Adds local enrichment from user and IP context files
* Assigns severity and risk scores
* Stores incidents in a local SQLite case database
* Provides an authenticated, role-based FastAPI dashboard for SOC triage
* Supports analyst case status updates and notes
* Generates markdown incident reports
* Includes SOC playbooks
* Includes automated pytest coverage
* Supports Docker-based local execution
* Runs fully offline with no cloud cost

## Detection Coverage

| Rule ID      | Detection                                  | Severity |
| ------------ | ------------------------------------------ | -------- |
| AWS-AUTH-001 | Multiple failed logins followed by success | High     |
| AWS-IAM-001  | New IAM access key created                 | Medium   |
| AWS-IAM-002  | Possible IAM privilege escalation          | High     |
| AWS-LOG-001  | CloudTrail logging modified or disabled    | Critical |
| AWS-ROOT-001 | Root account console login detected        | Critical |
| AWS-S3-001   | Possible public S3 bucket exposure         | High     |
| AWS-NET-001  | Security group opened to the internet      | High     |
| AWS-CORR-001 | Possible cloud account compromise chain    | Critical |

## Correlation Detection

The project includes an advanced correlation rule that detects a possible cloud account compromise chain.

Example attack chain:

* Console login activity
* Access key creation
* IAM privilege change
* CloudTrail logging modified

When this sequence is detected within a short time window, the engine creates:

AWS-CORR-001 Possible cloud account compromise chain

This demonstrates detection logic beyond simple single-event matching.

## MITRE ATT&CK Mapping

| Rule ID      | MITRE Technique                           |
| ------------ | ----------------------------------------- |
| AWS-AUTH-001 | T1110 Brute Force                         |
| AWS-IAM-001  | T1098 Account Manipulation                |
| AWS-IAM-002  | T1098 Account Manipulation                |
| AWS-LOG-001  | T1562.008 Disable or Modify Cloud Logs    |
| AWS-ROOT-001 | T1078 Valid Accounts                      |
| AWS-S3-001   | T1530 Data from Cloud Storage             |
| AWS-NET-001  | T1578 Modify Cloud Compute Infrastructure |
| AWS-CORR-001 | T1078 / T1098 / T1562.008                 |

## Local Enrichment

The engine enriches alerts using local context files:

* `data/context/known_ips.csv`
* `data/context/users.csv`

Enrichment fields include:

* IP type
* IP label
* IP reputation
* Business-hours context
* Normal AWS region
* Unusual region flag
* User risk
* Local risk notes

Example:

CloudTrail logging was modified by a critical user from a suspicious IP address.

## Case Management Dashboard

The V2 analyst dashboard provides authenticated case management, ownership, notes, status transitions, audit history, and role-based administrative controls.

Dashboard capabilities include:

* Alert metrics
* Severity filtering
* Status filtering
* User filtering
* IP reputation filtering
* Incident queue
* Incident detail view
* MITRE ATT&CK section
* Local enrichment section
* Evidence view
* Recommended analyst actions
* Case status updates
* Analyst notes

Supported case statuses:

* Open
* Investigating
* Escalated
* Closed
* False Positive

## Incident Reports

The project generates markdown incident reports for each case.

Generated reports are written at runtime to:

```text
reports/generated/
```

Generated reports are excluded from Git; the directory is retained with a `.gitkeep` placeholder.

Each report includes:

* Executive summary
* Detection details
* Entity context
* Local enrichment
* MITRE ATT&CK mapping
* Evidence
* Recommended analyst action
* Analyst notes
* Case timeline
* Closure guidance

## Project Structure

```text
.github/workflows/
  test.yml                         # CI validation

data/
  test_events/                     # Sanitized Snort and Wazuh demo telemetry
  cases/                           # Runtime SQLite case storage
  normalized/                      # Normalized event output
  alerts/                          # Runtime-generated alert queue (Git-ignored)
  vulnerabilities/                 # Vulnerability-enrichment data

deploy/
  run-production-container.sh      # Hardened production launcher

docs/
  demo_walkthrough.md              # Verified end-to-end V2 demo
  CONFIGURATION.md                 # Runtime settings
  DEPLOYMENT.md                    # Container deployment
  OPERATIONS.md                    # Health, readiness, and metrics
  RELEASE_NOTES_V2.md              # v2 release notes
  images/                          # Portfolio screenshots

legacy/
  v1/
    dashboard/                     # Archived V1 Streamlit dashboard
    data/raw/                      # Archived sanitized AWS CloudTrail sample
    reports/                       # Archived V1 report example
    screenshots/                   # Archived V1 Cloud SOC screenshots

playbooks/                         # SOC investigation and response guidance

src/
  api/                             # FastAPI app, dashboard, security, health, metrics
  cases/                           # Persistent case models and SQLite store
  copilot/                         # Prompting, providers, validation, and service layer
  correlation_engine/              # Cross-source SSH correlation
  identity/                        # Analyst accounts, RBAC, passwords, and sessions
  ingestion/                       # Snort and Wazuh loaders
  mitre/                           # MITRE ATT&CK models and mappings
  normalization/                   # CloudTrail, Snort, and Wazuh normalization
  orchestration/                   # End-to-end SOC pipeline
  risk/                            # Deterministic risk scoring
  storage/                         # Normalized-event persistence
  triage/                          # Evidence-backed triage packet construction
  v2_cli.py                        # V2 command-line entry point

tests/                             # 413 automated tests across platform components
```

The repository also retains selected root-level V1 modules and the legacy
`dashboard/` directory for historical compatibility. The primary release is
the V2 FastAPI platform under `src/api/`.

## Run Locally

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Create a disposable cross-source demo case:

```bash
rm -f /tmp/ai-soc-v2-demo.db

python -m src.v2_cli \
  run-ssh-case \
  --snort data/test_events/sample_snort_ssh_recon.json \
  --wazuh data/test_events/sample_wazuh_ssh_compromise.json \
  --database /tmp/ai-soc-v2-demo.db \
  --provider fallback
```

Create an administrator account:

```bash
python -m src.identity.cli \
  --database /tmp/ai-soc-v2-demo.db \
  create \
  --email analyst@example.com \
  --name "SOC Administrator" \
  --role admin
```

Configure temporary local settings:

```bash
export SOC_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SOC_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')"
export SOC_CASE_DATABASE=/tmp/ai-soc-v2-demo.db
export SOC_INPUT_ROOT=data/test_events
export SOC_DEPLOYMENT_MODE=development
export SOC_SESSION_HTTPS_ONLY=false
export SOC_ENABLE_HSTS=false
export SOC_LOG_FORMAT=text
export SOC_LOG_LEVEL=INFO
```

Start the FastAPI application:

```bash
python -m uvicorn src.api.main:app \
  --host 127.0.0.1 \
  --port 8000
```

Open the analyst dashboard:

```text
http://127.0.0.1:8000/dashboard
```

For the complete demonstration and cleanup workflow, see
[`docs/demo_walkthrough.md`](docs/demo_walkthrough.md).

## Run the V2 API with Docker

Build the hardened production image:

```bash
sudo docker build -t ai-soc-copilot:v2-production .
```

Create an ignored production environment file:

```bash
cp .env.production.example .env.production
chmod 600 .env.production
```

Configure independent values for `SOC_API_KEY` and `SOC_SESSION_SECRET`, then start the container:

```bash
./deploy/run-production-container.sh
```

The V2 API is available locally at:

```text
http://127.0.0.1:8000
```

Operational checks:

```bash
curl -i http://127.0.0.1:8000/health/live
curl -i http://127.0.0.1:8000/health/ready
```

The launcher uses a non-root user, a read-only root filesystem, dropped capabilities, resource limits, persistent SQLite storage, and localhost-only port binding.

See `docs/DEPLOYMENT.md` and `docs/CONFIGURATION.md` for production guidance.

## Run Tests

Run the automated test suite:

```bash
python -m pytest -v
```

Expected result:

```text
413 passed
```

The tests validate:

* Parser loads CloudTrail-style events
* Normalized events contain required fields
* Detection rules generate expected alerts
* Correlation engine generates compromise-chain alert
* Full pipeline generates 8 alerts
* MITRE mapping is added
* Local enrichment is added
* Correlation alert has critical risk score
* Report generator creates markdown content

## SOC Playbooks

The project includes response playbooks for:

* Multiple failed logins followed by success
* New IAM access key creation
* IAM privilege escalation
* CloudTrail logging tampering
* Root account usage
* Public S3 bucket exposure
* Security group opened to the internet

Each playbook includes investigation steps, evidence to review, containment guidance, and closure criteria.

## Skills Demonstrated

* AWS CloudTrail log analysis
* Cloud security monitoring
* IAM threat detection
* Cloud misconfiguration detection
* SOC alert triage
* Detection engineering
* Correlation logic
* MITRE ATT&CK mapping
* Local alert enrichment
* Risk scoring
* SQLite case management
* Secure FastAPI analyst dashboard development
* Incident response documentation
* Python automation
* Pytest validation
* Docker packaging
* Git and GitHub workflow

## Cost Design

This project is intentionally designed to run offline.

No AWS account is required for the main version.

No paid cloud services are required.

The sample CloudTrail-style logs allow the full detection, triage, reporting, and dashboard workflow to run locally.

## Current Release — v2.0.1

AI SOC Copilot `v2.0.1` is the current stable release. It includes multi-source
telemetry processing, deterministic correlation and risk scoring, MITRE ATT&CK
mapping, evidence-grounded Copilot assistance, authenticated analyst workflows,
append-only auditing, operational observability, and hardened container
deployment.

- Release notes: [`docs/RELEASE_NOTES_V2.md`](docs/RELEASE_NOTES_V2.md)
- Reproducible demo: [`docs/demo_walkthrough.md`](docs/demo_walkthrough.md)
- Deployment guide: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)

## Legacy V1 Compatibility

The repository preserves selected V1 CloudTrail detection, reporting,
notification, and Streamlit components under `legacy/v1/` for historical compatibility. The
primary maintained platform is the modular V2 implementation under `src/api/`,
`src/correlation_engine/`, `src/copilot/`, `src/identity/`, and the other V2
packages documented above.

## Future Improvements

- OpenVAS vulnerability enrichment and asset-to-finding correlation
- Shared PostgreSQL and Redis services for horizontal scaling
- Enterprise SSO and MFA
- External SIEM forwarding and OpenTelemetry export
- Additional telemetry connectors and correlation rules
- Formal Copilot accuracy and unsupported-claim evaluation
- Kubernetes deployment and disaster-recovery workflows
- PDF/JSON case export and richer analyst visualizations

## Documentation

- [`docs/demo_walkthrough.md`](docs/demo_walkthrough.md) — end-to-end local demo
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) — runtime settings
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — hardened container deployment
- [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — health, readiness, and metrics
- [`docs/V2_ROADMAP.md`](docs/V2_ROADMAP.md) — architecture and roadmap
- [`docs/RELEASE_NOTES_V2.md`](docs/RELEASE_NOTES_V2.md) — release details
