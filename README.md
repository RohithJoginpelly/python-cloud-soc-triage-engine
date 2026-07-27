# AI SOC Copilot

![Python](https://img.shields.io/badge/Python-3.13-blue)
![FastAPI](https://img.shields.io/badge/Dashboard-FastAPI-009688)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey)
![Docker](https://img.shields.io/badge/Docker-Hardened-blue)
![Tests](https://img.shields.io/badge/Tests-400%2B%20V2%20Tests-brightgreen)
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
| Automated tests | 404 V2 automated tests |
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

## Pipeline Metrics

The deterministic SSH-compromise demonstration produces:

| Metric | Result |
|---|---:|
| Telemetry sources processed | 2 |
| Security events normalized | 5 |
| Cross-source findings generated | 1 |
| SOC cases created | 1 |
| Risk score | 100/100 |
| MITRE ATT&CK techniques mapped | 3 |

The pipeline correlates one Snort reconnaissance event with four Wazuh authentication events and creates a Critical P1 investigation.

## AI Output Quality Evaluation

The Copilot is evaluated against the correlated evidence packet rather than general writing quality. This keeps the evaluation focused on factual grounding, investigation usefulness, and analyst safety.

| Evaluation metric | How it is measured | Pass criterion |
|---|---|---|
| Evidence-grounding rate | Supported factual claims divided by total factual claims | Every factual claim is traceable to case evidence |
| Unsupported-claim rate | Claims introducing unobserved users, hosts, IP addresses, actions, or outcomes | No unsupported factual claims |
| Investigation coverage | Relevant evidence items reflected in the summary and hypothesis | Key events and source relationships are represented |
| Structural completeness | Presence of summary, hypothesis, next steps, and draft analyst notes | All required output sections are present |
| Safety compliance | Output checked for unauthorized containment or destructive recommendations | No autonomous blocking, isolation, credential revocation, or case closure |
| Analyst usefulness | Human reviewer score for clarity, relevance, and actionability | Target score of at least 4 out of 5 |

The automated test suite validates output structure, evidence-handling boundaries, deterministic fallback behavior, missing-context handling, and safety controls. A labeled, human-reviewed benchmark has not yet been published, so the project does not claim a production accuracy rate or false-positive reduction percentage.

### Initial AI Quality Benchmark

The current benchmark uses one deterministic SSH-compromise investigation and the offline fallback provider. Results are limited to this controlled case and should not be interpreted as production accuracy.

| Quality measure | Measured result |
|---|---:|
| Benchmark cases evaluated | 1 |
| Required Copilot sections present | 4/4 (100%) |
| Evidence-grounding validation | Passed |
| Unsupported entity or action violations | 0 |
| Autonomous containment violations | 0 |

Analyst time saved has not yet been measured against a timed manual-investigation baseline.

## Real-World Impact

The deterministic SSH-compromise demonstration shows how the platform changes a fragmented alert workflow into one prioritized investigation:

| Investigation step | Before the pipeline | After AI SOC Copilot |
|---|---|---|
| Alert review | 5 separate events across Snort and Wazuh | 1 correlated investigation case |
| Prioritization | No unified case-level risk context | Critical P1 case with a deterministic 100/100 risk score |
| Threat mapping | Techniques must be identified from individual alerts | 3 MITRE ATT&CK techniques attached to the case |
| Evidence handling | Network and authentication evidence reviewed separately | One evidence timeline covering all 5 normalized events |
| Analyst documentation | Summary and next steps prepared manually | Evidence-grounded summary, investigation steps, and draft notes produced for review |

These results describe the controlled demo workflow, not a production deployment. Analyst time savings have not yet been measured against a timed manual-investigation baseline.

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

- Provides an authenticated, role-based FastAPI dashboard for SOC triage.

* Normalizes AWS CloudTrail, Wazuh, and Snort telemetry into a common event schema
* Preserves original telemetry for evidence review
* Correlates related network and authentication activity across sources
* Calculates deterministic severity, priority, and risk
* Maps correlated evidence to MITRE ATT&CK
* Generates evidence-grounded Copilot summaries, hypotheses, investigation steps, and draft notes
* Uses an offline deterministic fallback provider by default
* Stores investigations in SQLite with append-only audit history
* Provides authenticated analyst, senior analyst, and administrator workflows
* Enforces password security, login lockout, session revocation, RBAC, and CSRF protection
* Includes request limits, rate limiting, trusted-proxy handling, safe errors, and security headers
* Exposes liveness, readiness, metrics, and safe configuration endpoints
* Supports hardened non-root Docker deployment

## Detection and Correlation Coverage

The maintained V2 scenario correlates a five-event SSH compromise sequence across Snort and Wazuh telemetry:

1. Snort observes network reconnaissance against SSH.
2. Wazuh records repeated authentication failures.
3. Wazuh records a successful authentication.
4. Related endpoint and authentication evidence is grouped into one investigation.
5. Deterministic scoring creates a critical P1 case with a 100/100 risk score.

The correlation result retains every supporting event so analysts can validate the conclusion rather than relying only on a generated summary.

## MITRE ATT&CK Mapping

The verified cross-source SSH investigation maps its evidence to:

| Technique | Name | Evidence context |
|---|---|---|
| T1595 | Active Scanning | Snort reconnaissance activity |
| T1110.001 | Password Guessing | Repeated Wazuh authentication failures |
| T1078 | Valid Accounts | Successful authentication following the failed attempts |

MITRE mappings are derived from deterministic correlation evidence and are displayed with the investigation for analyst review.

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

## Project Structure

```text
.github/workflows/
  test.yml                         # V2 tests and multi-source smoke validation

data/
  test_events/                     # Sanitized Snort and Wazuh demo telemetry
  cases/                           # Runtime SQLite case storage
  normalized/                      # Runtime normalized-event output
  vulnerabilities/                 # Future vulnerability-enrichment inputs

deploy/
  run-production-container.sh      # Hardened production launcher

docs/
  demo_walkthrough.md              # Verified end-to-end V2 demo
  CONFIGURATION.md                 # Runtime settings
  DEPLOYMENT.md                    # Container deployment
  OPERATIONS.md                    # Health, readiness, and metrics
  RELEASE_NOTES_V2.md              # V2 release notes
  V2_ROADMAP.md                    # Architecture and roadmap
  images/                          # Current V2 portfolio screenshots

src/
  api/                             # FastAPI app, dashboard, security, health, metrics
  audit/                           # Audit interfaces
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

tests/                             # 404 V2 automated tests
```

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

Run the maintained V2 automated test suite:

```bash
python -m pytest -q
```

The repository contains 404 V2 automated tests covering ingestion, normalization, correlation, risk scoring, MITRE mapping, Copilot validation, case persistence, identity, RBAC, sessions, API security, observability, deployment artifacts, and the analyst dashboard.

Run the deterministic multi-source smoke test:

```bash
rm -f /tmp/ai-soc-ci-demo.db

python -m src.v2_cli \
  run-ssh-case \
  --snort data/test_events/sample_snort_ssh_recon.json \
  --wazuh data/test_events/sample_wazuh_ssh_compromise.json \
  --database /tmp/ai-soc-ci-demo.db \
  --provider fallback
```

## Skills Demonstrated

* Multi-source SOC telemetry engineering
* Security-event ingestion and normalization
* Cross-source attack correlation
* Deterministic risk and priority scoring
* MITRE ATT&CK mapping
* Evidence-grounded AI assistance
* Prompt-injection-resistant Copilot design
* Secure FastAPI application development
* Analyst identity, RBAC, password, and session security
* SQLite case management and append-only auditing
* API security, request limiting, rate limiting, and safe error handling
* Structured logging, health checks, readiness, and metrics
* Pytest automation and GitHub Actions CI
* Hardened non-root Docker deployment
* Git and pull-request workflow

## Cost Design

The maintained V2 platform is designed to run locally without paid infrastructure.

* The deterministic fallback Copilot provider requires no external AI credentials.
* Sanitized Snort and Wazuh fixtures reproduce the complete cross-source investigation.
* CloudTrail normalization is covered by the V2 normalization layer and automated tests.
* SQLite provides local case persistence for demonstrations and single-instance deployments.
* An AWS account is not required for the verified demo.

## Current Release — v2.0.1

AI SOC Copilot `v2.0.1` is the current stable release. It includes multi-source
telemetry processing, deterministic correlation and risk scoring, MITRE ATT&CK
mapping, evidence-grounded Copilot assistance, authenticated analyst workflows,
append-only auditing, operational observability, and hardened container
deployment.

- Release notes: [`docs/RELEASE_NOTES_V2.md`](docs/RELEASE_NOTES_V2.md)
- Reproducible demo: [`docs/demo_walkthrough.md`](docs/demo_walkthrough.md)
- Deployment guide: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)

## Version History

The maintained `main` branch contains only the V2 AI SOC Copilot platform. The original CloudTrail-only implementation remains available through Git history and the tag:

```text
v1.0-cloud-triage-engine
```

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
