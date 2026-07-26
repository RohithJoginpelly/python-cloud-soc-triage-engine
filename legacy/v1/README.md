# Legacy V1 Cloud SOC Triage Engine

This directory archives the original Version 1 Cloud SOC dashboard and its screenshots.

## Contents

- `dashboard/app.py` — original Streamlit Cloud SOC dashboard
- `screenshots/` — screenshots belonging to the V1 Cloud SOC interface

These files are retained for project history and backward compatibility. They are not the primary AI SOC Copilot interface.

The maintained Version 2 platform uses the authenticated FastAPI dashboard under:

```text
src/api/
```

The current V2 portfolio screenshots are stored under:

```text
docs/images/
```

## Running the archived V1 dashboard

Run this command from the repository root:

```bash
streamlit run legacy/v1/dashboard/app.py
```

The archived dashboard depends on the root-level V1 modules and runtime data paths. It is excluded from the hardened V2 production container.

## Preserved V1 runtime components

For backward compatibility, some V1 runtime components remain in their original repository locations:

- `src/main.py` — V1 CloudTrail pipeline entry point
- `src/ingestion_config.py` — V1 ingestion configuration loader
- `config/ingestion_config.json` — V1 sample CloudTrail configuration
- `data/raw/sample_cloudtrail.json` — V1 sanitized sample telemetry
- `tests/test_soc_engine.py` — V1 pipeline compatibility tests

These files are not used by the primary V2 FastAPI and multi-source Copilot workflow. Relocating the complete V1 runtime would require a separate compatibility refactor.

## Additional archived V1 assets

- `data/raw/aws_cloudtrail_real_sanitized_sample.json` - sanitized four-event AWS CloudTrail sample retained from the V1 demo
- `reports/incident_report_template.md` - original manually authored V1 incident-report example

These files are retained for historical context. They are not used by the primary V2 runtime, the V2 demo, or the current CI pipeline.
