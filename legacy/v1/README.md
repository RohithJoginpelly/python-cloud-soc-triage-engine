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
