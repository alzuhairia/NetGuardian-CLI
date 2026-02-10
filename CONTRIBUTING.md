# Contributing Guide

This document explains how to add a new diagnostic module to NetGuardian-CLI in a consistent way.

## Development Setup

```bash
pip install -e .
pip install pytest
```

## Project Layout

- `netguardian_cli/diagnostics/`: diagnostic modules (one file per feature).
- `netguardian_cli/main.py`: Typer commands and Rich rendering.
- `netguardian_cli/diagnostics/base.py`: shared report model and helpers.
- `tests/`: unit tests for logic that must run in CI without root privileges.

## Contract for a New Diagnostic

Every new diagnostic module should:

1. Expose one public runner function: `run_<feature_name>(...) -> DiagnosticReport`.
2. Return a report using `make_report(...)` from `netguardian_cli/diagnostics/base.py`.
3. Keep exported data in `report.data` as JSON-serializable primitives.
4. Catch expected failures and pass normalized messages using `normalize_exception(...)`.
5. Avoid direct terminal output from module logic (rendering belongs to `main.py`).

## Step-by-Step: Add a New Diagnostic

1. Create a module under `netguardian_cli/diagnostics/` (example: `pcap_analyzer.py`).
2. Implement `run_<feature>(...)` with:
   - input validation
   - feature logic
   - structured `data` payload
   - `messages`, `warnings`, and `errors` where relevant
3. Wire the command in `netguardian_cli/main.py`:
   - import the new `run_<feature>` function
   - add an `@app.command(...)` function
   - add a Rich renderer helper if tabular output is needed
4. Add tests in `tests/`:
   - unit tests for pure logic
   - mocks for HTTP or system interactions
   - no root-required tests in CI
5. Update documentation:
   - add usage examples to `README.md`
   - mention flags/options and export behavior

## Error-Handling Rules

- Use `normalize_exception` for OS/network/permission errors.
- For Scapy raw-socket operations, convert permission failures into clear operator guidance.
- Keep non-fatal issues as warnings/messages when possible, and reserve `status=error` for hard failures.

## Testing Rules

- Favor deterministic tests that run offline.
- Use mocking for external APIs (ASN lookups, HTTP probes).
- Keep tests fast; CI should not rely on real LAN interfaces or privileged sockets.

## Optional Pattern: Offline PCAP Analyzer

If you add an offline module (for example reading `.pcap` with Scapy), follow the same contract:

- parse capture file
- aggregate protocol/endpoint statistics
- return a `DiagnosticReport`
- expose via a dedicated CLI command

## Pull Request Checklist

- [ ] New module follows `run_<feature> -> DiagnosticReport`.
- [ ] Command wired in `netguardian_cli/main.py`.
- [ ] Tests added/updated in `tests/`.
- [ ] README updated with usage examples.
- [ ] No secrets, no machine-specific paths.
