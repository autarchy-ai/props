# Temporary SQLite dependency acceptance for Trivy

Date: 2027-01-01.
Status: accepted by Brad until 2027-01-28 at 17:02:34 UTC.

## Context

The dependency license check builds Trivy v0.77.0 from `tools/trivy/`.
Trivy uses `modernc.org/sqlite`, and v1.64.0 is its latest release on this date.
That release does not contain the repair for CVE-2026-152923.

## Decision

Use Trivy v0.77.0 with the dependency pins in `tools/trivy/go.mod`.
Accept the missing SQLite repairs until the expiry time.
This acceptance covers only that exact dependency and version in this scanner.
Keep the scanner in its separate tool module.

`tools/trivy/security-acceptance.json` records the decision.
The prerequisite check validates the record, the current UTC time, the module identity and the selected versions.
It refuses a module replacement, and it refuses use at or after expiry.

## Consequences

The license check fails from the expiry time.
Before that time, use a repaired release or get a new decision.
