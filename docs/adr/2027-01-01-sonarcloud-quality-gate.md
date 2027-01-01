# SonarCloud quality gate

Date: 2027-01-01.
Status: selected by Brad.

## Decision

Each SonarCloud finding in new code fails the quality gate.
This repository uses the `agent-deck-strict` quality gate of the organization.

## Consequences

The default gate passes some findings, because it checks ratings and not the number of findings.
An accepted finding in new code also fails the gate. Correct the code.
The selection is a SonarCloud project setting, so no file in this repository sets it.
