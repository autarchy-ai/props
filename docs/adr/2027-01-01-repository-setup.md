# Repository setup

Date: 2027-01-01.
Status: selected by Brad in [issue 3](https://github.com/autarchy-ai/props/issues/3).

## Decision

This repository uses the Autarchy repository setup for a public fork.
Brad approved these choices:

- Each job uses a GitHub-hosted runner, because the repository is public.
- The long Go tests run on promotions and with the `ci:full` label.
- The Go tests on macOS and Windows run on promotions and with the `ci:full` label.
- `Validate` fails for a pull request from a fork, because that pull request gets no SonarCloud token.
- Private vulnerability reporting is on.
- The [release decision](2027-01-01-releases.md) gives the version rules.
- The license check uses the Trivy scanner with a [temporary SQLite acceptance](2027-01-01-trivy-sqlite-security-acceptance.md).

The Autarchy setup tests only Linux, so the tests on macOS and Windows are a difference from it.
