# Repository setup

This reference describes the settings, checks and automation of `autarchy-ai/props`.
The [setup decision](adr/2027-01-01-repository-setup.md) records the source of the setup and its differences.

## Branches

**Table 1: Branches**

| Branch | Accepts pull requests from | Lanes that run |
| --- | --- | --- |
| `dev` (default) | Any branch | The lanes that the changed paths select |
| `stage` | `dev` | Every lane |
| `main` | `stage`, or a Release Please branch | Every lane |

GitHub requires the `Validate` and `Lint PR title` checks on each of these branches.
A pull request to `stage` or `main` must be up to date with its target branch before it merges.
GitHub blocks force pushes and deletion.
The repository permits only merge commits.
Repository administrators can bypass the required checks.

`.github/branch-rules.json` declares the required checks.
CI compares that declaration with the active GitHub rules.

## Pull request checks

**Table 2: Pull request checks**

| Job | Purpose |
| --- | --- |
| Lint PR title | Checks the Conventional Commits type and the subject |
| Select required checks | Checks the promotion path and selects the lanes |
| Repository checks | Runs pre-commit, the branch rules check, the documentation checks, lint and type checks |
| Repository tooling tests | Runs the Python tests and requires 90% coverage |
| Go tests | Builds the module and runs the short tests with the race detector |
| Long Go tests | Runs all Go tests. It runs only on promotions and full runs. |
| Go tests on macOS and Windows | Builds the module and runs the short tests. It runs only on promotions and full runs. |
| SonarCloud | Imports the coverage of each selected test lane and requires the quality gate |
| Dependency license allowlist | Checks each locked dependency |
| CodeQL | Analyzes changed languages on `dev`, and every language on promotions, full runs and the weekly schedule |
| Validate | Fails unless each required job and each selected lane succeeds |

On a pull request to `dev`, an unknown path selects every lane except the two promotion lanes.
The `ci:full` label selects every lane.
A manual run reports `Manual validation`, so it cannot supply the required check.

## Pull requests from forks

GitHub gives no repository secrets to a pull request from a fork.
The SonarCloud job then fails, and `Validate` fails.
To accept the change, a maintainer puts its commits on a branch in this repository.

## Other workflows

**Table 3: Workflows**

| Workflow | Start | Purpose |
| --- | --- | --- |
| CodeQL | Weekly, and from CI | Finds security defects |
| OpenSSF Scorecard | Push to `dev`, weekly, by hand | Checks the supply-chain settings |
| Release Please | Push to `main`, by hand | Proposes and drafts releases |
| Ground Control Phase E | Closed pull request, by hand | Closes the delivered issue |
| Cancel closed pull request CI | Closed pull request | Stops unfinished CI runs |
| Documentation | Documentation input changes on `dev`, by hand | Publishes this suite to GitHub Pages |

Each job uses a GitHub-hosted runner.
Dependabot proposes grouped updates to `dev` each week.

**Table 4: Secrets**

| Name | Use |
| --- | --- |
| `SONAR_TOKEN` | Sends the analysis to SonarCloud. Dependabot needs its own copy. |
| `GROUND_CONTROL_TOKEN` | Downloads the `grndctl` release |

## Releases

The repository is one Go module at its root, so a version tag has no component name, for example `v0.1.0`.
Release Please runs on `main` and proposes each version in a pull request.
Below `1.0.0`, a breaking change increases only the minor version.
The [release decision](adr/2027-01-01-releases.md) records these rules.

## License scanner

`tools/bin/trivy` builds or reuses the license scanner from `tools/trivy/`.
The [security acceptance](adr/2027-01-01-trivy-sqlite-security-acceptance.md) expires on 2027-01-28 at 17:02:34 UTC.
The license check fails at or after that time.
