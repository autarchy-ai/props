.DEFAULT_GOAL := help

MISE ?= mise
UV = $(MISE) exec -- uv run --locked --no-build
PYTHON = $(UV) python
# Local commands require explicit files or one test.
export FILES TEST PKG
# Keep the values as plain text, so that make does not expand a function in a value.
override FILES := $(value FILES)
override TEST := $(value TEST)
override PKG := $(value PKG)

.PHONY: help
help:
	@echo 'Set up: make tools'
	@echo 'Local: make hygiene'
	@echo 'Local: make test TEST=test_ci.SelectionTest'
	@echo 'Local: make go-test TEST=TestNnfConstants PKG=./normalform'
	@echo 'Local: make lint FILES="scripts/ci.py tests/test_ci.py"'
	@echo 'Local: make typecheck FILES="scripts/ci.py tests/test_ci.py"'
	@echo 'Local: make vale-lint FILES=README.md'
	@echo 'Local: make docs, make docs-serve, make branch-rules-check, make license-check'
	@echo 'Full checks: pull request CI only (make ci-check).'

.PHONY: tools
tools:
	$(MISE) install
	$(MISE) exec -- uv sync --locked --no-build

.PHONY: hygiene
hygiene:
	$(UV) pre-commit run

.PHONY: test
test:
	@case "$$TEST" in ''|*[!a-zA-Z0-9_.]*) echo 'Set TEST to one unittest module, class, or method.' >&2; exit 2;; esac; \
	case "$$TEST" in test_*) ;; *) echo 'TEST must start with test_.' >&2; exit 2;; esac
	PYTHONPATH=tests $(PYTHON) -m unittest -v "$$TEST"

.PHONY: go-test
go-test:
	@case "$$TEST" in ''|*[!a-zA-Z0-9_]*) echo 'Set TEST to one explicit Go test name (e.g. TestFormula).' >&2; exit 2;; esac; \
	case "$$TEST" in Test*) ;; *) echo 'TEST must start with Test.' >&2; exit 2;; esac
	@case "$$PKG" in ./[a-z]*) ;; *) echo 'Set PKG to one package directory (e.g. ./formula).' >&2; exit 2;; esac; \
	case "$$PKG" in *[!a-zA-Z0-9_/.]*|*...*) echo 'PKG must be one package directory.' >&2; exit 2;; esac
	@out=$$($(MISE) exec -- go test -v -count=1 -run "^$${TEST}$$" "$$PKG" 2>&1); \
	status=$$?; \
	printf '%s\n' "$$out"; \
	if [ $$status -ne 0 ]; then exit $$status; fi; \
	if printf '%s\n' "$$out" | grep -q '\[no tests to run\]'; then echo "No Go test matched $$TEST." >&2; exit 2; fi

define require_files
	@test -n "$$FILES" || { echo 'Set FILES to explicit $(1) files.' >&2; exit 2; }
	@case "$$FILES" in *'*'*|*'?'*|*'['*) echo 'List explicit files instead of wildcard patterns.' >&2; exit 2;; esac
	@case "$$FILES" in *[!a-zA-Z0-9_./' '-]*) echo 'FILES names can contain only letters, digits, and the characters . _ / -' >&2; exit 2;; esac
	@for file in $$FILES; do case "$$file" in -*) echo 'FILES must contain files, not options.' >&2; exit 2;; *.$(1)) test -f "$$file" || exit 2;; *) echo 'FILES must contain $(1) files, not directories or options.' >&2; exit 2;; esac; done
endef

.PHONY: lint
lint:
	$(call require_files,py)
	$(UV) ruff check $$FILES
	$(UV) ruff format --check $$FILES

.PHONY: typecheck
typecheck:
	$(call require_files,py)
	$(UV) mypy $$FILES

.PHONY: vale-lint
vale-lint:
	$(call require_files,md)
	$(PYTHON) scripts/check_docs.py --prose $$FILES

.PHONY: docs
docs:
	$(PYTHON) -m mkdocs build --strict

.PHONY: docs-serve
docs-serve:
	$(PYTHON) -m mkdocs serve

# LIVE=1 also compares the declaration with the active GitHub rules.
.PHONY: branch-rules-check
branch-rules-check:
	$(PYTHON) scripts/check_branch_rules.py $(if $(LIVE),--live)

.PHONY: license-check
license-check: .cache/bin/trivy
	$(PYTHON) -m scripts.check_licenses --download-go --fetch-metadata

.PHONY: scanner-prerequisites
scanner-prerequisites:
	$(PYTHON) -m scripts.check_licenses --scanner-prerequisites

.cache/bin/trivy: tools/trivy/go.mod tools/trivy/go.sum Makefile mise.toml mise.lock | scanner-prerequisites
	CGO_ENABLED=0 GOFIPS140=off GOWORK=off $(MISE) exec -- go -C tools/trivy build -mod=readonly -p=2 -trimpath \
		-ldflags '-X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0' \
		-o $(CURDIR)/$@ github.com/aquasecurity/trivy/cmd/trivy

# The guard runs before any full check. A generic CI=true does not enable these commands locally.
.PHONY: ci-guard
ci-guard:
	@if test "$${GITHUB_ACTIONS:-}" = true && test -n "$${GITHUB_RUN_ID:-}"; then :; \
	else echo 'Full checks run only in CI. Use explicit TEST or FILES locally.' >&2; exit 2; fi

.PHONY: ci-fast
ci-fast: ci-guard
	$(PYTHON) scripts/check_docs.py
	$(PYTHON) scripts/check_docs.py --prose-all
	$(PYTHON) -m mkdocs build --strict
	$(UV) ruff check scripts tests
	$(UV) ruff format --check scripts tests
	$(UV) mypy

.PHONY: ci-python
ci-python: ci-guard
	$(PYTHON) -m coverage erase
	PYTHONPATH=tests $(PYTHON) -m coverage run -m unittest discover -s tests -v
	$(PYTHON) -m coverage xml --fail-under=0
	$(PYTHON) -m coverage report

# CI measures the coverage of the whole module, because many tests are in other packages.
# The race detector has its own lane, because race mode needs atomic coverage counters.
# Those counters make the solver tests more than ten times slower.
GO_COVERAGE = -covermode=set -coverpkg=./...
.PHONY: ci-go
ci-go: ci-guard
	$(MISE) exec -- go build -mod=readonly ./...
	$(MISE) exec -- go test -mod=readonly -short -shuffle=on -timeout=20m \
		$(GO_COVERAGE) -coverprofile=go-coverage.out ./...

.PHONY: ci-go-race
ci-go-race: ci-guard
	$(MISE) exec -- go test -mod=readonly -short -race -shuffle=on -timeout=40m ./...

.PHONY: ci-go-long
ci-go-long: ci-guard
	$(MISE) exec -- go test -mod=readonly -timeout=80m \
		$(GO_COVERAGE) -coverprofile=go-long-coverage.out ./...

.PHONY: ci-check
ci-check: ci-guard
	$(UV) pre-commit run --all-files
	$(MAKE) --no-print-directory branch-rules-check license-check ci-fast ci-python
