# Developer and operator shortcuts. Every target is a thin wrapper around a documented command.
SHELL := /bin/bash
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

# Docker Desktop on macOS may not put its CLI on PATH; add it when present.
DOCKER_APP_BIN := /Applications/Docker.app/Contents/Resources/bin
# make 3.81 (macOS default) execs simple recipes with its inherited PATH, so use an explicit path.
ifneq ($(wildcard $(DOCKER_APP_BIN)/docker),)
export PATH := $(DOCKER_APP_BIN):$(PATH)
DOCKER ?= $(DOCKER_APP_BIN)/docker
else
DOCKER ?= docker
endif
UV ?= $(shell command -v uv || echo $(HOME)/.local/bin/uv)
PY := $(ROOT)/backend/.venv/bin/python
BASE_URL ?= http://localhost:8000

.PHONY: help setup test test-db lint fmt frontend-test frontend-build build up down ps logs smoke \
        tf-fmt tf-check perf scan check-ignored

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  %-16s %s\n", $$1, $$2}'

setup: ## Create backend/.venv with Python 3.12 from the lockfile (dev + ops groups)
	cd backend && $(UV) sync --frozen --python 3.12 --all-groups

test: ## Offline unit + API tests (no database, no network)
	cd backend && $(PY) -m pytest -m "not db" -q

test-db: ## Integration tests against a throwaway PostgreSQL 17 (Compose profile "test")
	$(DOCKER) compose --profile test up -d --wait testdb
	cd backend && $(PY) -m pytest -m db -q; status=$$?; cd $(ROOT); \
	  $(DOCKER) compose --profile test rm -sf testdb >/dev/null; exit $$status

lint: ## Ruff lint + format check (backend and scripts)
	cd backend && .venv/bin/ruff check . ../scripts && .venv/bin/ruff format --check . ../scripts

fmt: ## Apply formatting (Python + Terraform)
	cd backend && .venv/bin/ruff format . ../scripts && .venv/bin/ruff check --fix . ../scripts
	terraform -chdir=infra fmt -recursive

frontend-test: ## Type-check and run UI tests (local npm, or a node:24 container if npm is missing)
	scripts/frontend.sh test

frontend-build: ## Build the UI bundle into frontend/dist
	scripts/frontend.sh build

build: ## Build the production image for linux/amd64
	$(DOCKER) build --platform linux/amd64 -t phishing-detector:local .

up: ## Start db -> migrate -> app on 127.0.0.1:8000
	$(DOCKER) compose up --build -d --wait

down: ## Stop the stack (keeps the local database volume)
	$(DOCKER) compose down

ps: ## Show Compose status
	$(DOCKER) compose ps -a

logs: ## Follow app logs (JSON lines)
	$(DOCKER) compose logs -f app

smoke: ## End-to-end smoke test (BASE_URL=... to target the ALB)
	scripts/smoke.sh $(BASE_URL)

scan: ## Scan a file with the offline CLI: make scan FILE=samples/high-risk.txt
	cd backend && $(PY) -m app.cli $(ROOT)/$(FILE)

tf-fmt: ## Terraform format check
	terraform -chdir=infra fmt -check -recursive

tf-check: tf-fmt ## Terraform fmt + init (no backend) + validate + mocked plan tests. Makes no AWS calls.
	terraform -chdir=infra init -backend=false -input=false >/dev/null
	terraform -chdir=infra validate
	terraform -chdir=infra test

perf: ## Bounded local load test against BASE_URL (default local Compose)
	$(PY) scripts/perf.py --base-url $(BASE_URL)

check-ignored: ## Prove private and secret files are ignored by Git
	@git check-ignore -v AGENTS.md assignment.pdf .env infra/terraform.tfstate infra/terraform.tfvars \
	  infra/.terraform deploy.local.env || true
	@echo "--- tracked-candidate files that look sensitive (should be empty):"
	@git ls-files --others --cached --exclude-standard | grep -Ei '\.(pem|key|tfstate|tfvars)$$|(^|/)\.env$$|secret' \
	  | grep -v '\.example$$' | grep -vx 'infra/secrets.tf' || true   # secrets.tf declares an empty container only
