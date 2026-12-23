#!/usr/bin/env bash
# Shared helpers for operator scripts: load deploy.local.env, guard the account, read Terraform outputs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_APP_BIN=/Applications/Docker.app/Contents/Resources/bin
[ -x "$DOCKER_APP_BIN/docker" ] && PATH="$DOCKER_APP_BIN:$PATH"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required (see README prerequisites)"; }

load_deploy_env() {
  [ -f "$ROOT/deploy.local.env" ] || die "create deploy.local.env from deploy.local.env.example"
  # shellcheck disable=SC1091
  source "$ROOT/deploy.local.env"
  : "${AWS_PROFILE:?set AWS_PROFILE in deploy.local.env}" "${AWS_REGION:?set AWS_REGION}" "${EXPECTED_ACCOUNT_ID:?set EXPECTED_ACCOUNT_ID}"
  export AWS_PROFILE AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION"
  TUNNEL_LOCAL_PORT="${TUNNEL_LOCAL_PORT:-15432}"
}

mask() { local s="$1"; printf '********%s' "${s: -4}"; }

check_account() {
  need aws
  local actual
  actual="$(aws sts get-caller-identity --query Account --output text)" || die "no valid AWS session for profile $AWS_PROFILE (try: aws sso login --profile $AWS_PROFILE)"
  [ "$actual" = "$EXPECTED_ACCOUNT_ID" ] || die "credentials are for account $(mask "$actual"), expected $(mask "$EXPECTED_ACCOUNT_ID"). Refusing."
  info "account $(mask "$actual"), region $AWS_REGION, profile $AWS_PROFILE"
}

tf_out() { terraform -chdir="$ROOT/infra" output -raw "$1" 2>/dev/null || true; }

require_out() {
  local v; v="$(tf_out "$1")"
  [ -n "$v" ] && [ "$v" != "null" ] || die "Terraform output '$1' is empty. Has the right stage been applied?"
  printf '%s' "$v"
}

confirm() { # confirm "<question>": requires typing 'yes'
  local answer
  read -r -p "$1 Type 'yes' to continue: " answer
  [ "$answer" = "yes" ] || die "aborted"
}
