#!/usr/bin/env bash
# Build the production image for linux/amd64, push a unique immutable tag to the project's ECR repository
# and print the sha256 digest to deploy. Changes AWS (pushes an image), so it requires confirmation.
#   scripts/release.sh [tag]
set -euo pipefail
source "$(dirname "$0")/lib.sh"
load_deploy_env
need docker
need terraform
check_account

REPO="$(require_out ecr_repository_url)"
REGISTRY="${REPO%%/*}"
TAG="${1:-$(date -u +%Y%m%d-%H%M%S)}"
[[ "$TAG" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "invalid tag"
[ "$TAG" != "latest" ] || die "'latest' is never used as a release"

info "building $TAG for linux/amd64"
docker build --platform linux/amd64 --build-arg "RELEASE=$TAG" -t "$REPO:$TAG" "$ROOT"
PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$REPO:$TAG")"
[ "$PLATFORM" = "linux/amd64" ] || die "image platform is $PLATFORM, expected linux/amd64 (x86 instances)"
info "image platform verified: $PLATFORM"

confirm "Push $TAG to the project ECR repository?"
aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin "$REGISTRY" >/dev/null
docker push "$REPO:$TAG" >/dev/null
DIGEST="$(aws ecr describe-images --repository-name "${REPO#*/}" --image-ids imageTag="$TAG" \
  --query 'imageDetails[0].imageDigest' --output text)"
[[ "$DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]] || die "could not resolve the pushed digest"
printf '%s %s\n' "$TAG" "$DIGEST" >"$ROOT/.release-digest"

cat <<EOF

Pushed release $TAG
  digest: $DIGEST

Set these in infra/terraform.tfvars, then review the plan:
  enable_app   = true
  image_digest = "$DIGEST"
  release_tag  = "$TAG"

  terraform -chdir=infra plan -out=app.tfplan
EOF
