#!/usr/bin/env bash
# Run a frontend task (test | build | typecheck) with local Node if installed, otherwise inside a
# pinned node:24-alpine container. The container path streams files in with tar (no bind mount),
# which also works when Docker Desktop cannot see this folder.
set -euo pipefail
task="${1:-test}"
cd "$(dirname "$0")/../frontend"

case "$task" in
  test) cmd="npx tsc -b && npx vitest run" ;;
  build) cmd="npx tsc -b && npx vite build" ;;
  typecheck) cmd="npx tsc -b" ;;
  *) echo "usage: $0 test|build|typecheck" >&2; exit 2 ;;
esac

if command -v npm >/dev/null 2>&1; then
  [ -d node_modules ] || npm ci --no-audit --no-fund
  exec sh -c "$cmd"
fi

echo "frontend.sh: npm not found; running in node:24-alpine container" >&2
COPYFILE_DISABLE=1 tar -cf - package.json package-lock.json tsconfig.json vite.config.ts index.html src |
  docker run --rm -i -e CI=1 -e NO_COLOR=1 -e npm_config_update_notifier=false -w /work node:24-alpine \
    sh -c "tar -xf - && npm ci --no-audit --no-fund >/dev/null 2>&1 && $cmd"
