#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../_common.sh"
exec "$PYTHON_BIN" "$PROJECT_ROOT/scripts/agentdojo/prepare.py" "$@"
