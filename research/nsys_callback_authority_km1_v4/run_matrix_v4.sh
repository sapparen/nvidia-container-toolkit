#!/usr/bin/env bash
set -Eeuo pipefail

: "${NSYS_BIN:?NSYS_BIN is required}"
: "${NSYS_IDENTITY_PATH:?NSYS_IDENTITY_PATH is required}"
: "${EVIDENCE_DIR:?EVIDENCE_DIR is required}"
: "${RESULT_PATH:?RESULT_PATH is required}"
: "${BASE_RESULT_PATH:?BASE_RESULT_PATH is required}"

SOURCE_SCRIPT=research/nsys_callback_authority_km1_v3/run_matrix_v3.sh
RUNTIME_SCRIPT=/tmp/nsys-callback-authority-km1-v4-runtime.sh
cp "$SOURCE_SCRIPT" "$RUNTIME_SCRIPT"

# V3 reached the authentic interactive session but passed --cpuctxsw to `launch`.
# Nsight Systems 2026.6.1 accepts that option on `start`, not on `launch`.
# Remove only the launch-local occurrence; all authority gates and controls remain unchanged.
python3 - "$RUNTIME_SCRIPT" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = '''  --sample=none \\
  --cpuctxsw=none \\
  "$TARGET_PROBE"
'''
new = '''  --sample=none \\
  "$TARGET_PROBE"
'''
count = text.count(old)
if count != 1:
    raise SystemExit(f"Expected one launch-only cpuctxsw fragment, found {count}")
text = text.replace(old, new)
path.write_text(text, encoding="utf-8")
PY

bash -n "$RUNTIME_SCRIPT"
exec bash "$RUNTIME_SCRIPT"
