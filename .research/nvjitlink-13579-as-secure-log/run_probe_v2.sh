#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_script="$here/run_probe.sh"
patched_script=/tmp/nvjitlink-aslog-run-probe-v2.sh

python3 - "$source_script" "$patched_script" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1])
out = Path(sys.argv[2])
text = source.read_text()

old_loop = 'for args in "--ltoir -arch=sm_75" "-ltoir -arch=sm_75" "-arch=sm_75 -dc -dlto"; do'
new_loop = 'for args in "-dlto -ltoir -arch=sm_75"; do'
if text.count(old_loop) != 1:
    raise SystemExit(f"unexpected nvcc loop count: {text.count(old_loop)}")
text = text.replace(old_loop, new_loop)

old_gate = 'if [[ $official_rc -eq 0 && -s "$FIXTURES/official-baseline.ltoir" ]]; then'
new_gate = 'if [[ $official_rc -eq 0 && -s "$FIXTURES/official-baseline.ltoir" ]] && file "$FIXTURES/official-baseline.ltoir" | grep -Eq "LLVM (IR )?bitcode"; then'
if text.count(old_gate) != 2:
    raise SystemExit(f"unexpected official LTOIR gate count: {text.count(old_gate)}")
text = text.replace(old_gate, new_gate)

old_dis = '''    if [[ $dis_rc -eq 0 ]]; then
      python3 - "$FIXTURES/official-baseline.ll" "$FIXTURES/official-secure-log.ll" <<'PY' '''.rstrip()
new_dis = '''    if [[ $dis_rc -eq 0 ]]; then
      llvm-as "$FIXTURES/official-baseline.ll" -o "$FIXTURES/official-roundtrip.bc"
      python3 - "$FIXTURES/official-baseline.ll" "$FIXTURES/official-secure-log.ll" <<'PY' '''.rstrip()
if text.count(old_dis) != 1:
    raise SystemExit(f"unexpected disassembly block count: {text.count(old_dis)}")
text = text.replace(old_dis, new_dis)

old_positive = 'AS_SECURE_LOG_FILE="$POSITIVE/darwin-llc.log" llc "$FIXTURES/darwin-secure-log.bc" -filetype=obj -o "$POSITIVE/darwin.o" > "$POSITIVE/darwin-llc.stdout.txt" 2> "$POSITIVE/darwin-llc.stderr.txt"'
new_positive = 'llc --as-secure-log-file-name="$POSITIVE/darwin-llc.log" "$FIXTURES/darwin-secure-log.bc" -filetype=obj -o "$POSITIVE/darwin.o" > "$POSITIVE/darwin-llc.stdout.txt" 2> "$POSITIVE/darwin-llc.stderr.txt"'
if text.count(old_positive) != 1:
    raise SystemExit(f"unexpected positive-control command count: {text.count(old_positive)}")
text = text.replace(old_positive, new_positive)

needle = 'llc --version > "$RAW/llc.version.txt"\n'
replacement = needle + 'llc --help-hidden 2>&1 | grep -i -E "secure.log|as-secure" > "$RAW/llc-secure-log-help.txt" || true\n'
if text.count(needle) != 1:
    raise SystemExit(f"unexpected llc version marker count: {text.count(needle)}")
text = text.replace(needle, replacement)

out.write_text(text)
out.chmod(0o755)
PY

exec bash "$patched_script" "$@"
