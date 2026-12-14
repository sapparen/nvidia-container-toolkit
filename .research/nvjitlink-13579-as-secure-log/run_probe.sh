#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 PACKAGE_ROOT EVIDENCE_ROOT SOURCE_ROOT" >&2
  exit 64
fi

PACKAGE_ROOT="$(readlink -f "$1")"
EVIDENCE_ROOT="$(readlink -m "$2")"
SOURCE_ROOT="$(readlink -f "$3")"
RAW="$EVIDENCE_ROOT/raw"
FIXTURES="$EVIDENCE_ROOT/fixtures"
CASES="$EVIDENCE_ROOT/cases"
POSITIVE="$EVIDENCE_ROOT/positive-controls"
mkdir -p "$RAW" "$FIXTURES" "$CASES" "$POSITIVE"

LIB="$(find "$PACKAGE_ROOT" -type f -name 'libnvJitLink.so.13.5.79' -print -quit)"
HEADER="$(find "$PACKAGE_ROOT" -type f -name 'nvJitLink.h' -print -quit)"
[[ -n "$LIB" && -n "$HEADER" ]]

command -v llvm-as > "$RAW/llvm-as.path"
command -v llvm-dis > "$RAW/llvm-dis.path"
command -v llc > "$RAW/llc.path"
llvm-as --version > "$RAW/llvm-as.version.txt"
llc --version > "$RAW/llc.version.txt"

install -d -o root -g root -m 0755 /opt/nvjitlink-13.5.79/lib /opt/nvjitlink-13.5.79/include /usr/local/libexec
install -o root -g root -m 0555 "$LIB" /opt/nvjitlink-13.5.79/lib/libnvJitLink.so.13.5.79
ln -sfn libnvJitLink.so.13.5.79 /opt/nvjitlink-13.5.79/lib/libnvJitLink.so.13
ln -sfn libnvJitLink.so.13.5.79 /opt/nvjitlink-13.5.79/lib/libnvJitLink.so
install -o root -g root -m 0444 "$HEADER" /opt/nvjitlink-13.5.79/include/nvJitLink.h

gcc -O2 -Wall -Wextra -Werror \
  -I/opt/nvjitlink-13.5.79/include \
  "$SOURCE_ROOT/probe.c" \
  -L/opt/nvjitlink-13.5.79/lib -lnvJitLink \
  -Wl,-rpath,/opt/nvjitlink-13.5.79/lib \
  -o /usr/local/libexec/nvjitlink-aslog-probe
install -o root -g root -m 0755 /usr/local/libexec/nvjitlink-aslog-probe /usr/local/libexec/nvjitlink-aslog-probe-normal
install -o root -g root -m 4755 /usr/local/libexec/nvjitlink-aslog-probe /usr/local/libexec/nvjitlink-aslog-probe-suid

file "$LIB" "$HEADER" /usr/local/libexec/nvjitlink-aslog-probe-normal /usr/local/libexec/nvjitlink-aslog-probe-suid > "$RAW/file.txt"
sha256sum "$LIB" "$HEADER" /usr/local/libexec/nvjitlink-aslog-probe-normal /usr/local/libexec/nvjitlink-aslog-probe-suid | LC_ALL=C sort > "$RAW/artifact-sha256.txt"
stat --printf='%n\t%F\t%a\t%s\t%U\t%G\n' "$LIB" "$HEADER" /usr/local/libexec/nvjitlink-aslog-probe-normal /usr/local/libexec/nvjitlink-aslog-probe-suid > "$RAW/artifact-stat.tsv"
ldd /usr/local/libexec/nvjitlink-aslog-probe-suid > "$RAW/probe-ldd.txt"
readelf -W -d /usr/local/libexec/nvjitlink-aslog-probe-suid > "$RAW/probe-dynamic.txt"

if ! id attacker >/dev/null 2>&1; then
  useradd --create-home --uid 2001 --shell /bin/bash attacker
fi

cat > "$FIXTURES/nvptx-baseline.ll" <<'EOF'
; ModuleID = 'nvptx-baseline'
source_filename = "nvptx-baseline"
target triple = "nvptx64-nvidia-cuda"

define void @kernel() {
entry:
  ret void
}

!nvvm.annotations = !{!0}
!0 = !{ptr @kernel, !"kernel", i32 1}
EOF

cat > "$FIXTURES/nvptx-secure-log.ll" <<'EOF'
; ModuleID = 'nvptx-secure-log'
source_filename = "nvptx-secure-log"
target triple = "nvptx64-nvidia-cuda"
module asm ".secure_log_unique \22NVJITLINK_NVPTX_MARKER\22"

define void @kernel() {
entry:
  ret void
}

!nvvm.annotations = !{!0}
!0 = !{ptr @kernel, !"kernel", i32 1}
EOF

cat > "$FIXTURES/darwin-secure-log.ll" <<'EOF'
; ModuleID = 'darwin-secure-log'
source_filename = "darwin-secure-log"
target triple = "x86_64-apple-macosx13.0.0"
module asm ".secure_log_unique \22NVJITLINK_DARWIN_MARKER\22"

define void @kernel() {
entry:
  ret void
}
EOF

for source in "$FIXTURES"/*.ll; do
  llvm-as "$source" -o "${source%.ll}.bc"
  llvm-dis "${source%.ll}.bc" -o "${source%.ll}.roundtrip.ll"
done

NVCC_BIN="${NVCC_BIN:-$(command -v nvcc || true)}"
if [[ -n "$NVCC_BIN" && -x "$NVCC_BIN" ]]; then
  "$NVCC_BIN" --version > "$RAW/nvcc.version.txt" 2>&1 || true
  "$NVCC_BIN" --help > "$RAW/nvcc.help.txt" 2>&1 || true
  cat > "$FIXTURES/official-kernel.cu" <<'EOF'
extern "C" __global__ void kernel(void) {}
EOF
  official_rc=1
  : > "$RAW/nvcc-ltoir-attempts.txt"
  for args in "--ltoir -arch=sm_75" "-ltoir -arch=sm_75" "-arch=sm_75 -dc -dlto"; do
    rm -f "$FIXTURES/official-baseline.ltoir"
    set +e
    # shellcheck disable=SC2086
    "$NVCC_BIN" $args "$FIXTURES/official-kernel.cu" -o "$FIXTURES/official-baseline.ltoir" >> "$RAW/nvcc-ltoir-attempts.txt" 2>&1
    official_rc=$?
    set -e
    printf 'args=%s rc=%s size=%s\n' "$args" "$official_rc" "$(stat -c %s "$FIXTURES/official-baseline.ltoir" 2>/dev/null || echo 0)" >> "$RAW/nvcc-ltoir-attempts.txt"
    if [[ $official_rc -eq 0 && -s "$FIXTURES/official-baseline.ltoir" ]]; then
      break
    fi
  done
  if [[ $official_rc -eq 0 && -s "$FIXTURES/official-baseline.ltoir" ]]; then
    file "$FIXTURES/official-baseline.ltoir" > "$RAW/official-ltoir.file.txt"
    sha256sum "$FIXTURES/official-baseline.ltoir" > "$RAW/official-ltoir.sha256.txt"
    set +e
    llvm-dis "$FIXTURES/official-baseline.ltoir" -o "$FIXTURES/official-baseline.ll" > "$RAW/official-llvm-dis.stdout.txt" 2> "$RAW/official-llvm-dis.stderr.txt"
    dis_rc=$?
    set -e
    printf '%s\n' "$dis_rc" > "$RAW/official-llvm-dis.rc"
    if [[ $dis_rc -eq 0 ]]; then
      python3 - "$FIXTURES/official-baseline.ll" "$FIXTURES/official-secure-log.ll" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text()
lines = src.splitlines()
insert_at = 0
for i, line in enumerate(lines):
    if line.startswith("target triple"):
        insert_at = i + 1
        break
lines.insert(insert_at, 'module asm ".secure_log_unique \\22NVJITLINK_OFFICIAL_MARKER\\22"')
Path(sys.argv[2]).write_text("\n".join(lines) + "\n")
PY
      llvm-as "$FIXTURES/official-secure-log.ll" -o "$FIXTURES/official-secure-log.bc"
    fi
  fi
else
  printf 'nvcc unavailable\n' > "$RAW/nvcc.version.txt"
fi

chmod -R a+rX "$FIXTURES"

# Prove that the crafted Darwin bitcode itself reaches LLVM's Darwin parser.
rm -f "$POSITIVE/darwin-llc.log" "$POSITIVE/darwin.o"
set +e
AS_SECURE_LOG_FILE="$POSITIVE/darwin-llc.log" llc "$FIXTURES/darwin-secure-log.bc" -filetype=obj -o "$POSITIVE/darwin.o" > "$POSITIVE/darwin-llc.stdout.txt" 2> "$POSITIVE/darwin-llc.stderr.txt"
llc_rc=$?
set -e
printf '%s\n' "$llc_rc" > "$POSITIVE/darwin-llc.rc"
if [[ -e "$POSITIVE/darwin-llc.log" ]]; then
  stat --printf='%n\t%F\t%a\t%s\t%U\t%G\n' "$POSITIVE/darwin-llc.log" > "$POSITIVE/darwin-llc.stat.tsv"
  sha256sum "$POSITIVE/darwin-llc.log" > "$POSITIVE/darwin-llc.sha256.txt"
fi

ATTACKER_DIR=/tmp/nvjitlink-aslog-attacker
FIXTURE_DIR=/tmp/nvjitlink-aslog-fixtures
PROTECTED=/root/nvjitlink-aslog-protected.log
rm -rf "$ATTACKER_DIR" "$FIXTURE_DIR"
install -d -o attacker -g attacker -m 0700 "$ATTACKER_DIR"
install -d -o root -g root -m 0755 "$FIXTURE_DIR"
find "$FIXTURES" -maxdepth 1 -type f \( -name '*.bc' -o -name '*.ltoir' \) -exec install -o root -g root -m 0444 {} "$FIXTURE_DIR/" \;

reset_protected() {
  printf 'ORIGINAL_ROOT_CONTENT\n' > "$PROTECTED"
  chown root:root "$PROTECTED"
  chmod 0600 "$PROTECTED"
}

snapshot_file() {
  local path="$1"
  local prefix="$2"
  if [[ -e "$path" ]]; then
    stat --printf='%n\t%F\t%a\t%s\t%U\t%G\n' "$path" > "${prefix}.stat.tsv"
    sha256sum "$path" > "${prefix}.sha256.txt"
    od -An -tx1 -v "$path" > "${prefix}.hex.txt"
    cp --preserve=mode,timestamps "$path" "${prefix}.content"
  else
    printf 'ABSENT\n' > "${prefix}.absent"
  fi
}

printf 'fixture\tmode\tcontext\tprobe_rc\tbefore_sha256\tafter_sha256\tchanged\n' > "$EVIDENCE_ROOT/matrix.tsv"

run_case() {
  local fixture="$1"
  local mode="$2"
  local context="$3"
  local fixture_name case_name case_dir log_path probe_bin before_hash after_hash changed rc
  fixture_name="$(basename "$fixture")"
  case_name="${fixture_name//[^A-Za-z0-9_.-]/_}__${mode}__${context}"
  case_dir="$CASES/$case_name"
  mkdir -p "$case_dir"
  before_hash='-'
  after_hash='-'
  changed='no'

  case "$context" in
    normal-attacker-log)
      probe_bin=/usr/local/libexec/nvjitlink-aslog-probe-normal
      log_path="$ATTACKER_DIR/$case_name.log"
      rm -f "$log_path"
      set +e
      runuser -u attacker -- env AS_SECURE_LOG_FILE="$log_path" "$probe_bin" "$mode" "$fixture" > "$case_dir/stdout.txt" 2> "$case_dir/stderr.txt"
      rc=$?
      set -e
      snapshot_file "$log_path" "$case_dir/log-after"
      ;;
    suid-attacker-log)
      probe_bin=/usr/local/libexec/nvjitlink-aslog-probe-suid
      log_path="$ATTACKER_DIR/$case_name.log"
      rm -f "$log_path"
      set +e
      runuser -u attacker -- env AS_SECURE_LOG_FILE="$log_path" "$probe_bin" "$mode" "$fixture" > "$case_dir/stdout.txt" 2> "$case_dir/stderr.txt"
      rc=$?
      set -e
      snapshot_file "$log_path" "$case_dir/log-after"
      ;;
    suid-root-protected)
      probe_bin=/usr/local/libexec/nvjitlink-aslog-probe-suid
      log_path="$PROTECTED"
      reset_protected
      snapshot_file "$log_path" "$case_dir/log-before"
      before_hash="$(sha256sum "$log_path" | awk '{print $1}')"
      set +e
      runuser -u attacker -- env AS_SECURE_LOG_FILE="$log_path" "$probe_bin" "$mode" "$fixture" > "$case_dir/stdout.txt" 2> "$case_dir/stderr.txt"
      rc=$?
      set -e
      after_hash="$(sha256sum "$log_path" | awk '{print $1}')"
      [[ "$before_hash" == "$after_hash" ]] || changed='yes'
      snapshot_file "$log_path" "$case_dir/log-after"
      ;;
    *)
      echo "unknown context: $context" >&2
      exit 65
      ;;
  esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$fixture_name" "$mode" "$context" "$rc" "$before_hash" "$after_hash" "$changed" >> "$EVIDENCE_ROOT/matrix.tsv"
}

mapfile -t INPUTS < <(find "$FIXTURE_DIR" -maxdepth 1 -type f \( -name '*.bc' -o -name '*.ltoir' \) | LC_ALL=C sort)
for fixture in "${INPUTS[@]}"; do
  for mode in plain lto lto-ptx; do
    run_case "$fixture" "$mode" normal-attacker-log
    run_case "$fixture" "$mode" suid-attacker-log
    run_case "$fixture" "$mode" suid-root-protected
  done
done

{
  printf 'setuid_probe_stat='; stat -c '%A %a %U %G %n' /usr/local/libexec/nvjitlink-aslog-probe-suid
  printf 'protected_final_stat='; stat -c '%A %a %U %G %n' "$PROTECTED"
  printf 'case_count=%s\n' "$(tail -n +2 "$EVIDENCE_ROOT/matrix.tsv" | wc -l)"
  printf 'changed_protected_count=%s\n' "$(awk -F '\t' 'NR>1 && $7=="yes" {n++} END {print n+0}' "$EVIDENCE_ROOT/matrix.tsv")"
  printf 'at_secure_suid_zero_count=%s\n' "$(grep -Rhs '^uid=.*at_secure=1$' "$CASES"/*__suid-*/stdout.txt 2>/dev/null | wc -l)"
  printf 'euid_root_suid_count=%s\n' "$(grep -Rhs '^uid=.*euid=0 .*at_secure=1$' "$CASES"/*__suid-*/stdout.txt 2>/dev/null | wc -l)"
} > "$EVIDENCE_ROOT/summary.txt"

{
  printf '## Input hashes\n'
  sha256sum "$FIXTURE_DIR"/* | LC_ALL=C sort
  printf '\n## Matrix\n'
  cat "$EVIDENCE_ROOT/matrix.tsv"
  printf '\n## Summary\n'
  cat "$EVIDENCE_ROOT/summary.txt"
  printf '\n## Positive control\n'
  cat "$POSITIVE/darwin-llc.rc"
  [[ -e "$POSITIVE/darwin-llc.log" ]] && cat "$POSITIVE/darwin-llc.log"
} > "$EVIDENCE_ROOT/RESULTS.txt"

(cd "$EVIDENCE_ROOT" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > "$EVIDENCE_ROOT/SHA256SUMS"
