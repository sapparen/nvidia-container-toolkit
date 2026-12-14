#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(git rev-parse --show-toplevel)"
WORK="$ROOT/evidence/nvfatbin13576-addreloc-v2"
SRC="$ROOT/research/nvfatbin13576-addreloc"
BASES="$WORK/baseline-candidates"
CANON="$WORK/canonical-baseline"
CORPUS="$WORK/corpus"
RUNS="$WORK/runs"
OUTPUTS="$WORK/outputs"
DIAGS="$WORK/cuobjdump"
VALGRIND="$WORK/valgrind"
RESULTS="$WORK/results.tsv"

rm -rf "$WORK"
mkdir -p "$WORK/provenance" "$BASES" "$CANON" "$CORPUS" "$RUNS" "$OUTPUTS" "$DIAGS" "$VALGRIND"
exec > >(tee "$WORK/workflow.stdout.log") 2> >(tee "$WORK/workflow.stderr.log" >&2)
ulimit -c 0 || true

printf 'phase\tcase\tmode\trc\tstdout\tstderr\toutput\toutput_size\toutput_sha256\tcuobjdump_rc\tptx_marker\tdiagnostic\n' > "$RESULTS"
printf 'phase\tcase\tmode\trc\telapsed_ns\n' > "$WORK/timing.tsv"

CUDA_ROOT=/usr/local/cuda-13.5
NVCC="$CUDA_ROOT/bin/nvcc"
CUOBJDUMP="$CUDA_ROOT/bin/cuobjdump"
HEADER="$(find "$CUDA_ROOT" -type f -name nvFatbin.h -print -quit)"
LIBRARY="$(find "$CUDA_ROOT" -type f -name 'libnvfatbin.so.*' -print | sort -V | tail -n 1)"

[[ -x "$NVCC" ]] || { echo "missing nvcc: $NVCC" >&2; exit 20; }
[[ -x "$CUOBJDUMP" ]] || { echo "missing cuobjdump: $CUOBJDUMP" >&2; exit 21; }
[[ -f "$HEADER" ]] || { echo "missing nvFatbin.h under $CUDA_ROOT" >&2; exit 22; }
[[ -f "$LIBRARY" ]] || { echo "missing released libnvfatbin under $CUDA_ROOT" >&2; exit 23; }

INCLUDE_DIR="$(dirname "$HEADER")"
LIB_DIR="$(dirname "$LIBRARY")"
HARNESS="$WORK/addreloc_harness_v2"

{
  date -u +'%Y-%m-%dT%H:%M:%SZ'
  uname -a
  cat /etc/os-release
  git rev-parse HEAD
  git status --short
} > "$WORK/provenance/environment.txt"

{
  printf 'CUDA_ROOT=%s\n' "$CUDA_ROOT"
  printf 'NVCC=%s\n' "$NVCC"
  printf 'CUOBJDUMP=%s\n' "$CUOBJDUMP"
  printf 'HEADER=%s\n' "$HEADER"
  printf 'LIBRARY=%s\n' "$LIBRARY"
  "$NVCC" --version
  "$CUOBJDUMP" --version || true
  dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' \
    libnvfatbin-13-5 libnvfatbin-dev-13-5 cuda-nvcc-13-5 cuda-cuobjdump-13-5
  apt-cache policy libnvfatbin-13-5 libnvfatbin-dev-13-5 cuda-nvcc-13-5 cuda-cuobjdump-13-5
} > "$WORK/provenance/product.txt"

sha256sum "$NVCC" "$CUOBJDUMP" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.sha256"
file "$NVCC" "$CUOBJDUMP" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.txt"
readelf -d "$LIBRARY" > "$WORK/provenance/libnvfatbin.dynamic.txt" 2>&1 || true
readelf -n "$LIBRARY" > "$WORK/provenance/libnvfatbin.notes.txt" 2>&1 || true

c++ \
  -std=c++17 \
  -O0 \
  -g3 \
  -fno-omit-frame-pointer \
  -Wall \
  -Wextra \
  -I"$INCLUDE_DIR" \
  "$SRC/harness_v2.cpp" \
  -L"$LIB_DIR" \
  -Wl,-rpath,"$LIB_DIR" \
  -lnvfatbin \
  -o "$HARNESS"

sha256sum "$HARNESS" > "$WORK/provenance/harness.sha256"
file "$HARNESS" > "$WORK/provenance/harness.file.txt"
ldd "$HARNESS" > "$WORK/provenance/harness.ldd.txt"

cat > "$BASES/kernel.cu" <<'CU'
extern "C" __device__ __noinline__ int nvfatbin_device_probe(int value) {
    return value ^ 0x5a5a5a5a;
}

extern "C" __global__ void nvfatbin_reloc_probe(int* value) {
    if (value != nullptr) {
        *value = nvfatbin_device_probe(*value);
    }
}
CU

compile_candidate() {
  local name="$1"
  shift
  local object="$BASES/${name}.o"
  local log="$BASES/${name}.nvcc.log"
  printf '%q ' "$NVCC" --device-c --std=c++17 "$@" -Xcompiler=-fPIC -o "$object" "$BASES/kernel.cu" > "$BASES/${name}.command.txt"
  printf '\n' >> "$BASES/${name}.command.txt"
  set +e
  "$NVCC" --device-c --std=c++17 "$@" -Xcompiler=-fPIC -o "$object" "$BASES/kernel.cu" >"$log" 2>&1
  local nvcc_rc=$?
  set -e
  printf '%s\n' "$nvcc_rc" > "$BASES/${name}.nvcc.rc"
  if [[ "$nvcc_rc" -ne 0 || ! -f "$object" ]]; then
    return 0
  fi
  file "$object" > "$BASES/${name}.file.txt"
  sha256sum "$object" > "$BASES/${name}.sha256"
  readelf -h "$object" > "$BASES/${name}.readelf-header.txt"
  readelf -S "$object" > "$BASES/${name}.readelf-sections.txt"
  readelf -r "$object" > "$BASES/${name}.readelf-relocations.txt"
  readelf -s "$object" > "$BASES/${name}.readelf-symbols.txt"
  readelf -x __nv_relfatbin "$object" > "$BASES/${name}.readelf-relfatbin-hex.txt" 2>&1 || true
  "$CUOBJDUMP" --dump-ptx "$object" > "$BASES/${name}.input-cuobjdump-ptx.txt" 2> "$BASES/${name}.input-cuobjdump-ptx.stderr.txt" || true
}

compile_candidate sm_only \
  --generate-code=arch=compute_80,code=sm_80
compile_candidate ptx_only \
  --generate-code=arch=compute_80,code=compute_80
compile_candidate sm_and_ptx \
  --generate-code=arch=compute_80,code=sm_80 \
  --generate-code=arch=compute_80,code=compute_80
compile_candidate arch_sm80 \
  --gpu-architecture=sm_80

sanitize() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'
}

run_case() {
  local phase="$1"
  local input="$2"
  local mode="$3"
  local label="${4:-$(basename "$input")}" 
  local case_name safe stem out err output diag start_ns end_ns rc output_size output_sha cu_rc marker
  case_name="$label"
  safe="$(sanitize "$case_name")"
  stem="$RUNS/${phase}__${safe}__${mode}"
  out="${stem}.stdout.json"
  err="${stem}.stderr.txt"
  output="$OUTPUTS/${phase}__${safe}__${mode}.fatbin"
  diag="$DIAGS/${phase}__${safe}__${mode}.ptx.txt"
  rm -f "$output" "$diag" "${diag}.stderr.txt"

  start_ns="$(date +%s%N)"
  set +e
  timeout --signal=KILL 20s "$HARNESS" "$input" "$mode" "$output" >"$out" 2>"$err"
  rc=$?
  set -e
  end_ns="$(date +%s%N)"

  output_size=""
  output_sha=""
  cu_rc=""
  marker=""
  if [[ -f "$output" ]]; then
    output_size="$(stat -c '%s' "$output")"
    output_sha="$(sha256sum "$output" | awk '{print $1}')"
    set +e
    timeout --signal=KILL 15s "$CUOBJDUMP" --dump-ptx "$output" >"$diag" 2>"${diag}.stderr.txt"
    cu_rc=$?
    set -e
    if grep -Eq '(^|[[:space:]])\.version[[:space:]]+[0-9]' "$diag" \
      && grep -Eq '(^|[[:space:]])\.target[[:space:]]+' "$diag"; then
      marker="YES"
    else
      marker="NO"
    fi
  else
    output=""
    diag=""
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$phase" "$case_name" "$mode" "$rc" \
    "${out#$ROOT/}" "${err#$ROOT/}" \
    "${output#$ROOT/}" "$output_size" "$output_sha" "$cu_rc" "$marker" \
    "${diag#$ROOT/}" >> "$RESULTS"
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$phase" "$case_name" "$mode" "$rc" "$((end_ns - start_ns))" \
    >> "$WORK/timing.tsv"
}

for candidate in sm_only ptx_only sm_and_ptx arch_sm80; do
  if [[ -f "$BASES/${candidate}.o" ]]; then
    run_case candidate "$BASES/${candidate}.o" heap "$candidate"
  fi
done

python3 - "$ROOT" "$RESULTS" "$BASES" "$CANON" <<'PY'
import csv
import hashlib
import json
import pathlib
import shutil
import sys

root = pathlib.Path(sys.argv[1])
results = pathlib.Path(sys.argv[2])
bases = pathlib.Path(sys.argv[3])
canon = pathlib.Path(sys.argv[4])
preferred = ["ptx_only", "sm_and_ptx", "arch_sm80", "sm_only"]
rows = {}
with results.open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle, delimiter="\t"):
        if row["phase"] == "candidate":
            rows[row["case"]] = row

def read_payload(row):
    text = (root / row["stdout"]).read_text(encoding="utf-8", errors="replace").strip()
    return json.loads(text.splitlines()[-1])

assessments = []
selected = None
for name in preferred:
    row = rows.get(name)
    if row is None:
        assessments.append({"name": name, "valid": False, "reason": "missing result row"})
        continue
    payload = read_payload(row)
    output = root / row["output"] if row["output"] else None
    valid = (
        int(row["rc"]) == 0
        and payload.get("create_result") == 0
        and payload.get("add_result") == 0
        and payload.get("size_result") == 0
        and payload.get("get_result") == 0
        and int(payload.get("fatbin_size", 0)) > 16
        and output is not None
        and output.is_file()
        and output.stat().st_size == int(payload["fatbin_size"])
        and row.get("cuobjdump_rc") == "0"
        and row.get("ptx_marker") == "YES"
    )
    item = {
        "name": name,
        "valid": valid,
        "row": row,
        "payload": payload,
        "input_ptx_marker": ".version" in (bases / f"{name}.input-cuobjdump-ptx.txt").read_text(encoding="utf-8", errors="replace"),
    }
    assessments.append(item)
    if valid and selected is None:
        selected = item

(canon / "candidate-assessment.json").write_text(
    json.dumps({"preferred_order": preferred, "assessments": assessments}, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
if selected is None:
    raise SystemExit("no candidate produced a non-empty, cuobjdump-visible PTX fatbin")

name = selected["name"]
object_path = bases / f"{name}.o"
output_path = root / selected["row"]["output"]
shutil.copy2(object_path, canon / "baseline-relocptx.o")
shutil.copy2(output_path, canon / "baseline-relocptx.fatbin")
shutil.copy2(bases / "kernel.cu", canon / "kernel.cu")
metadata = {
    "selected_candidate": name,
    "object_path": str(object_path.relative_to(root)),
    "object_size": object_path.stat().st_size,
    "object_sha256": hashlib.sha256(object_path.read_bytes()).hexdigest(),
    "fatbin_path": str(output_path.relative_to(root)),
    "fatbin_size": output_path.stat().st_size,
    "fatbin_sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
    "payload": selected["payload"],
    "row": selected["row"],
}
(canon / "selected-baseline.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(metadata, sort_keys=True))
PY

BASE_OBJECT="$CANON/baseline-relocptx.o"
BASE_FATBIN="$CANON/baseline-relocptx.fatbin"
readelf -h "$BASE_OBJECT" > "$CANON/readelf-header.txt"
readelf -S "$BASE_OBJECT" > "$CANON/readelf-sections.txt"
readelf -r "$BASE_OBJECT" > "$CANON/readelf-relocations.txt"
readelf -s "$BASE_OBJECT" > "$CANON/readelf-symbols.txt"
readelf -x __nv_relfatbin "$BASE_OBJECT" > "$CANON/readelf-relfatbin-hex.txt" 2>&1
"$CUOBJDUMP" --dump-ptx "$BASE_OBJECT" > "$CANON/input-cuobjdump-ptx.txt" 2> "$CANON/input-cuobjdump-ptx.stderr.txt"
"$CUOBJDUMP" --dump-ptx "$BASE_FATBIN" > "$CANON/output-cuobjdump-ptx.txt" 2> "$CANON/output-cuobjdump-ptx.stderr.txt"
sha256sum "$CANON"/* > "$CANON/SHA256SUMS.initial.txt"

for mode in heap guard-left guard-right; do
  run_case baseline "$BASE_OBJECT" "$mode" "baseline-relocptx.o"
done

python3 - "$ROOT" "$RESULTS" "$CANON/selected-baseline.json" <<'PY'
import csv
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
results = pathlib.Path(sys.argv[2])
selected = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
rows = []
with results.open(newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle, delimiter="\t"):
        if row["phase"] == "baseline":
            rows.append(row)
if {row["mode"] for row in rows} != {"heap", "guard-left", "guard-right"}:
    raise SystemExit("missing one or more baseline modes")
for row in rows:
    payload = json.loads((root / row["stdout"]).read_text(encoding="utf-8", errors="replace").strip().splitlines()[-1])
    if int(row["rc"]) != 0:
        raise SystemExit(f"baseline process failed: {row}")
    if not all(payload.get(key) == 0 for key in ("create_result", "add_result", "size_result", "get_result")):
        raise SystemExit(f"baseline API failure: {payload}")
    if int(payload.get("fatbin_size", 0)) <= 16:
        raise SystemExit(f"baseline remained empty: {payload}")
    if row.get("cuobjdump_rc") != "0" or row.get("ptx_marker") != "YES":
        raise SystemExit(f"baseline output lacks cuobjdump-visible PTX: {row}")
hashes = {row["output_sha256"] for row in rows}
if hashes != {selected["fatbin_sha256"]}:
    raise SystemExit(f"baseline output hashes diverged: {hashes} expected={selected['fatbin_sha256']}")
PY

python3 "$SRC/generate_relfatbin_corpus.py" \
  --object "$BASE_OBJECT" \
  --out "$CORPUS" \
  > "$WORK/corpus-generation.json"

while IFS= read -r -d '' input; do
  for mode in heap guard-left guard-right; do
    run_case matrix "$input" "$mode"
  done
done < <(find "$CORPUS" -maxdepth 1 -type f -name '*.o' -print0 | sort -z)

python3 - "$CORPUS/manifest.json" "$CORPUS" > "$WORK/valgrind-cases.txt" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
corpus = pathlib.Path(sys.argv[2])
selected = []
seen = set()

def add(entry):
    if entry["name"] not in seen:
        selected.append(entry["name"])
        seen.add(entry["name"])

for entry in manifest:
    if entry["name"] == "000-baseline-relocptx.o":
        add(entry)
for category, limit in (
    ("matched-negative-truncation", 7),
    ("elf-section-table-single-field", 7),
    ("relfatbin-section-header-single-field", 12),
    ("relfatbin-wrapper-single-field", 10),
    ("relfatbin-entry-single-field", 10),
    ("relfatbin-byte-bitflip", 8),
):
    count = 0
    for entry in manifest:
        if entry["category"] == category and count < limit:
            add(entry)
            count += 1
for name in selected[:55]:
    print(corpus / name)
PY

run_valgrind() {
  local input="$1"
  local case_name safe stem out err output vglog rc output_size output_sha
  case_name="$(basename "$input")"
  safe="$(sanitize "$case_name")"
  stem="$RUNS/valgrind__${safe}__heap"
  out="${stem}.stdout.json"
  err="${stem}.stderr.txt"
  output="$OUTPUTS/valgrind__${safe}__heap.fatbin"
  vglog="$VALGRIND/${safe}.memcheck.txt"
  rm -f "$output" "$vglog"
  set +e
  timeout --signal=KILL 45s \
    valgrind \
      --tool=memcheck \
      --error-exitcode=86 \
      --leak-check=no \
      --track-origins=yes \
      --num-callers=50 \
      --error-limit=no \
      --log-file="$vglog" \
      "$HARNESS" "$input" heap "$output" >"$out" 2>"$err"
  rc=$?
  set -e
  output_size=""
  output_sha=""
  if [[ -f "$output" ]]; then
    output_size="$(stat -c '%s' "$output")"
    output_sha="$(sha256sum "$output" | awk '{print $1}')"
  else
    output=""
  fi
  printf 'valgrind\t%s\theap\t%s\t%s\t%s\t%s\t%s\t%s\t\t\t%s\n' \
    "$case_name" "$rc" "${out#$ROOT/}" "${err#$ROOT/}" \
    "${output#$ROOT/}" "$output_size" "$output_sha" "${vglog#$ROOT/}" \
    >> "$RESULTS"
}

while IFS= read -r input; do
  [[ -n "$input" ]] || continue
  run_valgrind "$input"
done < "$WORK/valgrind-cases.txt"

python3 - "$ROOT" "$WORK" "$RESULTS" "$CORPUS/manifest.json" "$CANON/selected-baseline.json" <<'PY'
import csv
import json
import pathlib
import sys
from collections import Counter, defaultdict

root = pathlib.Path(sys.argv[1])
work = pathlib.Path(sys.argv[2])
results = pathlib.Path(sys.argv[3])
manifest = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
baseline = json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
manifest_by_name = {entry["name"]: entry for entry in manifest}

def read_payload(path):
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return None, "empty"
        return json.loads(text.splitlines()[-1]), None
    except Exception as exc:
        return None, str(exc)

def classify(row, payload):
    rc = int(row["rc"])
    if row["phase"] == "valgrind" and rc == 86:
        return "valgrind-memory-error"
    if rc in (124, 137):
        return "timeout-or-forced-kill"
    if rc != 0:
        return "signal-or-process-error"
    if payload is None:
        return "missing-json"
    if payload.get("create_result") != 0:
        return "create-error"
    if payload.get("add_result") != 0:
        return "clean-parser-error"
    if payload.get("size_result") != 0 or payload.get("get_result") != 0:
        return "post-add-api-error"
    if int(payload.get("fatbin_size", 0)) <= 16:
        return "accepted-empty-output"
    return "accepted-nonempty-output"

rows = []
with results.open(newline="", encoding="utf-8") as handle:
    for raw in csv.DictReader(handle, delimiter="\t"):
        payload, parse_error = read_payload(root / raw["stdout"])
        row = dict(raw)
        row["rc"] = int(raw["rc"])
        row["payload"] = payload
        row["stdout_parse_error"] = parse_error
        row["classification"] = classify(raw, payload)
        row["manifest"] = manifest_by_name.get(raw["case"])
        rows.append(row)

by_phase = defaultdict(Counter)
for row in rows:
    by_phase[row["phase"]][row["classification"]] += 1

baseline_rows = [row for row in rows if row["phase"] == "baseline"]
baseline_pass = (
    {row["mode"] for row in baseline_rows} == {"heap", "guard-left", "guard-right"}
    and all(row["classification"] == "accepted-nonempty-output" for row in baseline_rows)
    and {row["output_sha256"] for row in baseline_rows} == {baseline["fatbin_sha256"]}
    and all(row.get("cuobjdump_rc") == "0" and row.get("ptx_marker") == "YES" for row in baseline_rows)
)

matrix = [row for row in rows if row["phase"] == "matrix"]
valgrind = [row for row in rows if row["phase"] == "valgrind"]
process_anomalies = [
    row for row in matrix
    if row["classification"] in {
        "timeout-or-forced-kill",
        "signal-or-process-error",
        "missing-json",
        "post-add-api-error",
    }
]
memory_anomalies = [row for row in valgrind if row["classification"] == "valgrind-memory-error"]
valgrind_baseline = [row for row in valgrind if row["case"] == "000-baseline-relocptx.o"]
valgrind_baseline_clean = (
    len(valgrind_baseline) == 1
    and valgrind_baseline[0]["classification"] == "accepted-nonempty-output"
)

accepted = [row for row in matrix if row["classification"] == "accepted-nonempty-output"]
accepted_empty = [row for row in matrix if row["classification"] == "accepted-empty-output"]
accepted_different = [row for row in accepted if row.get("output_sha256") != baseline["fatbin_sha256"]]
accepted_unparseable = [
    row for row in accepted
    if row.get("cuobjdump_rc") not in ("", "0") or row.get("ptx_marker") != "YES"
]

groups = defaultdict(dict)
for row in matrix:
    groups[row["case"]][row["mode"]] = {
        "classification": row["classification"],
        "output_sha256": row.get("output_sha256", ""),
        "ptx_marker": row.get("ptx_marker", ""),
    }
divergent = {}
for case, modes in groups.items():
    fingerprints = {
        (value["classification"], value["output_sha256"], value["ptx_marker"])
        for value in modes.values()
    }
    if len(fingerprints) > 1:
        divergent[case] = modes

if not baseline_pass:
    decision = "BLOCKED_BASELINE_NOT_AUTHENTICALLY_NONEMPTY"
elif process_anomalies or memory_anomalies:
    decision = "UNRESOLVED_MEMORY_OR_PROCESS_SIGNAL_REQUIRES_CAUSAL_REPLAY"
else:
    decision = "NEGATIVE_TARGETED_RELFATBIN_MATRIX_NO_MEMORY_SAFETY_SIGNAL"

def compact(row):
    return {
        key: row.get(key)
        for key in (
            "phase", "case", "mode", "rc", "classification", "payload",
            "stdout", "stderr", "output", "output_size", "output_sha256",
            "cuobjdump_rc", "ptx_marker", "diagnostic", "manifest",
        )
    }

summary = {
    "instruction_version": "v2.0-KM1",
    "target": "NVIDIA CUDA nvFatbin 13.5.76 nvFatbinAddReloc",
    "root_key": "NVFATBIN-13.5.76-ADDRELOC-ELF-SIZE-OFFSET-TO-HOST-MEMORY-CORRUPTION",
    "decision": decision,
    "promotable": False,
    "baseline_pass": baseline_pass,
    "baseline": baseline,
    "valgrind_baseline_clean": valgrind_baseline_clean,
    "corpus_cases": len(manifest),
    "total_runs": len(rows),
    "classifications_by_phase": {
        phase: dict(sorted(counter.items()))
        for phase, counter in sorted(by_phase.items())
    },
    "process_anomalies": [compact(row) for row in process_anomalies],
    "memory_anomalies": [compact(row) for row in memory_anomalies],
    "accepted_nonempty_runs": len(accepted),
    "accepted_empty_runs": len(accepted_empty),
    "accepted_different_output_runs": len(accepted_different),
    "accepted_unparseable_output_runs": len(accepted_unparseable),
    "accepted_different_output_examples": [compact(row) for row in accepted_different[:30]],
    "accepted_unparseable_output_examples": [compact(row) for row in accepted_unparseable[:30]],
    "divergent_cases": divergent,
    "promotion_blockers": [
        "No demonstrated privilege gain or protected confidentiality/integrity/availability effect.",
        "Crash-only, timeout-only, or permissive parser behavior would be insufficient.",
        "Current Intigriti scope and fresh public/internal duplicate gates remain required after any causal signal.",
    ],
    "notes": [
        "The canonical baseline was accepted only after nvFatbinAddReloc produced a fatbin larger than the 16-byte empty header.",
        "The canonical output had cuobjdump-visible PTX and was identical across heap and both guard-page alignments.",
        "Mutated-input acceptance or output differences are parser behavior leads, not vulnerabilities by themselves.",
        "No REPORT_READY claim is made.",
    ],
}
(work / "SUMMARY.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
(work / "ENRICHED_RESULTS.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n", encoding="utf-8")
lines = [
    "INSTRUCTION_VERSION=v2.0-KM1",
    f"TARGET={summary['target']}",
    f"DECISION={decision}",
    "PROMOTABLE=NO",
    f"BASELINE_PASS={'YES' if baseline_pass else 'NO'}",
    f"BASELINE_VARIANT={baseline['selected_candidate']}",
    f"BASELINE_FATBIN_SIZE={baseline['fatbin_size']}",
    f"BASELINE_FATBIN_SHA256={baseline['fatbin_sha256']}",
    f"VALGRIND_BASELINE_CLEAN={'YES' if valgrind_baseline_clean else 'NO'}",
    f"CORPUS_CASES={len(manifest)}",
    f"TOTAL_RUNS={len(rows)}",
    f"PROCESS_ANOMALIES={len(process_anomalies)}",
    f"MEMORY_ANOMALIES={len(memory_anomalies)}",
    f"ACCEPTED_NONEMPTY_RUNS={len(accepted)}",
    f"ACCEPTED_EMPTY_RUNS={len(accepted_empty)}",
    f"ACCEPTED_DIFFERENT_OUTPUT_RUNS={len(accepted_different)}",
    f"ACCEPTED_UNPARSEABLE_OUTPUT_RUNS={len(accepted_unparseable)}",
    f"DIVERGENT_CASES={len(divergent)}",
    "CANONICAL_REPORT_FOLDER_CREATED=NO",
    "REPORT_READY_STATUS=NOT_ATTESTED",
]
(work / "SESSION_RESULT.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(json.dumps({"decision": decision, "summary": str(work / "SUMMARY.json")}, sort_keys=True))
PY

find "$WORK" -type f ! -name SHA256SUMS.txt -print0 \
  | sort -z \
  | xargs -0 sha256sum \
  > "$WORK/SHA256SUMS.txt"

cat "$WORK/SESSION_RESULT.txt"
