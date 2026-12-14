#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(git rev-parse --show-toplevel)"
REPLICA="${REPLICA:-primary}"
WORK="$ROOT/evidence/nvfatbin13576-addreloc-v3-$REPLICA"
SRC="$ROOT/research/nvfatbin13576-addreloc"
BASE="$WORK/baseline"
CASES="$WORK/cases"
RUNS="$WORK/runs"
VALGRIND_DIR="$WORK/valgrind"
GDB_DIR="$WORK/gdb"
RESULTS="$WORK/results.tsv"

rm -rf "$WORK"
mkdir -p "$WORK/provenance" "$BASE" "$CASES" "$RUNS" "$VALGRIND_DIR" "$GDB_DIR"
exec > >(tee "$WORK/workflow.stdout.log") 2> >(tee "$WORK/workflow.stderr.log" >&2)
ulimit -c 0 || true

printf 'phase\tcase\tvalue\tmode\trepetition\ttail_bytes\trc\tstdout\tstderr\toutput\toutput_size\toutput_sha256\ttime_log\tdiagnostic\n' > "$RESULTS"

CUDA_ROOT=/usr/local/cuda-13.5
NVCC="$CUDA_ROOT/bin/nvcc"
CUOBJDUMP="$CUDA_ROOT/bin/cuobjdump"
HEADER="$(find "$CUDA_ROOT" -type f -name nvFatbin.h -print -quit)"
LIBRARY="$(find "$CUDA_ROOT" -type f -name 'libnvfatbin.so.*' -print | sort -V | tail -n 1)"
[[ -x "$NVCC" ]] || { echo "missing nvcc" >&2; exit 20; }
[[ -x "$CUOBJDUMP" ]] || { echo "missing cuobjdump" >&2; exit 21; }
[[ -f "$HEADER" ]] || { echo "missing nvFatbin.h" >&2; exit 22; }
[[ -f "$LIBRARY" ]] || { echo "missing libnvfatbin" >&2; exit 23; }

INCLUDE_DIR="$(dirname "$HEADER")"
LIB_DIR="$(dirname "$LIBRARY")"
HARNESS="$WORK/addreloc_harness_v3"
BASE_OBJECT="$BASE/baseline-relocptx.o"
BASE_FATBIN="$BASE/baseline-relocptx.fatbin"

{
  date -u +'%Y-%m-%dT%H:%M:%SZ'
  printf 'REPLICA=%s\n' "$REPLICA"
  uname -a
  cat /etc/os-release
  git rev-parse HEAD
  git status --short
  ulimit -a
} > "$WORK/provenance/environment.txt"

{
  printf 'CUDA_ROOT=%s\nNVCC=%s\nCUOBJDUMP=%s\nHEADER=%s\nLIBRARY=%s\n' \
    "$CUDA_ROOT" "$NVCC" "$CUOBJDUMP" "$HEADER" "$LIBRARY"
  "$NVCC" --version
  "$CUOBJDUMP" --version || true
  dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' \
    libnvfatbin-13-5 libnvfatbin-dev-13-5 cuda-nvcc-13-5 cuda-cuobjdump-13-5
} > "$WORK/provenance/product.txt"
sha256sum "$NVCC" "$CUOBJDUMP" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.sha256"
file "$NVCC" "$CUOBJDUMP" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.txt"
readelf -n "$LIBRARY" > "$WORK/provenance/libnvfatbin.notes.txt" 2>&1 || true
readelf -d "$LIBRARY" > "$WORK/provenance/libnvfatbin.dynamic.txt" 2>&1 || true

cat > "$BASE/kernel.cu" <<'CU'
extern "C" __device__ __noinline__ int nvfatbin_device_probe(int value) {
    return value ^ 0x5a5a5a5a;
}
extern "C" __global__ void nvfatbin_reloc_probe(int* value) {
    if (value != nullptr) *value = nvfatbin_device_probe(*value);
}
CU

"$NVCC" --device-c --std=c++17 \
  --generate-code=arch=compute_80,code=compute_80 \
  -Xcompiler=-fPIC -o "$BASE_OBJECT" "$BASE/kernel.cu"

c++ -std=c++17 -O0 -g3 -fno-omit-frame-pointer -Wall -Wextra \
  -I"$INCLUDE_DIR" "$SRC/harness_v3.cpp" \
  -L"$LIB_DIR" -Wl,-rpath,"$LIB_DIR" -lnvfatbin -o "$HARNESS"

file "$BASE_OBJECT" "$HARNESS" > "$BASE/file.txt"
sha256sum "$BASE/kernel.cu" "$BASE_OBJECT" "$HARNESS" > "$BASE/SHA256SUMS.initial.txt"
readelf -h "$BASE_OBJECT" > "$BASE/readelf-header.txt"
readelf -S "$BASE_OBJECT" > "$BASE/readelf-sections.txt"
readelf -x __nv_relfatbin "$BASE_OBJECT" > "$BASE/readelf-relfatbin-hex.txt"
"$CUOBJDUMP" --dump-ptx "$BASE_OBJECT" > "$BASE/input-cuobjdump-ptx.txt" 2> "$BASE/input-cuobjdump-ptx.stderr.txt"

set +e
"$HARNESS" "$BASE_OBJECT" heap-exact 0 "$BASE_FATBIN" > "$BASE/baseline.stdout.json" 2> "$BASE/baseline.stderr.txt"
BASE_RC=$?
set -e
printf '%s\n' "$BASE_RC" > "$BASE/baseline.rc"
[[ "$BASE_RC" -eq 0 ]] || { echo "baseline harness failed rc=$BASE_RC" >&2; exit 24; }
jq -e '.create_result==0 and .add_result==0 and .size_result==0 and .get_result==0 and .fatbin_size>16' "$BASE/baseline.stdout.json" >/dev/null
"$CUOBJDUMP" --dump-ptx "$BASE_FATBIN" > "$BASE/output-cuobjdump-ptx.txt" 2> "$BASE/output-cuobjdump-ptx.stderr.txt"
grep -Eq '(^|[[:space:]])\.version[[:space:]]+[0-9]' "$BASE/output-cuobjdump-ptx.txt"
grep -Eq '(^|[[:space:]])\.target[[:space:]]+' "$BASE/output-cuobjdump-ptx.txt"
sha256sum "$BASE_OBJECT" "$BASE_FATBIN" > "$BASE/canonical.sha256"

python3 "$SRC/generate_datasize_cases.py" --object "$BASE_OBJECT" --out "$CASES" > "$WORK/case-generation.json"

sanitize() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'; }
value_for_case() {
  local name="$(basename "$1")"
  printf '%s' "$name" | sed -E 's/^data-size-([0-9a-f]{16})\.o$/0x\1/'
}
tail_for_value() {
  case "$1" in
    0x0000000000010000) echo 131072 ;;
    0x0000000000100000) echo 2097152 ;;
    0x0000000001000000) echo 18874368 ;;
    *) echo 0 ;;
  esac
}

run_case() {
  local phase="$1" input="$2" mode="$3" repetition="$4" tail_bytes="$5"
  local case_name value safe stem out err output timelog rc output_size output_sha
  case_name="$(basename "$input")"
  value="$(value_for_case "$input")"
  safe="$(sanitize "$case_name")"
  stem="$RUNS/${phase}__${safe}__${mode}__r${repetition}"
  out="${stem}.stdout.json"
  err="${stem}.stderr.txt"
  output="${stem}.fatbin"
  timelog="${stem}.time.txt"
  rm -f "$out" "$err" "$output" "$timelog"
  set +e
  (
    ulimit -v 131072
    timeout --signal=KILL 20s /usr/bin/time -v -o "$timelog" \
      "$HARNESS" "$input" "$mode" "$tail_bytes" "$output"
  ) >"$out" 2>"$err"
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
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n' \
    "$phase" "$case_name" "$value" "$mode" "$repetition" "$tail_bytes" "$rc" \
    "${out#$ROOT/}" "${err#$ROOT/}" "${output#$ROOT/}" "$output_size" "$output_sha" "${timelog#$ROOT/}" \
    >> "$RESULTS"
}

for input in "$CASES"/*.o; do
  value="$(value_for_case "$input")"
  for repetition in 1 2 3; do
    run_case matrix "$input" heap-exact "$repetition" 0
    run_case matrix "$input" guard-right "$repetition" 0
  done
  tail_bytes="$(tail_for_value "$value")"
  if [[ "$tail_bytes" -gt 0 ]]; then
    for mode in tail-zero tail-aa tail-55 tail-seq; do
      for repetition in 1 2 3; do
        run_case matrix "$input" "$mode" "$repetition" "$tail_bytes"
      done
    done
  fi
done

run_valgrind() {
  local input="$1" mode="$2" tail_bytes="$3"
  local case_name value safe stem out err output log rc
  case_name="$(basename "$input")"; value="$(value_for_case "$input")"; safe="$(sanitize "$case_name")"
  stem="$RUNS/valgrind__${safe}__${mode}"
  out="${stem}.stdout.json"; err="${stem}.stderr.txt"; output="${stem}.fatbin"; log="$VALGRIND_DIR/${safe}__${mode}.memcheck.txt"
  rm -f "$out" "$err" "$output" "$log"
  set +e
  timeout --signal=KILL 90s valgrind \
    --tool=memcheck --error-exitcode=86 --leak-check=no --track-origins=yes \
    --num-callers=60 --error-limit=no --read-var-info=yes --log-file="$log" \
    "$HARNESS" "$input" "$mode" "$tail_bytes" "$output" >"$out" 2>"$err"
  rc=$?
  set -e
  printf 'valgrind\t%s\t%s\t%s\t1\t%s\t%s\t%s\t%s\t%s\t\t\t\t\t%s\n' \
    "$case_name" "$value" "$mode" "$tail_bytes" "$rc" \
    "${out#$ROOT/}" "${err#$ROOT/}" "${log#$ROOT/}" >> "$RESULTS"
}

for hex in 0000000000010000 0000000000100000 0000000001000000; do
  input="$CASES/data-size-${hex}.o"
  run_valgrind "$input" heap-exact 0
  run_valgrind "$input" tail-zero "$(tail_for_value "0x$hex")"
done

run_gdb() {
  local input="$1" mode="$2" tail_bytes="$3"
  local case_name safe log rc
  case_name="$(basename "$input")"; safe="$(sanitize "$case_name")"; log="$GDB_DIR/${safe}__${mode}.txt"
  set +e
  timeout --signal=KILL 60s gdb -q -batch \
    -ex 'set pagination off' -ex 'set confirm off' -ex 'set print thread-events off' \
    -ex run -ex 'thread apply all bt full' -ex 'info registers' -ex 'info sharedlibrary' \
    --args "$HARNESS" "$input" "$mode" "$tail_bytes" - >"$log" 2>&1
  rc=$?
  set -e
  printf '%s\n' "$rc" > "${log}.rc"
}
run_gdb "$CASES/data-size-0000000000010000.o" guard-right 0
run_gdb "$CASES/data-size-0000000000100000.o" guard-right 0

python3 - "$ROOT" "$WORK" "$RESULTS" "$CASES/manifest.json" <<'PY'
import csv, json, pathlib, re, sys
from collections import Counter, defaultdict
root=pathlib.Path(sys.argv[1]); work=pathlib.Path(sys.argv[2]); results=pathlib.Path(sys.argv[3]); manifest=json.loads(pathlib.Path(sys.argv[4]).read_text())
rows=[]
def payload(path):
    try:
        text=path.read_text(errors='replace').strip()
        return json.loads(text.splitlines()[-1]) if text else None
    except Exception: return None
with results.open(newline='',encoding='utf-8') as f:
    for raw in csv.DictReader(f,delimiter='\t'):
        row=dict(raw); row['rc']=int(raw['rc']); row['tail_bytes']=int(raw['tail_bytes']); row['repetition']=int(raw['repetition']); row['payload']=payload(root/raw['stdout']); rows.append(row)
normal=[r for r in rows if r['phase']=='matrix']; vg=[r for r in rows if r['phase']=='valgrind']
by=defaultdict(Counter)
for r in normal: by[(r['value'],r['mode'])][r['rc']]+=1

def all_rc(value,mode,rc): return by[(value,mode)][rc]==3 and sum(by[(value,mode)].values())==3
candidates=['0x0000000000010000','0x0000000000100000','0x0000000001000000']
guard_segv={v:all_rc(v,'guard-right',139) for v in candidates}
tail_return={v:all(all_rc(v,m,0) for m in ['tail-zero','tail-aa','tail-55','tail-seq']) for v in candidates}
tail_empty={}
for v in candidates:
    relevant=[r for r in normal if r['value']==v and r['mode'].startswith('tail-')]
    tail_empty[v]=len(relevant)==12 and all(r['payload'] and r['payload'].get('add_result')==0 and r['payload'].get('fatbin_size')==16 for r in relevant)
vg_summary=[]
for r in vg:
    log=root/r['diagnostic']; text=log.read_text(errors='replace') if log.exists() else ''
    errors=0
    m=re.search(r'ERROR SUMMARY: (\d+) errors',text)
    if m: errors=int(m.group(1))
    vg_summary.append({**r,'invalid_read':'Invalid read' in text,'invalid_write':'Invalid write' in text,'libnvfatbin':'libnvfatbin.so.13.5.76' in text,'error_summary':errors})
vg_heap={v:next((x for x in vg_summary if x['value']==v and x['mode']=='heap-exact'),None) for v in candidates}
vg_tail={v:next((x for x in vg_summary if x['value']==v and x['mode']=='tail-zero'),None) for v in candidates}
valgrind_invalid=all(vg_heap[v] and vg_heap[v]['invalid_read'] and vg_heap[v]['libnvfatbin'] and vg_heap[v]['error_summary']>0 for v in candidates)
valgrind_tail_clean=all(vg_tail[v] and not vg_tail[v]['invalid_read'] and not vg_tail[v]['invalid_write'] and vg_tail[v]['error_summary']==0 for v in candidates)
gdb={}
for v in candidates[:2]:
    name=f"data-size-{v[2:]}.o__guard-right.txt"; path=work/'gdb'/name; text=path.read_text(errors='replace') if path.exists() else ''
    gdb[v]={'path':str(path.relative_to(root)) if path.exists() else '', 'sigsegv':'Program received signal SIGSEGV' in text, 'libnvfatbin':'libnvfatbin' in text}
gdb_confirmed=all(x['sigsegv'] and x['libnvfatbin'] for x in gdb.values())
baseline=json.loads((work/'baseline'/'baseline.stdout.json').read_text())
baseline_ok=baseline.get('add_result')==0 and baseline.get('fatbin_size',0)>16
technical=baseline_ok and all(guard_segv.values()) and all(tail_return.values()) and all(tail_empty.values()) and valgrind_invalid and valgrind_tail_clean and gdb_confirmed
decision='VALIDATED_OUT_OF_BOUNDS_READ_WITH_PROCESS_TERMINATION__BOUNTY_IMPACT_NOT_ESTABLISHED' if technical else 'UNRESOLVED_CALLER_SIZE_BOUNDARY_SIGNAL'
summary={'instruction_version':'v2.0-KM1','replica':work.name.rsplit('-',1)[-1],'target':'NVIDIA CUDA nvFatbin 13.5.76 nvFatbinAddReloc','root_key':'NVFATBIN-13.5.76-ADDRELOC-RELFATBIN-DATASIZE-OOB-READ','decision':decision,'technical_validation':technical,'promotable':False,'baseline_ok':baseline_ok,'guard_sigsegv_3_of_3':guard_segv,'mapped_tail_returned_3_of_3_each_pattern':tail_return,'mapped_tail_empty_output':tail_empty,'valgrind_invalid_read_all_candidates':valgrind_invalid,'valgrind_tail_controls_clean':valgrind_tail_clean,'gdb_confirmed':gdb_confirmed,'gdb':gdb,'normal_counts':{f'{k[0]}::{k[1]}':dict(v) for k,v in sorted(by.items())},'valgrind':vg_summary,'limitations':['No demonstrated privilege gain or protected confidentiality/integrity/availability impact beyond the invoking process.','Current NVIDIA program excludes crash-only results and requires privilege gain.','No CVSS or report promotion is justified until a realistic higher-authority consumer and protected effect are demonstrated.'],'report_folder_created':False,'report_ready_status':'NOT_ATTESTED'}
(work/'SUMMARY.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n'); (work/'RESULTS.json').write_text(json.dumps(rows,indent=2,sort_keys=True)+'\n')
lines=['INSTRUCTION_VERSION=v2.0-KM1',f'REPLICA={summary["replica"]}',f'DECISION={decision}',f'TECHNICAL_VALIDATION={"YES" if technical else "NO"}','PROMOTABLE=NO',f'BASELINE_OK={"YES" if baseline_ok else "NO"}',f'VALGRIND_INVALID_READ={"YES" if valgrind_invalid else "NO"}',f'VALGRIND_TAIL_CONTROLS_CLEAN={"YES" if valgrind_tail_clean else "NO"}',f'GDB_CONFIRMED={"YES" if gdb_confirmed else "NO"}','CANONICAL_REPORT_FOLDER_CREATED=NO','REPORT_READY_STATUS=NOT_ATTESTED']
(work/'SESSION_RESULT.txt').write_text('\n'.join(lines)+'\n'); print('\n'.join(lines))
PY

find "$WORK" -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum > "$WORK/SHA256SUMS.txt"
cat "$WORK/SESSION_RESULT.txt"
