#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(git rev-parse --show-toplevel)"
WORK="$ROOT/evidence/nvfatbin13576-addreloc"
SRC="$ROOT/research/nvfatbin13576-addreloc"
CORPUS="$WORK/corpus"
RUNS="$WORK/runs"
RESULTS="$WORK/results.tsv"
rm -rf "$WORK"
mkdir -p "$WORK/provenance" "$WORK/baseline" "$CORPUS" "$RUNS" "$WORK/valgrind"
exec > >(tee "$WORK/workflow.stdout.log") 2> >(tee "$WORK/workflow.stderr.log" >&2)
ulimit -c 0 || true
printf 'phase\tcase\tmode\trc\tstdout\tstderr\tdiagnostic\n' > "$RESULTS"
printf 'phase\tcase\tmode\trc\telapsed_ns\n' > "$WORK/timing.tsv"

{
  date -u +'%Y-%m-%dT%H:%M:%SZ'
  uname -a
  cat /etc/os-release
  git rev-parse HEAD
  git status --short
} > "$WORK/provenance/environment.txt"

CUDA_ROOT=/usr/local/cuda-13.5
NVCC="$CUDA_ROOT/bin/nvcc"
HEADER="$(find "$CUDA_ROOT" -type f -name nvFatbin.h -print -quit)"
LIBRARY="$(find "$CUDA_ROOT" -type f -name 'libnvfatbin.so.*' -print | sort -V | tail -n 1)"
[[ -x "$NVCC" ]] || { echo "missing nvcc" >&2; exit 20; }
[[ -f "$HEADER" ]] || { echo "missing nvFatbin.h" >&2; exit 21; }
[[ -f "$LIBRARY" ]] || { echo "missing libnvfatbin" >&2; exit 22; }
INCLUDE_DIR="$(dirname "$HEADER")"
LIB_DIR="$(dirname "$LIBRARY")"
HARNESS="$WORK/addreloc_harness"
BASE_OBJECT="$WORK/baseline/baseline.o"
BASE_ARCHIVE="$WORK/baseline/baseline.a"

{
  printf 'CUDA_ROOT=%s\nNVCC=%s\nHEADER=%s\nLIBRARY=%s\n' "$CUDA_ROOT" "$NVCC" "$HEADER" "$LIBRARY"
  "$NVCC" --version
  dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Status}\n' libnvfatbin-13-5 libnvfatbin-dev-13-5 cuda-nvcc-13-5
  apt-cache policy libnvfatbin-13-5 libnvfatbin-dev-13-5 cuda-nvcc-13-5
} > "$WORK/provenance/product.txt"
sha256sum "$NVCC" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.sha256"
file "$NVCC" "$HEADER" "$LIBRARY" > "$WORK/provenance/product-files.txt"
readelf -d "$LIBRARY" > "$WORK/provenance/libnvfatbin.dynamic.txt" 2>&1 || true
readelf -n "$LIBRARY" > "$WORK/provenance/libnvfatbin.notes.txt" 2>&1 || true

cat > "$WORK/baseline/kernel.cu" <<'CU'
extern "C" __device__ int nvfatbin_device_probe(int value) {
    return value ^ 0x5a5a5a5a;
}
extern "C" __global__ void nvfatbin_reloc_probe(int* value) {
    if (value != nullptr) *value = nvfatbin_device_probe(*value);
}
CU

"$NVCC" --device-c --std=c++17 --generate-code=arch=compute_80,code=sm_80 \
  -Xcompiler=-fPIC -o "$BASE_OBJECT" "$WORK/baseline/kernel.cu"
ar rcs "$BASE_ARCHIVE" "$BASE_OBJECT"
file "$BASE_OBJECT" "$BASE_ARCHIVE" > "$WORK/baseline/file.txt"
readelf -h "$BASE_OBJECT" > "$WORK/baseline/readelf-header.txt"
readelf -S "$BASE_OBJECT" > "$WORK/baseline/readelf-sections.txt"
readelf -r "$BASE_OBJECT" > "$WORK/baseline/readelf-relocations.txt"
readelf -s "$BASE_OBJECT" > "$WORK/baseline/readelf-symbols.txt"
sha256sum "$WORK/baseline/kernel.cu" "$BASE_OBJECT" "$BASE_ARCHIVE" > "$WORK/baseline/SHA256SUMS.txt"
if command -v cuobjdump >/dev/null 2>&1; then
  cuobjdump --dump-elf "$BASE_OBJECT" > "$WORK/baseline/cuobjdump-elf.txt" 2>&1 || true
fi

c++ -std=c++17 -O0 -g3 -fno-omit-frame-pointer -Wall -Wextra \
  -I"$INCLUDE_DIR" "$SRC/harness.cpp" -L"$LIB_DIR" \
  -Wl,-rpath,"$LIB_DIR" -lnvfatbin -o "$HARNESS"
sha256sum "$HARNESS" > "$WORK/provenance/harness.sha256"
file "$HARNESS" > "$WORK/provenance/harness.file.txt"
ldd "$HARNESS" > "$WORK/provenance/harness.ldd.txt"

sanitize() { printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'; }
run_case() {
  local phase="$1" input="$2" mode="$3"
  local case_name safe stem out err start_ns end_ns rc
  case_name="$(basename "$input")"; safe="$(sanitize "$case_name")"
  stem="$RUNS/${phase}__${safe}__${mode}"
  out="${stem}.stdout.json"; err="${stem}.stderr.txt"
  start_ns="$(date +%s%N)"
  set +e
  timeout --signal=KILL 15s "$HARNESS" "$input" "$mode" >"$out" 2>"$err"
  rc=$?
  set -e
  end_ns="$(date +%s%N)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t\n' "$phase" "$case_name" "$mode" "$rc" "${out#$ROOT/}" "${err#$ROOT/}" >> "$RESULTS"
  printf '%s\t%s\t%s\t%s\t%s\n' "$phase" "$case_name" "$mode" "$rc" "$((end_ns-start_ns))" >> "$WORK/timing.tsv"
}

for mode in heap guard-left guard-right; do run_case baseline "$BASE_OBJECT" "$mode"; done
python3 - "$RESULTS" "$ROOT" <<'PY'
import csv, json, pathlib, sys
rows=[]; root=pathlib.Path(sys.argv[2])
with pathlib.Path(sys.argv[1]).open(newline='',encoding='utf-8') as f:
    for row in csv.DictReader(f,delimiter='\t'):
        if row['phase']=='baseline' and row['case']=='baseline.o': rows.append(row)
if {r['mode'] for r in rows}!={'heap','guard-left','guard-right'}: raise SystemExit('missing baseline mode')
for row in rows:
    if int(row['rc'])!=0: raise SystemExit(f'baseline process failed: {row}')
    payload=json.loads((root/row['stdout']).read_text())
    if payload.get('create_result')!=0 or payload.get('add_result')!=0:
        raise SystemExit(f'baseline AddReloc rejected: {payload}')
PY

python3 "$SRC/generate_corpus.py" --object "$BASE_OBJECT" --archive "$BASE_ARCHIVE" --out "$CORPUS" > "$WORK/corpus-generation.json"
while IFS= read -r -d '' input; do
  for mode in heap guard-left guard-right; do run_case matrix "$input" "$mode"; done
done < <(find "$CORPUS" -maxdepth 1 -type f ! -name manifest.json -print0 | sort -z)

python3 - "$CORPUS/manifest.json" "$CORPUS" > "$WORK/valgrind-cases.txt" <<'PY'
import json,pathlib,sys
items=json.loads(pathlib.Path(sys.argv[1]).read_text()); corpus=pathlib.Path(sys.argv[2]); out=[]; seen=set()
def add(e):
    if e['name'] not in seen: out.append(e['name']); seen.add(e['name'])
for e in items:
    if e['name']=='000-baseline-object.o': add(e)
for cat,limit in [('matched-negative-truncation',5),('elf-header-single-field',10),('section-header-single-field',8),('archive-matched-negative-truncation',3),('archive-header-single-field',4)]:
    n=0
    for e in items:
        if e['category']==cat and n<limit: add(e); n+=1
for name in out[:31]: print(corpus/name)
PY

run_valgrind() {
  local input="$1" case_name safe stem out err vglog rc
  case_name="$(basename "$input")"; safe="$(sanitize "$case_name")"
  stem="$RUNS/valgrind__${safe}__heap"; out="${stem}.stdout.json"; err="${stem}.stderr.txt"; vglog="$WORK/valgrind/${safe}.memcheck.txt"
  set +e
  timeout --signal=KILL 35s valgrind --tool=memcheck --error-exitcode=86 --leak-check=no \
    --track-origins=yes --num-callers=40 --error-limit=no --log-file="$vglog" \
    "$HARNESS" "$input" heap >"$out" 2>"$err"
  rc=$?
  set -e
  printf 'valgrind\t%s\theap\t%s\t%s\t%s\t%s\n' "$case_name" "$rc" "${out#$ROOT/}" "${err#$ROOT/}" "${vglog#$ROOT/}" >> "$RESULTS"
}
while IFS= read -r input; do [[ -n "$input" ]] && run_valgrind "$input"; done < "$WORK/valgrind-cases.txt"

python3 - "$ROOT" "$WORK" "$RESULTS" "$CORPUS/manifest.json" <<'PY'
import csv,json,pathlib,sys
from collections import Counter,defaultdict
root=pathlib.Path(sys.argv[1]); work=pathlib.Path(sys.argv[2]); results=pathlib.Path(sys.argv[3]); manifest=json.loads(pathlib.Path(sys.argv[4]).read_text())
by_name={e['name']:e for e in manifest}; rows=[]
def read_payload(p):
    try:
        text=p.read_text(errors='replace').strip()
        return (json.loads(text.splitlines()[-1]),None) if text else (None,'empty')
    except Exception as e: return None,str(e)
def classify(row,payload):
    rc=int(row['rc'])
    if row['phase']=='valgrind' and rc==86: return 'valgrind-memory-error'
    if rc in (124,137): return 'timeout-or-forced-kill'
    if rc!=0: return 'signal-or-process-error'
    if payload is None: return 'missing-json'
    if payload.get('create_result')!=0: return 'create-error'
    return 'accepted' if payload.get('add_result')==0 else 'clean-parser-error'
with results.open(newline='',encoding='utf-8') as f:
    for raw in csv.DictReader(f,delimiter='\t'):
        payload,err=read_payload(root/raw['stdout']); row=dict(raw); row['rc']=int(raw['rc']); row['payload']=payload; row['stdout_parse_error']=err; row['classification']=classify(raw,payload); row['manifest']=by_name.get(raw['case']); rows.append(row)
phases=defaultdict(Counter)
for r in rows: phases[r['phase']][r['classification']]+=1
base=[r for r in rows if r['phase']=='baseline' and r['case']=='baseline.o']
baseline_pass={r['mode'] for r in base}=={'heap','guard-left','guard-right'} and all(r['classification']=='accepted' for r in base)
primary=[r for r in rows if r['phase']=='matrix']; vg=[r for r in rows if r['phase']=='valgrind']
proc=[r for r in primary if r['classification'] in {'timeout-or-forced-kill','signal-or-process-error','missing-json'}]
mem=[r for r in vg if r['classification']=='valgrind-memory-error']
accepted=[r for r in primary if r['classification']=='accepted' and r['case'] not in {'000-baseline-object.o','001-baseline-archive.a'}]
groups=defaultdict(dict)
for r in primary: groups[r['case']][r['mode']]=r['classification']
divergent={k:v for k,v in groups.items() if len(set(v.values()))>1}
vgbase=[r for r in vg if r['case']=='000-baseline-object.o']; vgclean=len(vgbase)==1 and vgbase[0]['classification']=='accepted'
if not baseline_pass: decision='BLOCKED_BASELINE_NOT_AUTHENTICALLY_ACCEPTED'
elif proc or mem: decision='UNRESOLVED_MEMORY_OR_PROCESS_SIGNAL_REQUIRES_CAUSAL_REPLAY'
else: decision='NEGATIVE_MATRIX_NO_MEMORY_SAFETY_SIGNAL'
def compact(r): return {k:r.get(k) for k in ['phase','case','mode','rc','classification','payload','stdout','stderr','diagnostic','manifest']}
summary={'instruction_version':'v2.0-KM1','target':'NVIDIA CUDA nvFatbin 13.5.76 nvFatbinAddReloc','root_key':'NVFATBIN-13.5.76-ADDRELOC-ELF-SIZE-OFFSET-TO-HOST-MEMORY-CORRUPTION','decision':decision,'promotable':False,'baseline_pass':baseline_pass,'valgrind_baseline_clean':vgclean,'corpus_cases':len(manifest),'total_runs':len(rows),'classifications_by_phase':{p:dict(sorted(c.items())) for p,c in sorted(phases.items())},'process_anomalies':[compact(r) for r in proc],'memory_anomalies':[compact(r) for r in mem],'accepted_mutations':[compact(r) for r in accepted],'divergent_cases':divergent,'promotion_blockers':['No demonstrated privilege gain or protected confidentiality/integrity/availability effect.','Crash-only, timeout-only, or permissive-parser behavior is insufficient.','Fresh scope and duplicate gates remain required after any causal signal.']}
(work/'SUMMARY.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n'); (work/'ENRICHED_RESULTS.json').write_text(json.dumps(rows,indent=2,sort_keys=True)+'\n')
lines=['INSTRUCTION_VERSION=v2.0-KM1',f'TARGET={summary["target"]}',f'DECISION={decision}','PROMOTABLE=NO',f'BASELINE_PASS={"YES" if baseline_pass else "NO"}',f'VALGRIND_BASELINE_CLEAN={"YES" if vgclean else "NO"}',f'CORPUS_CASES={len(manifest)}',f'TOTAL_RUNS={len(rows)}',f'PROCESS_ANOMALIES={len(proc)}',f'MEMORY_ANOMALIES={len(mem)}',f'ACCEPTED_MUTATIONS={len(accepted)}',f'DIVERGENT_CASES={len(divergent)}','CANONICAL_REPORT_FOLDER_CREATED=NO','REPORT_READY_STATUS=NOT_ATTESTED']
(work/'SESSION_RESULT.txt').write_text('\n'.join(lines)+'\n'); print(json.dumps({'decision':decision,'summary':str(work/'SUMMARY.json')},sort_keys=True))
PY

find "$WORK" -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum > "$WORK/SHA256SUMS.txt"
cat "$WORK/SESSION_RESULT.txt"
