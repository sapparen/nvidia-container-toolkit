#!/usr/bin/env bash
set -euo pipefail
umask 077

OUT="$GITHUB_WORKSPACE/research-out"
PKG="$OUT/packages"
ROOT="$OUT/extracted"
META="$OUT/metadata"
INS="$OUT/inspection"
BASE='https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64'
packages=(
  'gds-tools-13-5_1.20.1.14-1_amd64.deb'
  'libcufile-13-5_1.20.1.14-1_amd64.deb'
  'libcufile-dev-13-5_1.20.1.14-1_amd64.deb'
)
mkdir -p "$PKG" "$ROOT" "$META/control" "$INS"

curl --fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 \
  "$BASE/Packages.gz" -o "$PKG/Packages.gz"
for name in "${packages[@]}"; do
  curl --fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 \
    "$BASE/$name" -o "$PKG/$name"
done
sha256sum "$PKG"/* | sort > "$META/download-sha256.txt"

python3 - <<'PY'
import gzip, hashlib, json, pathlib
out = pathlib.Path('research-out')
pkgdir = out / 'packages'
targets = {
    'gds-tools-13-5': ('1.20.1.14-1', 'gds-tools-13-5_1.20.1.14-1_amd64.deb'),
    'libcufile-13-5': ('1.20.1.14-1', 'libcufile-13-5_1.20.1.14-1_amd64.deb'),
    'libcufile-dev-13-5': ('1.20.1.14-1', 'libcufile-dev-13-5_1.20.1.14-1_amd64.deb'),
}
text = gzip.open(pkgdir / 'Packages.gz', 'rt', encoding='utf-8', errors='strict').read()
records = []
for block in text.strip().split('\n\n'):
    rec, key = {}, None
    for line in block.splitlines():
        if line.startswith((' ', '\t')) and key:
            rec[key] += '\n' + line
        elif ': ' in line:
            key, value = line.split(': ', 1)
            rec[key] = value
    if rec.get('Package') in targets and rec.get('Version') == targets[rec['Package']][0]:
        records.append(rec)
by_name = {r['Package']: r for r in records}
result = {'repository': 'debian13/x86_64', 'verified': {}, 'errors': []}
for package, (version, filename) in targets.items():
    rec = by_name.get(package)
    if not rec:
        result['errors'].append(f'missing package index record: {package}={version}')
        continue
    data = (pkgdir / filename).read_bytes()
    actual_sha = hashlib.sha256(data).hexdigest()
    actual_size = len(data)
    expected_sha = rec.get('SHA256')
    expected_size = int(rec.get('Size', '-1'))
    ok = actual_sha == expected_sha and actual_size == expected_size and rec.get('Filename', '').endswith(filename)
    result['verified'][package] = {
        'version': version,
        'filename': filename,
        'index_filename': rec.get('Filename'),
        'expected_sha256': expected_sha,
        'actual_sha256': actual_sha,
        'expected_size': expected_size,
        'actual_size': actual_size,
        'match': ok,
    }
    if not ok:
        result['errors'].append(f'identity mismatch: {package}')
(out / 'metadata' / 'package-index-verification.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
if result['errors'] or len(result['verified']) != len(targets):
    raise SystemExit(json.dumps(result, indent=2))
PY

for deb in "$PKG"/*.deb; do
  stem="$(basename "$deb" .deb)"
  mkdir -p "$ROOT/$stem" "$META/control/$stem"
  dpkg-deb -x "$deb" "$ROOT/$stem"
  dpkg-deb -e "$deb" "$META/control/$stem"
  dpkg-deb --info "$deb" > "$META/${stem}.info.txt"
  dpkg-deb --contents "$deb" > "$META/${stem}.contents.txt"
done

find "$ROOT" -xdev -printf '%M %u %g %s %p -> %l\n' | sort > "$INS/full-tree.txt"
find "$ROOT" -xdev -type f -print0 | xargs -0 file > "$INS/file-types.txt"
find "$ROOT" -xdev -type f -perm /111 -print | sort > "$INS/executables.txt"
find "$ROOT" -xdev -type f \( -name '*.py' -o -name '*.sh' -o -name '*.pl' -o -name '*.json' -o -name '*.conf' -o -name '*.cfg' \) -print | sort > "$INS/text-candidates.txt"
grep -RInaE --binary-files=without-match \
  'ib_read_lat|subprocess|Popen|os\.system|system\(|execv|execve|shell[[:space:]]*=[[:space:]]*True|mktemp|NamedTemporaryFile|TemporaryDirectory|tempfile|CUFILE_LOGFILE_PATH|CUFILE_ENV_PATH_JSON|static_routing_filepath|static_config_filepath|open\(|chmod|chown|sudo|PATH|LD_LIBRARY_PATH|/tmp|/var/tmp' \
  "$ROOT" > "$INS/sensitive-reference-grep.txt" || true

while IFS= read -r f; do
  rel="${f#${ROOT}/}"
  safe="$(printf '%s' "$rel" | tr '/ ' '__')"
  {
    echo "### $rel"
    sha256sum "$f"
    file "$f"
    stat -c 'mode=%A uid=%u gid=%g size=%s' "$f"
    if file "$f" | grep -qE 'ELF .* executable|ELF .* shared object'; then
      echo '--- dynamic section ---'
      readelf -dW "$f" || true
      echo '--- symbols filtered ---'
      readelf -Ws "$f" | grep -Ei 'system|exec|popen|open|fopen|mkstemp|temp|chmod|chown|unlink|rename|dlopen|readlink|realpath|ib_read|python|json|log' || true
      echo '--- strings filtered ---'
      strings -a -n 5 "$f" | grep -Ei 'ib_read_lat|cufile\.json|cuobj\.json|CUFILE_|CUOBJ_|/tmp|/var/tmp|sudo|python|static.*(topology|config)|logfile|PATH|LD_LIBRARY_PATH|system\(|popen' || true
    fi
  } > "$INS/detail-${safe}.txt" 2>&1
done < "$INS/executables.txt"

python3 - <<'PY'
import ast, json, pathlib
root = pathlib.Path('research-out/extracted')
findings = []
for path in root.rglob('*.py'):
    try:
        text = path.read_text(encoding='utf-8')
        tree = ast.parse(text, filename=str(path))
    except Exception as exc:
        findings.append({'file': str(path), 'parse_error': repr(exc)})
        continue
    for node in ast.walk(tree):
        if isinstance(node, (ast.Call, ast.Import, ast.ImportFrom)):
            segment = ast.get_source_segment(text, node)
            if segment and any(k in segment for k in ('subprocess', 'os.system', 'os.exec', 'Popen', 'tempfile', 'mktemp', 'open(', 'chmod', 'chown')):
                findings.append({'file': str(path), 'line': getattr(node, 'lineno', None), 'code': segment[:1000]})
pathlib.Path('research-out/inspection/python-ast-sensitive-calls.json').write_text(json.dumps(findings, indent=2, sort_keys=True) + '\n')
PY

: > "$INS/help-controls.txt"
while IFS= read -r f; do
  case "$(basename "$f")" in
    gdscheck|gdscheck.py|gdsio|gdsio_verify|cufile_sample*)
      echo "===== $f =====" >> "$INS/help-controls.txt"
      timeout 15s "$f" --help >> "$INS/help-controls.txt" 2>&1 || true
      timeout 15s "$f" -h >> "$INS/help-controls.txt" 2>&1 || true
      ;;
  esac
done < "$INS/executables.txt"
find "$ROOT" -type f -name 'gdscheck*.py' -print0 | while IFS= read -r -d '' f; do
  echo "===== python syntax: $f =====" >> "$INS/help-controls.txt"
  python3 -m py_compile "$f" >> "$INS/help-controls.txt" 2>&1 || true
done

cd "$OUT"
find . -type f ! -path './manifest.sha256' -print0 | sort -z | xargs -0 sha256sum > manifest.sha256
printf 'runner=%s\nsha=%s\nref=%s\nrun_id=%s\n' "$RUNNER_NAME" "$GITHUB_SHA" "$GITHUB_REF" "$GITHUB_RUN_ID" > run-identity.txt
