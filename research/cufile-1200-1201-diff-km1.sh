#!/usr/bin/env bash
set -euo pipefail
umask 077

OUT="$GITHUB_WORKSPACE/version-diff-out"
mkdir -p "$OUT/old" "$OUT/new" "$OUT/evidence"
BASE='https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64'
OLD='gds-tools-13-5_1.20.0.107-1_amd64.deb'
NEW='gds-tools-13-5_1.20.1.14-1_amd64.deb'

curl --fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 "$BASE/Packages.gz" -o "$OUT/Packages.gz"
curl --fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 "$BASE/$OLD" -o "$OUT/$OLD"
curl --fail --location --retry 4 --retry-all-errors --proto '=https' --tlsv1.2 "$BASE/$NEW" -o "$OUT/$NEW"

python3 - <<'PY'
import gzip, hashlib, json, pathlib
out = pathlib.Path('version-diff-out')
targets = {
  'gds-tools-13-5_1.20.0.107-1_amd64.deb': ('gds-tools-13-5','1.20.0.107-1'),
  'gds-tools-13-5_1.20.1.14-1_amd64.deb': ('gds-tools-13-5','1.20.1.14-1'),
}
records=[]
for block in gzip.open(out/'Packages.gz','rt',encoding='utf-8').read().split('\n\n'):
    d={}
    for line in block.splitlines():
        if ': ' in line:
            k,v=line.split(': ',1); d[k]=v
    records.append(d)
result={}
for fn,(pkg,ver) in targets.items():
    rec=next((d for d in records if d.get('Package')==pkg and d.get('Version')==ver and d.get('Filename','').endswith(fn)),None)
    if not rec: raise SystemExit('missing index record '+fn)
    data=(out/fn).read_bytes(); sha=hashlib.sha256(data).hexdigest(); size=len(data)
    ok=sha==rec['SHA256'] and size==int(rec['Size'])
    result[fn]={'version':ver,'sha256':sha,'size':size,'expected_sha256':rec['SHA256'],'expected_size':int(rec['Size']),'match':ok}
    if not ok: raise SystemExit('identity mismatch '+fn)
(out/'evidence'/'verification.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
PY

dpkg-deb -x "$OUT/$OLD" "$OUT/old"
dpkg-deb -x "$OUT/$NEW" "$OUT/new"
OLDROOT="$OUT/old/usr/local/cuda-13.5/gds/tools"
NEWROOT="$OUT/new/usr/local/cuda-13.5/gds/tools"
for f in gds_log_collection.py gdscheck.py gds_perf.sh README; do
  sha256sum "$OLDROOT/$f" "$NEWROOT/$f" > "$OUT/evidence/$f.sha256.txt"
  diff -u --label "1.20.0.107/$f" "$OLDROOT/$f" --label "1.20.1.14/$f" "$NEWROOT/$f" > "$OUT/evidence/$f.diff" || true
done
find "$OUT/old" -xdev -printf '%M %u %g %s %p -> %l\n' | sort > "$OUT/evidence/old-tree.txt"
find "$OUT/new" -xdev -printf '%M %u %g %s %p -> %l\n' | sort > "$OUT/evidence/new-tree.txt"
rm -rf "$OUT/old" "$OUT/new" "$OUT/$OLD" "$OUT/$NEW" "$OUT/Packages.gz"
cd "$OUT"
find . -type f ! -name manifest.sha256 -print0 | sort -z | xargs -0 sha256sum > manifest.sha256
