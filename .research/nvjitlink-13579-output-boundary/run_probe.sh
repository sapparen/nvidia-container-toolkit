#!/usr/bin/env bash
set -euo pipefail

package_root="${1:?usage: run_probe.sh PACKAGE_ROOT [OUTPUT_ROOT]}"
script_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
output_root="${2:-${script_root}/runtime-output}"
build_root="${output_root}/build"
raw_root="${output_root}/raw"
cases_root="${output_root}/cases"

rm -rf "${output_root}"
mkdir -p "${build_root}" "${raw_root}" "${cases_root}"

header="$(find "${package_root}" -type f -name nvJitLink.h -print -quit)"
library_entry="$(find "${package_root}" \( -type f -o -type l \) -name 'libnvJitLink.so.13' -print -quit)"
if [[ -z "${library_entry}" ]]; then
  library_entry="$(find "${package_root}" -type f -name 'libnvJitLink.so.13.*' -print | LC_ALL=C sort | head -1)"
fi
if [[ -z "${header}" || -z "${library_entry}" ]]; then
  printf 'missing nvJitLink.h or libnvJitLink.so.13 under %s\n' "${package_root}" >&2
  exit 2
fi
library="$(readlink -f "${library_entry}")"
include_dir="$(dirname "${header}")"
lib_dir="$(dirname "${library}")"
probe="${build_root}/nvjitlink_output_probe"

cc -std=c11 -O2 -g -Wall -Wextra -Werror -I"${include_dir}" \
  "${script_root}/probe.c" "${library}" -Wl,-rpath,"${lib_dir}" -pthread -o "${probe}"

{
  printf 'tested_at_utc='; date -u +%Y-%m-%dT%H:%M:%SZ
  printf 'package_root=%s\nheader=%s\nlibrary=%s\n' "${package_root}" "${header}" "${library}"
  sha256sum "${header}" "${library}" "${script_root}/probe.c" "${script_root}/run_probe.sh" "${probe}"
  printf '\nversions\n'
  cc --version | head -1
  file "${library}" "${probe}"
  printf '\napi_declarations\n'
  grep -nE 'nvJitLink(GetLinkedCubin(Size)?|Get(Info|Error)Log(Size)?|Complete|Destroy)' "${header}" || true
  printf '\ndynamic_symbols\n'
  nm -D "${library}" | grep -E 'nvJitLink(GetLinkedCubin(Size)?|Get(Info|Error)Log(Size)?|Complete|Destroy)' || true
} > "${raw_root}/provenance.log" 2>&1

run_case() {
  local kind="$1"
  local profile="$2"
  local iteration="$3"
  local name="${kind}-${profile}-${iteration}"
  local case_root="${cases_root}/${name}"
  mkdir -p "${case_root}"
  set +e
  (
    export LD_LIBRARY_PATH="${lib_dir}"
    export LC_ALL=C
    export MALLOC_CHECK_=3
    export GLIBC_TUNABLES='glibc.malloc.tcache_count=0'
    ulimit -c 0
    ulimit -v 2097152
    /usr/bin/timeout --signal=KILL 60 "${probe}" "${kind}" "${profile}"
  ) > "${case_root}/stdout.log" 2> "${case_root}/stderr.log"
  local status=$?
  set -e
  printf '%d\n' "${status}" > "${case_root}/exit-status.txt"
  {
    printf 'case=%s\nkind=%s\nprofile=%s\niteration=%s\nstatus=%d\n' \
      "${name}" "${kind}" "${profile}" "${iteration}" "${status}"
    grep -E '^(kind=|add=|complete=|size_result|first_api=|second_api=|destroy=|empty_output=)' \
      "${case_root}/stdout.log" || true
  } > "${case_root}/summary.txt"
  return 0
}

for iteration in 1 2 3 4 5; do
  run_case cubin baseline "${iteration}"
  run_case cubin nocache "${iteration}"
  run_case info baseline "${iteration}"
  run_case info time "${iteration}"
  run_case error baseline "${iteration}"
done

failures=0
for status_file in "${cases_root}"/*/exit-status.txt; do
  status="$(cat "${status_file}")"
  if [[ "${status}" != 0 ]]; then failures=$((failures + 1)); fi
done

{
  printf 'nvJitLink 13.5.79 guarded output-boundary summary\n'
  printf 'case_count=%s\n' "$(find "${cases_root}" -mindepth 1 -maxdepth 1 -type d | wc -l)"
  printf 'failure_count=%s\n' "${failures}"
  for summary in "${cases_root}"/*/summary.txt; do
    printf '\n[%s]\n' "$(basename "$(dirname "${summary}")")"
    cat "${summary}"
    if [[ -s "$(dirname "${summary}")/stderr.log" ]]; then
      printf '[stderr]\n'
      cat "$(dirname "${summary}")/stderr.log"
    fi
  done
} > "${raw_root}/summary.log"

find "${output_root}" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "${raw_root}/SHA256SUMS"
cat "${raw_root}/summary.log"
if [[ "${failures}" != 0 ]]; then exit 1; fi
