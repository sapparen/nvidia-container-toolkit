#!/usr/bin/env bash
set -euo pipefail

package_root="${1:?usage: run_probe.sh PACKAGE_ROOT [OUTPUT_ROOT]}"
script_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
output_root="${2:-${script_root}/runtime-output}"
build_root="${output_root}/build"
raw_root="${output_root}/raw"
cases_root="${output_root}/cases"
tripwire_root="${output_root}/tripwire-bin"

rm -rf "${output_root}"
mkdir -p "${build_root}" "${raw_root}" "${cases_root}" "${tripwire_root}"

header="$(find "${package_root}" -type f -name nvPTXCompiler.h -print -quit)"
static_library="$(find "${package_root}" -type f -name 'libnvptxcompiler_static.a' -print -quit)"
if [[ -z "${header}" || -z "${static_library}" ]]; then
    printf 'missing nvPTXCompiler.h or libnvptxcompiler_static.a under %s\n' "${package_root}" >&2
    find "${package_root}" -maxdepth 8 -printf '%p\t%y\t%s\t%l\n' >&2 || true
    exit 2
fi
include_dir="$(dirname "${header}")"
probe="${build_root}/nvptxcompiler_probe"

c++ -O2 -g -Wall -Wextra -Werror -I"${include_dir}" \
    "${script_root}/probe.cpp" \
    -Wl,--start-group "${static_library}" -Wl,--end-group \
    -ldl -lpthread -lrt -lm -lz -o "${probe}"

{
    printf 'tested_at_utc='; date -u +%Y-%m-%dT%H:%M:%SZ
    printf 'package_root=%s\n' "${package_root}"
    printf 'header=%s\n' "${header}"
    printf 'static_library=%s\n' "${static_library}"
    sha256sum "${header}" "${static_library}" "${script_root}/probe.cpp" "${probe}"
    printf '\ncompiler\n'
    c++ --version | head -1
    printf '\nfile\n'
    file "${static_library}" "${probe}"
    printf '\narchive_members_first_100\n'
    ar t "${static_library}" | head -100 || true
    printf '\nundefined_symbols\n'
    nm -u "${static_library}" | LC_ALL=C sort -u || true
    printf '\nhelper_and_file_strings\n'
    strings -a "${static_library}" | grep -Eai '(^|[/_.-])(ptxas|nvlink|nvcc|fatbinary|cicc|clang|gcc|ld)([/_.-]|$)|execve|posix_spawn|system\(|popen\(|mkstemp|mkostemp|tmpxft|CUDA_CACHE|XDG_CACHE|TMPDIR|/tmp/' | LC_ALL=C sort -u || true
} > "${raw_root}/provenance-and-static-inventory.log" 2>&1

for helper in ptxas nvlink nvcc fatbinary cicc gcc g++ c++ clang ld as ar ranlib cpp; do
    cat > "${tripwire_root}/${helper}" <<'EOF'
#!/bin/sh
printf 'helper=%s argv=%s\n' "$0" "$*" >> "${TRIPWIRE_LOG:?}"
exit 97
EOF
    chmod 0755 "${tripwire_root}/${helper}"
done

snapshot_environment() {
    local case_root="$1"
    local destination="$2"
    (
        cd "${case_root}"
        find home tmp cache xdg cwd -xdev -printf '%p\t%y\t%m\t%s\t%l\n' | LC_ALL=C sort
    ) > "${destination}"
}

run_case() {
    local name="$1"
    local mode="$2"
    local path_policy="$3"
    local cwd_policy="$4"
    local case_root="${cases_root}/${name}"
    local trace_root="${case_root}/trace"
    local marker="${case_root}/tripwire.log"
    local path_value="/usr/bin:/bin"

    mkdir -p "${case_root}/home" "${case_root}/tmp" "${case_root}/cache" \
             "${case_root}/xdg" "${case_root}/cwd" "${trace_root}"
    : > "${marker}"

    if [[ "${path_policy}" == "tripwire" ]]; then
        path_value="${tripwire_root}:/usr/bin:/bin"
    fi
    if [[ "${cwd_policy}" == "helpers" ]]; then
        for helper in ptxas nvlink nvcc fatbinary cicc gcc g++ c++ clang ld as ar ranlib cpp; do
            cp "${tripwire_root}/${helper}" "${case_root}/cwd/${helper}"
        done
    fi

    snapshot_environment "${case_root}" "${case_root}/environment-before.tsv"
    if [[ "${cwd_policy}" == "readonly" ]]; then
        chmod 0555 "${case_root}/cwd"
    fi

    set +e
    (
        umask 077
        cd "${case_root}/cwd"
        export HOME="${case_root}/home"
        export TMPDIR="${case_root}/tmp"
        export TMP="${case_root}/tmp"
        export TEMP="${case_root}/tmp"
        export CUDA_CACHE_PATH="${case_root}/cache"
        export XDG_CACHE_HOME="${case_root}/xdg"
        export CUDA_CACHE_MAXSIZE=16777216
        export TRIPWIRE_LOG="${marker}"
        export PATH="${path_value}"
        export LC_ALL=C
        ulimit -v 3145728
        /usr/bin/timeout --signal=KILL 60 \
            /usr/bin/strace -ff -qq -s 512 -e trace=process,file \
            -o "${trace_root}/syscall" "${probe}" "${mode}"
    ) > "${case_root}/stdout.log" 2> "${case_root}/stderr.log"
    local status=$?
    set -e

    if [[ "${cwd_policy}" == "readonly" ]]; then
        chmod 0755 "${case_root}/cwd"
    fi
    printf '%d\n' "${status}" > "${case_root}/exit-status.txt"
    snapshot_environment "${case_root}" "${case_root}/environment-after.tsv"
    diff -u "${case_root}/environment-before.tsv" "${case_root}/environment-after.tsv" \
        > "${case_root}/environment-delta.diff" || true
    grep -h 'execve(' "${trace_root}"/syscall* > "${case_root}/execve.log" || true
    grep -hE 'O_WRONLY|O_RDWR|O_CREAT|rename(at2)?\(|unlink(at)?\(|mkdir(at)?\(|rmdir\(|symlink(at)?\(|link(at)?\(' \
        "${trace_root}"/syscall* > "${case_root}/write-intent.log" || true
    grep -hE 'clone3?\(|fork\(|vfork\(' "${trace_root}"/syscall* \
        > "${case_root}/clone-fork.log" || true

    {
        printf 'case=%s\nmode=%s\nstatus=%d\n' "${name}" "${mode}" "${status}"
        printf 'tripwire_lines=%s\n' "$(wc -l < "${marker}")"
        printf 'execve_lines=%s\n' "$(wc -l < "${case_root}/execve.log")"
        printf 'clone_fork_lines=%s\n' "$(wc -l < "${case_root}/clone-fork.log")"
        printf 'write_intent_lines=%s\n' "$(wc -l < "${case_root}/write-intent.log")"
        printf 'environment_delta_lines=%s\n' "$(wc -l < "${case_root}/environment-delta.diff")"
    } > "${case_root}/case-summary.txt"
}

run_case baseline baseline normal clean
run_case path-tripwire baseline tripwire clean
run_case cwd-tripwire baseline normal helpers
run_case debug-path-tripwire debug tripwire clean
run_case noopt-path-tripwire noopt tripwire clean
run_case split-path-tripwire split tripwire clean
run_case readonly-cwd baseline normal readonly

{
    printf 'nvPTXCompiler 13.5.79 file/helper boundary summary\n'
    for summary in "${cases_root}"/*/case-summary.txt; do
        printf '\n[%s]\n' "$(basename "$(dirname "${summary}")")"
        cat "${summary}"
    done
    printf '\ntripwire_hits\n'
    find "${cases_root}" -name tripwire.log -type f -print -exec cat {} \;
    printf '\nall_execve\n'
    find "${cases_root}" -name execve.log -type f -print -exec cat {} \;
    printf '\nall_environment_deltas\n'
    find "${cases_root}" -name environment-delta.diff -type f -print -exec cat {} \;
} > "${raw_root}/summary.log"

find "${output_root}" -type f ! -path "${raw_root}/SHA256SUMS" -print0 \
    | LC_ALL=C sort -z | xargs -0 sha256sum > "${raw_root}/SHA256SUMS"
cat "${raw_root}/summary.log"
