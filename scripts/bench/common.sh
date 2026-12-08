#!/usr/bin/env bash
# Shared settings and helpers for the khttpd benchmark scripts.
# Source this file; do not run it directly.

set -euo pipefail

ROOT=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
BUILD_DIR=${BUILD_DIR:-$ROOT/build}
KO_DIR=$BUILD_DIR/ko
RESULT_DIR=${RESULT_DIR:-$ROOT/results}
KDIR=${KDIR:-/lib/modules/$(uname -r)/build}

PORT=${PORT:-8081}
URL_PATH=${URL_PATH:-/}
# Served directory for modules that take doc_root (v2-*). Must end in '/'.
DOC_ROOT=${DOC_ROOT:-$ROOT/}
# CPUs for htstress. Keep them away from the CPUs that serve requests, or
# the client and the server fight for the same cores and the result mixes both.
CLIENT_CPUS=${CLIENT_CPUS:-}

die() { echo "error: $*" >&2; exit 1; }
log() { echo "[$(date +%T)] $*" >&2; }

# Record the machine state next to every result, so a run can be explained
# (or rejected) later.
record_env() {
    local out=$1
    {
        echo "date: $(date -Is)"
        echo "kernel: $(uname -r)"
        echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
        echo "nproc: $(nproc)"
        echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
        echo "no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
        echo "boost: $(cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || echo n/a)"
        echo "smt: $(cat /sys/devices/system/cpu/smt/control 2>/dev/null || echo n/a)"
        echo "printk: $(cat /proc/sys/kernel/printk)"
        echo "wq_default_affinity_scope: $(cat /sys/module/workqueue/parameters/default_affinity_scope 2>/dev/null || echo n/a)"
        echo "client_cpus: ${CLIENT_CPUS:-unpinned}"
        echo "git: $(git -C "$ROOT" rev-parse --short HEAD)$(git -C "$ROOT" diff --quiet || echo -dirty)"
    } > "$out"
}

# Warn about settings that make runs noisy. They are warnings, not errors:
# a laptop or VM may not let you change them, but the result must say so.
check_env() {
    local gov
    gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)
    [ "$gov" = performance ] || [ "$gov" = n/a ] ||
        log "warning: cpufreq governor is '$gov', not 'performance'"
    if [ -r /sys/devices/system/cpu/intel_pstate/no_turbo ] &&
       [ "$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)" = 0 ]; then
        log "warning: turbo is on; frequency will drift with temperature"
    fi
    if dmesg 2>/dev/null | tail -n 200 | grep -q 'khttpd'; then
        log "note: recent khttpd lines in dmesg; check nothing logs per request"
    fi
}

load_module() {
    local ko=$1; shift
    sudo rmmod khttpd 2>/dev/null || true
    sleep 0.5
    local extra=()
    if modinfo -p "$ko" | grep -q '^doc_root'; then
        extra+=("doc_root=$DOC_ROOT")
    fi
    sudo insmod "$ko" "port=$PORT" "${extra[@]}" "$@"
    # Wait until the port accepts connections.
    for _ in $(seq 50); do
        if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then return 0; fi
        sleep 0.1
    done
    die "khttpd did not start listening on port $PORT"
}

unload_module() {
    sudo rmmod khttpd 2>/dev/null || true
}

run_client() {
    local n=$1 c=$2 t=$3
    local cmd=("$ROOT/htstress" -n "$n" -c "$c" -t "$t" "http://127.0.0.1:$PORT$URL_PATH")
    if [ -n "$CLIENT_CPUS" ]; then
        taskset -c "$CLIENT_CPUS" "${cmd[@]}"
    else
        "${cmd[@]}"
    fi
}

# Print "requests/sec good_pct" from htstress output on stdin.
parse_htstress() {
    awk '/^requests\/sec:/ {rps=$2} /^good requests:/ {gsub(/[\[\]%]/,"",$4); good=$4}
         END {print rps, good}'
}
