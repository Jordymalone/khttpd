#!/usr/bin/env bash
# E3 (call graph): record the function_graph trace of one request, so the
# hot functions that worker_phases.bt aggregates can be seen in call order
# with per-call durations.
#
# usage: sudo scripts/trace/ftrace_worker.sh [url-path] [out-file]
#   e.g. sudo scripts/trace/ftrace_worker.sh /README.md results/ftrace-file.txt
#
# Graph root: http_server_worker (both CMWQ and kthread variants have it).
# Depth is limited so the trace stays readable; raise MAX_DEPTH to dig in.

set -euo pipefail
URL_PATH=${1:-/}
OUT=${2:-ftrace-worker.txt}
PORT=${PORT:-8081}
MAX_DEPTH=${MAX_DEPTH:-6}
T=/sys/kernel/tracing
[ -d $T/events ] || T=/sys/kernel/debug/tracing

grep -qw http_server_worker $T/available_filter_functions ||
    { echo "http_server_worker is not traceable; is khttpd loaded?" >&2; exit 1; }

echo 0 > $T/tracing_on
echo nop > $T/current_tracer
echo > $T/trace
echo http_server_worker > $T/set_graph_function
echo "$MAX_DEPTH" > $T/max_graph_depth
echo funcgraph-proc > $T/trace_options
echo function_graph > $T/current_tracer
echo 1 > $T/tracing_on

curl -s -o /dev/null --http1.1 -H 'Connection: close' "http://127.0.0.1:$PORT$URL_PATH"
sleep 0.2

echo 0 > $T/tracing_on
cat $T/trace > "$OUT"
echo nop > $T/current_tracer
echo > $T/set_graph_function
echo 0 > $T/max_graph_depth
echo "wrote $OUT ($(wc -l < "$OUT") lines)"
