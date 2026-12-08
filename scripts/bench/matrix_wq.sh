#!/usr/bin/env bash
# E5: bound (per-cpu) vs unbound workqueue, across concurrency levels.
#
# Needs a module that takes the wq_unbound=0|1 parameter (planned in
# docs/ROADMAP.md, phase 3; added after the correctness fixes merge).
# Every cell runs REPS times with perf stat and mpstat (-p).
#
# usage: matrix_wq.sh [-k build/ko/v2-current.ko] [-r 10] [-n 100000]
#                     [-C "1 8 64 256 1024"] [-t 4]
#
# Also run, in another terminal, during one representative cell:
#   sudo python3 <linux>/tools/workqueue/wq_monitor.py khttpd
# (needs drgn) to see per-workqueue concurrency, CPU-intensive and
# rescuer counts; and scripts/trace/queue_latency.bt for queue -> run delay.

source "$(dirname "$0")/common.sh"

KO=$KO_DIR/v2-current.ko REPS=10 N=100000 T=4
CONC="1 8 64 256 1024"
while getopts "k:r:n:C:t:" opt; do
    case $opt in
    k) KO=$OPTARG ;; r) REPS=$OPTARG ;; n) N=$OPTARG ;;
    C) CONC=$OPTARG ;; t) T=$OPTARG ;; *) exit 1 ;;
    esac
done

modinfo -p "$KO" | grep -q '^wq_unbound' ||
    die "$KO has no wq_unbound parameter yet (see docs/ROADMAP.md phase 3)"

OUT=$RESULT_DIR/e5-wq-matrix.csv
for c in $CONC; do
    for mode in 0 1; do
        label=$([ "$mode" = 1 ] && echo unbound || echo percpu)
        "$ROOT/scripts/bench/run_htstress.sh" -k "$KO" -l "$label" \
            -r "$REPS" -n "$N" -c "$c" -t "$T" -p -o "$OUT" -- "wq_unbound=$mode"
    done
done
log "done: $OUT"
log "summarize: python3 scripts/bench/summarize.py $OUT --by label,c"
