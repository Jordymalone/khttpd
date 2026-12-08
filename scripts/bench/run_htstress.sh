#!/usr/bin/env bash
# Run htstress against one module several times and append one CSV row per
# run. Each repetition reloads the module, so runs are independent.
#
# usage: run_htstress.sh -k build/ko/v1-cmwq.ko -l v1-cmwq [-r 10] [-n 100000]
#                        [-c 64] [-t 4] [-w 1] [-p] [-o results/e1.csv]
#                        [-- insmod params...]
#   -w  warm-up runs that are not recorded
#   -p  also record perf stat and mpstat for each run (needs perf, sysstat)
#
# CSV columns: label,run,n,c,t,rps,good_pct,params

source "$(dirname "$0")/common.sh"

KO= LABEL= REPS=10 N=100000 C=64 T=4 WARMUP=1 PROFILE=0
OUT=$RESULT_DIR/htstress.csv
while getopts "k:l:r:n:c:t:w:po:" opt; do
    case $opt in
    k) KO=$OPTARG ;; l) LABEL=$OPTARG ;; r) REPS=$OPTARG ;;
    n) N=$OPTARG ;; c) C=$OPTARG ;; t) T=$OPTARG ;; w) WARMUP=$OPTARG ;;
    p) PROFILE=1 ;; o) OUT=$OPTARG ;; *) exit 1 ;;
    esac
done
shift $((OPTIND - 1))
PARAMS=("$@")

[ -f "$KO" ] || die "module '$KO' not found (run build_variants.sh)"
[ -n "$LABEL" ] || LABEL=$(basename "$KO" .ko)
[ -x "$ROOT/htstress" ] || make -s -C "$ROOT" htstress

mkdir -p "$(dirname "$OUT")" "$RESULT_DIR/raw"
[ -s "$OUT" ] || echo "label,run,n,c,t,rps,good_pct,params" > "$OUT"
check_env
record_env "$RESULT_DIR/raw/$LABEL.env"

for i in $(seq "$WARMUP"); do
    load_module "$KO" "${PARAMS[@]}"
    run_client "$N" "$C" "$T" > /dev/null
    unload_module
done

for run in $(seq "$REPS"); do
    load_module "$KO" "${PARAMS[@]}"
    raw=$RESULT_DIR/raw/$LABEL-c$C-r$run
    dmesg_before=$(sudo dmesg | wc -l)
    if [ "$PROFILE" = 1 ]; then
        mpstat -P ALL 1 > "$raw.mpstat" &
        mp=$!
        sudo perf stat -a -o "$raw.perfstat" \
            -e task-clock,context-switches,cpu-migrations,cycles,instructions &
        sleep 0.5
        run_client "$N" "$C" "$T" > "$raw.out"
        sudo pkill -INT -n -x perf || true
        kill "$mp" 2>/dev/null || true
        wait 2>/dev/null || true
    else
        run_client "$N" "$C" "$T" > "$raw.out"
    fi
    read -r rps good < <(parse_htstress < "$raw.out")
    echo "$LABEL,$run,$N,$C,$T,$rps,$good,${PARAMS[*]:-}" >> "$OUT"
    log "$LABEL run $run: $rps req/s ($good% good)"
    unload_module
    if sudo dmesg | tail -n +"$((dmesg_before + 1))" | grep -iE 'BUG|WARNING|Oops'; then
        die "kernel warning during run $run; result is not valid"
    fi
    sleep 1
done
