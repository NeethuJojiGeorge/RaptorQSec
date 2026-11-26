#!/usr/bin/env bash
# Runs `transport bench` with the rate-controller, sender and emulator debug logs and prints,
# per transfer, where the packets went and how the rate controller and the client's delivery
# thread behaved (Linux port of trace-bench.ps1). For finding out why a scenario loses more
# than its configured loss (receive-buffer drops), or why some transfers are slow.
#
#   scripts/trace-bench.sh --bench "--delay 25ms --jitter 5ms --loss 0.02"
#   scripts/trace-bench.sh --runs 3 --trace --bench "--delay 25ms --jitter 5ms --loss 0.02 --no-reorder"
#   scripts/trace-bench.sh --exe target/insecure/release/transport --bench "--delay 25ms --insecure-no-aead --insecure-no-permutation"
#
# --bench goes to `bench`. Columns: goodput; loss (observed) and rxbuf (emulated
# receive-buffer drops) in percent of the packets the server sent; paced and idle (ms the
# sender waited for the pacer / had nothing to send); busy_max (the highest share of wall time,
# per 200 ms, the client's delivery thread was busy) and sched (the emulator's schedule's part
# of it then); late (episodes in which the client's delivery thread delivered datagrams 20 ms
# or more after their arrival, and the longest delay); stalls (it picked up datagrams 20 ms or
# more after their arrival, and the longest); resets (standing-queue resets) and caps
# (overflow ceilings) of the rate controller. --trace adds the controller state every 200 ms
# (with the episodes and the highest load since the previous line) and its events, in ms since
# the run started. --save DIR keeps the full logs.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

runs=1
repeat=4
size=256M
trace=0
save=""
exe="$script_dir/../target/release/transport"
bench=""
log="error,transport::rate=debug,transport::server::sender=debug,transport::netem=debug"

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --runs N --repeat N --size SIZE --trace --save DIR --bench \"ARGS\" --exe PATH"
}
while [ $# -gt 0 ]; do
    case "$1" in
        --runs) runs=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --trace) trace=1; shift ;;
        --save) save=$2; shift 2 ;;
        --bench) bench=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
read -r -a bench_args <<< "$bench"
[ -x "$exe" ] || { echo "no transport binary at $exe (cargo build --release -p transport)" >&2; exit 1; }
check_socket_buffers "$bench"
[ -z "$save" ] || mkdir -p "$save"

# Reads one run's output; prints "T|..." trace lines and one "R|..." row per transfer.
summarize='
function secs(line,   t, p) {
    if (line !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:.]+Z /) return -1
    t = substr(line, 12, index(line, "Z ") - 12)
    split(t, p, ":")
    return p[1] * 3600 + p[2] * 60 + p[3]
}
function field(line, key,   pat, s) {
    pat = " " key "="
    s = index(line, pat)
    if (s == 0) return "-"
    s = substr(line, s + length(pat))
    sub(/ .*/, "", s)
    return s
}
function stamp(line,   t) {
    t = secs(line)
    if (t >= 0) {
        if (start < 0) start = t
        now = (t - start) * 1000
    }
    return sprintf("%6.0f", now)
}
function event(line, from) {
    if (trace) print "T|" stamp(line) "  >> " substr(line, index(line, from))
}
function clear() {
    late = 0; late_max = 0; stalls = 0; stall_max = 0; resets = 0; caps = 0
    paced = "-"; idle = "-"; gbps = -1; loss = "-"; sent = 0; drops = "-"
    busy_max = 0; sched_at_max = 0
}
function flush() {
    if (gbps < 0) return
    rx = drops == "-" ? "-" : sprintf("%.2f", sent > 0 ? drops * 100 / sent : 0)
    printf "R|%s\t%d\t%.2f\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%.0f\t%d\t%.0f\t%d\t%d\n", run, transfer, gbps, loss, rx, paced, idle, busy_max, sched_at_max, late, late_max, stalls, stall_max, resets, caps
    if (trace) printf "T|%s  == transfer %d: %.2f Gbit/s, loss %s%%, rxbuf %s%%, paced %s ms, idle %s ms\n", sprintf("%6.0f", now), transfer, gbps, loss, rx, paced, idle
    clear()
}
BEGIN { start = -1; now = 0; transfer = 0; clear() }
{ sub(/\r$/, "") }
/ DEBUG transport::netem: delay line delivered items late/ {
    m = field($0, "max_lateness_ms") + 0
    late++; if (m > late_max) late_max = m
    wl++; if (m > wlm) wlm = m
    stamp($0); next
}
/ DEBUG transport::netem: delay line picked up items/ {
    m = field($0, "oldest_ms") + 0
    stalls++; if (m > stall_max) stall_max = m
    ws++; if (m > wsm) wsm = m
    stamp($0); next
}
/ DEBUG transport::netem: delivery thread load/ {
    b = field($0, "busy_pct") + 0
    if (b > busy_max) { busy_max = b; sched_at_max = field($0, "schedule_pct") + 0 }
    if (b > wb) { wb = b; wbs = field($0, "schedule_pct") + 0 }
    stamp($0); next
}
/ DEBUG transport::rate: rate controller / {
    if (trace) {
        printf "T|%s  %-14s rate %5s bw %5s deliv %5s q %4s rnd %s est %s ceil %5s ph %s sl %-5s app %-5s drain %-5s", stamp($0), field($0, "mode"), field($0, "rate_mbps"), field($0, "bandwidth_mbps"), field($0, "delivered_mbps"), field($0, "queue_ms"), field($0, "random_loss"), field($0, "loss_estimate"), field($0, "ceiling_mbps"), field($0, "phase"), field($0, "sender_limited"), field($0, "app_limited"), field($0, "draining")
        if (wb > 0) printf "  busy %d%% (sched %d%%)", wb, wbs
        if (wl > 0) printf "  late %d (max %.0f ms)", wl, wlm
        if (ws > 0) printf "  stalls %d (max %.0f ms)", ws, wsm
        printf "\n"
    }
    wl = 0; wlm = 0; ws = 0; wsm = 0; wb = 0; wbs = 0
    next
}
/ DEBUG transport::rate: startup ended/ { event($0, "startup ended"); next }
/ DEBUG transport::rate: standing queue/ { resets++; event($0, "standing queue"); next }
/ DEBUG transport::rate: loss above the random floor/ { caps++; event($0, "loss above"); next }
/transfer sender statistics/ { paced = field($0, "paced_ms"); idle = field($0, "idle_ms"); stamp($0); next }
/s: [0-9.]+ [kMGT]?bit\/s goodput/ {
    flush()
    match($0, /s: [0-9.]+ [kMGT]?bit\/s goodput/)
    split(substr($0, RSTART + 3, RLENGTH - 3), p, " ")
    v = p[1]; u = p[2]
    if (u ~ /^T/) v *= 1000; else if (u ~ /^M/) v /= 1e3; else if (u ~ /^k/) v /= 1e6; else if (u ~ /^bit/) v /= 1e9
    gbps = v; transfer++
    next
}
/ sent by server / {
    if (match($0, /[0-9]+ sent by server/)) sent = substr($0, RSTART, RLENGTH) + 0
    if (match($0, /observed loss [0-9.]+%/)) loss = substr($0, RSTART + 14, RLENGTH - 15)
    next
}
/^ *emulator: downlink/ {
    d = $0; sub(/;.*/, "", d)
    drops = 0
    if (match(d, /[0-9]+ receive-buffer drops/)) drops = substr(d, RSTART, RLENGTH) + 0
    flush()
    next
}
END { flush() }
'

rows=()
TIMEFORMAT='%U %S %R'
time_file=$(mktemp)
trap 'rm -f "$time_file"' EXIT
for ((run = 1; run <= runs; run++)); do
    status=0
    { time out=$("$exe" --log "$log" bench --size "$size" --repeat "$repeat" ${bench_args[@]+"${bench_args[@]}"} 2>&1) || status=$?; } 2> "$time_file"
    [ -z "$save" ] || printf '%s\n' "$out" > "$save/run-$run.log"
    if [ "$status" -ne 0 ]; then
        echo "run $run FAILED:" >&2
        echo "$out" >&2
        continue
    fi
    read -r user sys wall < "$time_file"
    parsed=$(awk -v run="$run" -v trace="$trace" "$summarize" <<< "$out")
    if [ "$trace" -eq 1 ]; then
        echo "--- run $run"
        grep '^T|' <<< "$parsed" | cut -c3- || true
    fi
    echo "run $run: cpu user ${user} s, system ${sys} s, wall ${wall} s"
    while IFS= read -r row; do rows+=("${row#R|}"); done < <(grep '^R|' <<< "$parsed" || true)
done

{
    printf 'run\ttransfer\tgbps\tloss\trxbuf\tpaced_ms\tidle_ms\tbusy_max\tsched\tlate\tlate_max_ms\tstalls\tstall_max_ms\tresets\tcaps\n'
    [ ${#rows[@]} -eq 0 ] || printf '%s\n' "${rows[@]}"
} | print_table
