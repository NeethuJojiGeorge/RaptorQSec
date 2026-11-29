#!/usr/bin/env bash
# Compares packet corruption with the same rate of random loss: runs `transport bench` on an
# emulated path without impairment, with random loss p and with corruption p (one flipped bit
# per corrupted packet, in both directions, like netem's `corrupt`), interleaved round by
# round, and prints per variant the warm goodput, symbols received beyond K, observed loss and
# the datagrams the client rejected per transfer (Linux port of bench-corrupt.ps1).
#
#   scripts/bench-corrupt.sh
#   scripts/bench-corrupt.sh --rate 0.05 --rounds 5 --only rtt50
#   scripts/bench-corrupt.sh --insecure-exe target/insecure/release/transport
#
# The data channel's AEAD rejects every corrupted packet before its symbol is used, so
# corruption p should cost what loss p costs. --insecure-exe (a build with the
# `insecure-bench` feature) adds corruption without the AEAD for comparison: nothing detects
# corruption then, raptorq decodes corrupted symbols into wrong blocks, and transfers fail
# (a block does not match the expected random stream, or a corrupted packet number stalls the
# replay window until the stall timeout, 5 s here); its row counts the failed sessions and
# shows the first error. --extra is passed to every run. Takes roughly
# rounds x paths x variants x 6 s.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

rounds=3
repeat=4
size=256M
rate=0.02
only=""
exe="$script_dir/../target/release/transport"
insecure_exe=""
extra=""

usage() {
    sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --rounds N --repeat N --size SIZE --rate P --only a,b --exe PATH"
    echo "         --insecure-exe PATH --extra \"ARGS\""
}
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds) rounds=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --rate) rate=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        --insecure-exe) insecure_exe=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ -x "$exe" ] || { echo "no transport binary at $exe (cargo build --release -p transport)" >&2; exit 1; }
if [ -n "$insecure_exe" ] && [ ! -x "$insecure_exe" ]; then
    echo "no insecure-bench build at $insecure_exe" >&2
    exit 1
fi
check_socket_buffers "$extra"
read -r -a extra_args <<< "$extra"

# Every variant runs on the same emulated path, so they differ only in the impairment.
paths=(
    "rtt2|--delay 1ms"
    "rtt50|--delay 25ms"
)
# name|binary|flags
variants=(
    "clean|$exe|"
    "loss $rate|$exe|--loss $rate"
    "corrupt $rate|$exe|--corrupt $rate"
)
[ -n "$insecure_exe" ] &&
    variants+=("corrupt $rate, no AEAD|$insecure_exe|--corrupt $rate --insecure-no-aead --stall-timeout 5s")

declare -A warm beyond loss rejected transfers failed first_error
for ((round = 1; round <= rounds; round++)); do
    for path in "${paths[@]}"; do
        name=${path%%|*}
        if [ -n "$only" ] && [[ ",$only," != *",$name,"* ]]; then continue; fi
        read -r -a path_args <<< "${path#*|}"
        for variant in "${variants[@]}"; do
            IFS='|' read -r vname vexe vflags <<< "$variant"
            read -r -a variant_args <<< "$vflags"
            key="$name|$vname"
            if ! out=$("$vexe" --log error bench --size "$size" --repeat "$repeat" \
                "${path_args[@]}" "${variant_args[@]}" "${extra_args[@]}" 2>&1); then
                failed[$key]=$(( ${failed[$key]:-0} + 1 ))
                [ -n "${first_error[$key]:-}" ] ||
                    first_error[$key]=$(grep -iE 'error|panicked' <<< "$out" | head -n 1 | cut -c1-120)
                echo "round $round/$rounds $name / $vname: FAILED (${first_error[$key]})" >&2
                continue
            fi
            mapfile -t goodput < <(goodputs_gbps <<< "$out")
            mapfile -t beyond_runs < <(beyond_k <<< "$out")
            mapfile -t loss_runs < <(observed_losses <<< "$out")
            if [ ${#goodput[@]} -lt 2 ]; then echo "$name / $vname FAILED:" >&2; echo "$out" >&2; continue; fi
            warm[$key]+="$(drop_first "${goodput[@]}" | tr '\n' ' ')"
            beyond[$key]+="$(drop_first "${beyond_runs[@]}" | tr '\n' ' ')"
            loss[$key]+="$(drop_first "${loss_runs[@]}" | tr '\n' ' ')"
            rejected[$key]=$(( ${rejected[$key]:-0} + $(sum_matches 'client rejected [0-9]+' <<< "$out") ))
            transfers[$key]=$(( ${transfers[$key]:-0} + ${#goodput[@]} ))
            echo "round $round/$rounds $name / $vname: $(printf '%.2f ' "${goodput[@]}")Gbit/s" >&2
        done
    done
done

{
    printf 'path\tvariant\tgbps_warm\tsd\tn\tvs_clean\tbeyondK\tloss\trejected/transfer\tfailed\n'
    for path in "${paths[@]}"; do
        name=${path%%|*}
        baseline=""
        for variant in "${variants[@]}"; do
            vname=${variant%%|*}
            key="$name|$vname"
            values=${warm[$key]:-}
            if [ -z "$values" ] && [ -z "${failed[$key]:-}" ]; then continue; fi
            # shellcheck disable=SC2086 # space-separated lists
            read -r mean sd n <<< "$(stats $values)"
            # shellcheck disable=SC2086
            read -r b_mean _ _ <<< "$(stats ${beyond[$key]:-})"
            # shellcheck disable=SC2086
            read -r l_mean _ _ <<< "$(stats ${loss[$key]:-})"
            gbps="-" sdv="-" vs="-" bk="-" ls="-" per_transfer="-"
            if [ "$n" -gt 0 ]; then
                [ -n "$baseline" ] || baseline=$mean
                gbps=$(printf '%.2f' "$mean")
                sdv=$(printf '%.2f' "$sd")
                vs=$(awk -v m="$mean" -v b="$baseline" 'BEGIN { printf "%+.1f%%", (m / b - 1) * 100 }')
                bk=$(printf '%.2f%%' "$b_mean")
                ls=$(printf '%.2f%%' "$l_mean")
                per_transfer=$(awk -v r="${rejected[$key]:-0}" -v t="${transfers[$key]:-0}" \
                    'BEGIN { printf "%.0f", r / t }')
            fi
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$vname" \
                "$gbps" "$sdv" "$n" "$vs" "$bk" "$ls" "$per_transfer" "${failed[$key]:-0}"
        done
    done
} | print_table
for key in "${!first_error[@]}"; do
    echo "first error of $key: ${first_error[$key]}"
done
