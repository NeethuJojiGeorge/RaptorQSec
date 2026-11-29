#!/usr/bin/env bash
# Measures what packet corruption costs with and without the data-channel protection: runs
# `transport bench` on emulated paths without impairment, with random loss p and with
# corruption p (one flipped bit per corrupted packet, in both directions, like netem's
# `corrupt`), each with the packet AEAD and the ESI permutation on or off (the four
# combinations of bench-crypto), interleaved round by round. Prints per combination the warm
# goodput, relative to full protection under the same impairment (vs_full) and to the same
# protection without impairment (vs_clean), symbols received beyond K, observed loss, the
# datagrams the client rejected per transfer and the failed sessions (Linux port of
# bench-corrupt.ps1).
#
#   cargo build --release -p transport --features insecure-bench --target-dir target/insecure
#   scripts/bench-corrupt.sh
#   scripts/bench-corrupt.sh --rate 0.05 --rounds 5 --only rtt50 --normal-exe target/release/transport
#
# Needs a build with the `insecure-bench` feature, kept in its own target directory; every row
# runs it, so rows differ only in impairment and switches. --normal-exe adds the normal build
# (always fully protected). With the AEAD every corrupted packet is rejected before its symbol
# is used, so corruption p should cost what loss p costs. Without it nothing detects
# corruption: raptorq decodes corrupted symbols into wrong blocks and transfers fail (a block
# does not match the expected random stream, or a corrupted packet number stalls the replay
# window until the stall timeout, 5 s with corruption); those rows count the failed sessions,
# and the first error of each is printed. --extra is passed to every run. Takes roughly
# rounds x paths x 12 x 6 s (about 7 minutes by default).
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

rounds=3
repeat=4
size=256M
rate=0.02
only=""
exe="$script_dir/../target/insecure/release/transport"
normal_exe=""
extra=""

usage() {
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --rounds N --repeat N --size SIZE --rate P --only a,b --exe PATH"
    echo "         --normal-exe PATH --extra \"ARGS\""
}
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds) rounds=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --rate) rate=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        --normal-exe) normal_exe=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ -x "$exe" ] || { echo "no insecure-bench build at $exe (see --help)" >&2; exit 1; }
if [ -n "$normal_exe" ] && [ ! -x "$normal_exe" ]; then
    echo "no transport binary at $normal_exe" >&2
    exit 1
fi
check_socket_buffers "$extra"
read -r -a extra_args <<< "$extra"

# Every run of a path uses the same emulated delay.
paths=(
    "rtt2|--delay 1ms"
    "rtt50|--delay 25ms"
)
# name|flags; the first is the baseline of vs_clean.
impairments=(
    "clean|"
    "loss $rate|--loss $rate"
    "corrupt $rate|--corrupt $rate --stall-timeout 5s"
)
# name|binary|flags; the first is the baseline of vs_full.
protections=(
    "aead+perm|$exe|"
    "aead only|$exe|--insecure-no-permutation"
    "perm only|$exe|--insecure-no-aead"
    "none|$exe|--insecure-no-aead --insecure-no-permutation"
)
[ -n "$normal_exe" ] && protections+=("normal build|$normal_exe|")

declare -A warm beyond loss rejected transfers failed first_error
for ((round = 1; round <= rounds; round++)); do
    for path in "${paths[@]}"; do
        name=${path%%|*}
        if [ -n "$only" ] && [[ ",$only," != *",$name,"* ]]; then continue; fi
        read -r -a path_args <<< "${path#*|}"
        for impairment in "${impairments[@]}"; do
            IFS='|' read -r iname iflags <<< "$impairment"
            read -r -a impairment_args <<< "$iflags"
            for protection in "${protections[@]}"; do
                IFS='|' read -r pname pexe pflags <<< "$protection"
                read -r -a protection_args <<< "$pflags"
                key="$name|$iname|$pname"
                label="round $round/$rounds $name / $iname / $pname"
                status=0
                out=$("$pexe" --log error bench --size "$size" --repeat "$repeat" \
                    "${path_args[@]}" "${impairment_args[@]}" "${protection_args[@]}" \
                    "${extra_args[@]}" 2>&1) || status=$?
                mapfile -t goodput < <(goodputs_gbps <<< "$out")
                if [ "$status" -ne 0 ] || [ ${#goodput[@]} -lt "$repeat" ]; then
                    failed[$key]=$(( ${failed[$key]:-0} + 1 ))
                    if [ -z "${first_error[$key]:-}" ]; then
                        first_error[$key]=$(awk 'tolower($0) ~ /error|panicked/ { print substr($0, 1, 120); exit }' <<< "$out")
                        [ -n "${first_error[$key]}" ] ||
                            first_error[$key]="exit status $status, ${#goodput[@]} of $repeat transfers"
                    fi
                    echo "$label: FAILED (${first_error[$key]})" >&2
                    continue
                fi
                mapfile -t beyond_runs < <(beyond_k <<< "$out")
                mapfile -t loss_runs < <(observed_losses <<< "$out")
                warm[$key]+="$(drop_first "${goodput[@]}" | tr '\n' ' ')"
                beyond[$key]+="$(drop_first "${beyond_runs[@]}" | tr '\n' ' ')"
                loss[$key]+="$(drop_first "${loss_runs[@]}" | tr '\n' ' ')"
                rejected[$key]=$(( ${rejected[$key]:-0} + $(sum_matches 'client rejected [0-9]+' <<< "$out") ))
                transfers[$key]=$(( ${transfers[$key]:-0} + ${#goodput[@]} ))
                echo "$label: $(printf '%.2f ' "${goodput[@]}")Gbit/s" >&2
            done
        done
    done
done

# Mean warm goodput per row, for the relative columns.
declare -A mean_of
for key in "${!warm[@]}"; do
    # shellcheck disable=SC2086 # space-separated list
    read -r m _ n <<< "$(stats ${warm[$key]})"
    if [ "$n" -gt 0 ]; then mean_of[$key]=$m; fi
done
# Prints $1 relative to $2 in percent, or "-" if either is missing.
relative() {
    if [ -n "$1" ] && [ -n "$2" ]; then
        awk -v m="$1" -v b="$2" 'BEGIN { printf "%+.1f%%", (m / b - 1) * 100 }'
    else
        printf -- '-'
    fi
}

full=${protections[0]%%|*}
clean=${impairments[0]%%|*}
{
    printf 'path\timpairment\tprotection\tgbps_warm\tsd\tn\tvs_full\tvs_clean\tbeyondK\tloss\trejected/transfer\tfailed\n'
    for path in "${paths[@]}"; do
        name=${path%%|*}
        for impairment in "${impairments[@]}"; do
            iname=${impairment%%|*}
            for protection in "${protections[@]}"; do
                pname=${protection%%|*}
                key="$name|$iname|$pname"
                if [ -z "${warm[$key]:-}" ] && [ -z "${failed[$key]:-}" ]; then continue; fi
                # shellcheck disable=SC2086 # space-separated lists
                read -r mean sd n <<< "$(stats ${warm[$key]:-})"
                # shellcheck disable=SC2086
                read -r b_mean _ b_n <<< "$(stats ${beyond[$key]:-})"
                # shellcheck disable=SC2086
                read -r l_mean _ l_n <<< "$(stats ${loss[$key]:-})"
                gbps="-" sdv="-" vs_full="-" vs_clean="-" bk="-" ls="-" per_transfer="-"
                if [ "$n" -gt 0 ]; then
                    full_key="$name|$iname|$full"
                    clean_key="$name|$clean|$pname"
                    gbps=$(printf '%.2f' "$mean")
                    sdv=$(printf '%.2f' "$sd")
                    vs_full=$(relative "$mean" "${mean_of[$full_key]:-}")
                    vs_clean=$(relative "$mean" "${mean_of[$clean_key]:-}")
                    if [ "$b_n" -gt 0 ]; then bk=$(printf '%.2f%%' "$b_mean"); fi
                    if [ "$l_n" -gt 0 ]; then ls=$(printf '%.2f%%' "$l_mean"); fi
                    per_transfer=$(awk -v r="${rejected[$key]:-0}" -v t="${transfers[$key]:-0}" \
                        'BEGIN { printf "%.0f", r / t }')
                fi
                printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$iname" "$pname" \
                    "$gbps" "$sdv" "$n" "$vs_full" "$vs_clean" "$bk" "$ls" "$per_transfer" \
                    "${failed[$key]:-0}"
            done
        done
    done
} | print_table
for path in "${paths[@]}"; do
    for impairment in "${impairments[@]}"; do
        for protection in "${protections[@]}"; do
            key="${path%%|*}|${impairment%%|*}|${protection%%|*}"
            if [ -n "${first_error[$key]:-}" ]; then echo "first error of $key: ${first_error[$key]}"; fi
        done
    done
done
