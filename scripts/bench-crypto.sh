#!/usr/bin/env bash
# Measures what the data-channel protection costs: runs `transport bench` with the packet AEAD
# and the ESI permutation each on or off (four combinations), interleaved round by round, and
# prints warm goodput per combination relative to full protection (Linux port of
# bench-crypto.ps1).
#
#   cargo build --release -p transport --features insecure-bench --target-dir target/insecure
#   scripts/bench-crypto.sh
#   scripts/bench-crypto.sh --rounds 3 --only loopback --normal-exe target/release/transport
#
# Needs a build with the `insecure-bench` feature, kept in its own target directory so the
# normal release binary is not replaced. --normal-exe adds the normal build (always fully
# protected) as a fifth variant, to show the feature's switch checks cost nothing. Goodput is
# averaged over the warm transfers (all but the first of each session). --extra is passed to
# every run (e.g. "--socket-buffer 32M"). Takes roughly rounds x scenarios x variants x 6 s.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

rounds=5
repeat=3
size=256M
only=""
exe="$script_dir/../target/insecure/release/transport"
normal_exe=""
extra=""

usage() {
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --rounds N --repeat N --size SIZE --only a,b --exe PATH --normal-exe PATH"
    echo "         --extra \"ARGS\""
}
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds) rounds=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        --normal-exe) normal_exe=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ -x "$exe" ] || { echo "no insecure-bench build at $exe (see --help)" >&2; exit 1; }
check_socket_buffers "$extra"
read -r -a extra_args <<< "$extra"

scenarios=(
    "loopback|"
    "loopback-loss10|--loss 0.1"
    "rtt50|--delay 25ms"
)
# name|binary|flags
variants=(
    "aead+perm|$exe|"
    "aead only|$exe|--insecure-no-permutation"
    "perm only|$exe|--insecure-no-aead"
    "none|$exe|--insecure-no-aead --insecure-no-permutation"
)
[ -n "$normal_exe" ] && variants+=("normal build|$normal_exe|")

declare -A warm
for ((round = 1; round <= rounds; round++)); do
    for scenario in "${scenarios[@]}"; do
        name=${scenario%%|*}
        if [ -n "$only" ] && [[ ",$only," != *",$name,"* ]]; then continue; fi
        read -r -a scenario_args <<< "${scenario#*|}"
        for variant in "${variants[@]}"; do
            IFS='|' read -r vname vexe vflags <<< "$variant"
            read -r -a variant_args <<< "$vflags"
            if ! out=$("$vexe" --log error bench --size "$size" --repeat "$repeat" \
                "${scenario_args[@]}" "${variant_args[@]}" "${extra_args[@]}" 2>&1); then
                echo "$name / $vname FAILED:" >&2
                echo "$out" >&2
                continue
            fi
            mapfile -t goodput < <(goodputs_gbps <<< "$out")
            if [ ${#goodput[@]} -lt 2 ]; then echo "$name / $vname FAILED:" >&2; echo "$out" >&2; continue; fi
            warm["$name|$vname"]+="$(drop_first "${goodput[@]}" | tr '\n' ' ')"
            echo "round $round/$rounds $name / $vname: $(printf '%.2f ' "${goodput[@]}")Gbit/s" >&2
        done
    done
done

{
    printf 'scenario\tvariant\tgbps_warm\tsd\tn\tvs_full\n'
    for scenario in "${scenarios[@]}"; do
        name=${scenario%%|*}
        baseline=""
        for variant in "${variants[@]}"; do
            vname=${variant%%|*}
            values=${warm["$name|$vname"]:-}
            [ -n "$values" ] || continue
            # shellcheck disable=SC2086 # values is a space-separated list
            read -r mean sd n <<< "$(stats $values)"
            [ -n "$baseline" ] || baseline=$mean
            printf '%s\t%s\t%.2f\t%.2f\t%s\t%s\n' "$name" "$vname" "$mean" "$sd" "$n" \
                "$(awk -v m="$mean" -v b="$baseline" 'BEGIN { printf "%+.1f%%", (m / b - 1) * 100 }')"
        done
    done
} | print_table
