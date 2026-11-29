#!/usr/bin/env bash
# Runs `transport bench` over a fixed matrix of emulated network paths and prints mean goodput,
# symbols received beyond K and total overhead per scenario (Linux port of bench-matrix.ps1),
# and where the sent packets went, in percent of them: loss (observed), rxbuf (dropped by the
# emulated receive buffer: the client did not keep up), pre_emu (never reached the emulator:
# dropped by the kernel before the client read them).
#
#   scripts/bench-matrix.sh --label main
#   scripts/bench-matrix.sh --only rtt50,rtt100-loss2 --extra "--interleave 4"
#   scripts/bench-matrix.sh --exe ../other-worktree/target/release/transport
#
# Build first: cargo build --release -p transport. Means include the first transfer of each
# session (rate-controller startup). Single runs vary by about +-10% on a busy machine; compare
# configurations back to back. Takes roughly 11 scenarios x --repeat x 3 s.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

label=run
repeat=4
size=256M
only=""
extra=""
exe="$script_dir/../target/release/transport"

usage() {
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --label NAME --repeat N --size SIZE --only a,b --extra \"ARGS\" --exe PATH"
}
while [ $# -gt 0 ]; do
    case "$1" in
        --label) label=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --only) only=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ -x "$exe" ] || { echo "no transport binary at $exe (cargo build --release -p transport)" >&2; exit 1; }
check_socket_buffers "$extra"

scenarios=(
    "loopback|"
    "rtt50|--delay 25ms"
    "rtt100-loss2|--delay 50ms --loss 0.02"
    "rtt100-loss10|--delay 50ms --loss 0.1"
    "rtt50-burst1ms|--delay 25ms --loss 0.02 --loss-burst 1ms"
    "rtt50-cjit-loss2|--delay 25ms --jitter 5ms --jitter-time 20ms --loss 0.02"
    "rtt50-jit5-loss2|--delay 25ms --jitter 5ms --loss 0.02"
    # 2% of the packets with a flipped bit: the AEAD rejects them, so like 2% random loss.
    "rtt50-corrupt2|--delay 25ms --corrupt 0.02"
    # A 1 Gbit/s bottleneck with its 1000-packet queue: pacing above it only overflows.
    "rtt50-bneck1g|--delay 25ms --link-rate 1G"
    "rtt50-bneck1g-loss2|--delay 25ms --loss 0.02 --link-rate 1G"
    # A 2 Gbit/s bottleneck with a 15 MB queue, like a receive buffer: overflows late.
    "rtt50-bneck2g-deepq|--delay 25ms --link-rate 2G --queue-limit 11000"
)

rows=()
for entry in "${scenarios[@]}"; do
    name=${entry%%|*}
    flags=${entry#*|}
    if [ -n "$only" ] && [[ ",$only," != *",$name,"* ]]; then continue; fi
    read -r -a scenario_args <<< "$flags"
    read -r -a extra_args <<< "$extra"
    if ! out=$("$exe" --log error bench --size "$size" --repeat "$repeat" "${scenario_args[@]}" "${extra_args[@]}" 2>&1); then
        echo "$name FAILED:" >&2
        echo "$out" >&2
        continue
    fi
    mapfile -t goodput < <(goodputs_gbps <<< "$out")
    mapfile -t beyond < <(beyond_k <<< "$out")
    mapfile -t overhead < <(overheads <<< "$out")
    if [ ${#goodput[@]} -eq 0 ]; then echo "$name FAILED:" >&2; echo "$out" >&2; continue; fi
    read -r g_mean _ _ <<< "$(stats "${goodput[@]}")"
    read -r b_mean _ _ <<< "$(stats "${beyond[@]}")"
    read -r o_mean _ _ <<< "$(stats "${overhead[@]}")"
    read -r loss rxbuf pre_emu <<< "$(loss_breakdown <<< "$out")"
    rows+=("$(printf '%s\t%s\t%.2f\t%s\t%.2f\t%s\t%.2f\t%s\t%s\t%s' "$label" "$name" "$g_mean" \
        "$(printf '%.2f ' "${goodput[@]}")" "$b_mean" "$(printf '%.2f ' "${beyond[@]}")" "$o_mean" \
        "$loss" "$rxbuf" "$pre_emu")")
done

{
    printf 'label\tscenario\tgbps_mean\tgbps_runs\tbeyondK\tbeyond_runs\toverhead\tloss\trxbuf\tpre_emu\n'
    printf '%s\n' "${rows[@]}"
} | print_table
