#!/usr/bin/env bash
# Benchmarks transfers from a remote server (started with scripts/remote-server.sh or
# scripts\remote-server.ps1): runs `transport get random:<seed>:<size> --repeat N` per scenario
# and variant, interleaved round by round, and prints warm goodput, symbols received beyond K,
# total overhead and observed loss.
#
#   scripts/remote-bench.sh --server 192.168.1.10
#   scripts/remote-bench.sh --server server.lan --size 64M --scenarios "real=;loss2=--loss 0.02"
#   # Cost of the protection (server started with --crypto [--normal-exe ...]):
#   scripts/remote-bench.sh --server 192.168.1.10 --crypto [--normal]
#
# Needs ca.pem, client.pem and client.key from the server in --cert-dir. --server must be a
# name or address in the server certificate (else pass --server-name).
#
# Scenarios are "name=flags" separated by ";": flags are added to `get`, typically netem flags
# that emulate impairments on top of the real path (e.g. "--delay 25ms --loss 0.02"); the
# default "real=" uses the path as it is.
#
# Each session fetches --repeat times; the first transfer includes the rate controller's
# startup and is reported separately ("cold"). Pick --size so a transfer takes a few seconds on
# the path (e.g. 256M at 1 Gbit/s, 32M at 100 Mbit/s). Duration: about
# rounds x scenarios x variants x repeat x (transfer time + 1 s).
#
# --crypto runs the variants of remote-server --crypto (ports port+0/2/4/6, --normal adds
# port+8) with the insecure-bench build (--insecure-exe), passing --insecure-no-aead where the
# server has the AEAD off. --extra is passed to every `get` (e.g. "--max-udp-payload 1200" on
# paths with a smaller MTU, such as VPNs).
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

server=""
port=4433
cert_dir="$script_dir/../certs"
server_name=""
size=256M
repeat=3
rounds=3
scenarios="real="
crypto=0
normal=0
exe="$script_dir/../target/release/transport"
insecure_exe="$script_dir/../target/insecure/release/transport"
extra=""

usage() {
    sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --server HOST --port N --cert-dir DIR --server-name NAME --size SIZE --repeat N"
    echo "         --rounds N --scenarios \"name=flags;...\" --crypto --normal --exe PATH"
    echo "         --insecure-exe PATH --extra \"ARGS\""
}
while [ $# -gt 0 ]; do
    case "$1" in
        --server) server=$2; shift 2 ;;
        --port) port=$2; shift 2 ;;
        --cert-dir) cert_dir=$2; shift 2 ;;
        --server-name) server_name=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --repeat) repeat=$2; shift 2 ;;
        --rounds) rounds=$2; shift 2 ;;
        --scenarios) scenarios=$2; shift 2 ;;
        --crypto) crypto=1; shift ;;
        --normal) normal=1; shift ;;
        --exe) exe=$2; shift 2 ;;
        --insecure-exe) insecure_exe=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
[ -n "$server" ] || { echo "--server is required" >&2; usage >&2; exit 2; }
for file in ca.pem client.pem client.key; do
    [ -f "$cert_dir/$file" ] || {
        echo "missing $cert_dir/$file: copy ca.pem, client.pem and client.key from the server's cert directory" >&2
        exit 1
    }
done
cert_dir=$(cd "$cert_dir" && pwd)
check_socket_buffers "$extra"

# Variants: name|binary|QUIC port|client flags.
variants=()
if [ "$crypto" = 1 ]; then
    variants+=("aead+perm|$insecure_exe|$port|")
    variants+=("aead only|$insecure_exe|$((port + 2))|")
    variants+=("perm only|$insecure_exe|$((port + 4))|--insecure-no-aead")
    variants+=("none|$insecure_exe|$((port + 6))|--insecure-no-aead")
    [ "$normal" = 1 ] && variants+=("normal build|$exe|$((port + 8))|")
else
    variants+=("default|$exe|$port|")
fi
for variant in "${variants[@]}"; do
    binary=$(cut -d'|' -f2 <<< "$variant")
    [ -x "$binary" ] || { echo "no transport binary at $binary (see --help)" >&2; exit 1; }
done

# Scenarios: name|flags.
scenario_list=()
IFS=';' read -r -a entries <<< "$scenarios"
for entry in "${entries[@]}"; do
    [ -n "${entry// /}" ] || continue
    name=${entry%%=*}
    flags=""
    [[ $entry == *=* ]] && flags=${entry#*=}
    scenario_list+=("$(echo "$name" | xargs)|$flags")
done

target_of() { # quic_port
    if [[ $server == *:* && $server != \[* ]]; then echo "[$server]:$1"; else echo "$server:$1"; fi
}

declare -A cold warm beyond overhead loss
for ((round = 1; round <= rounds; round++)); do
    for scenario in "${scenario_list[@]}"; do
        sname=${scenario%%|*}
        read -r -a scenario_args <<< "${scenario#*|}"
        for variant in "${variants[@]}"; do
            IFS='|' read -r vname binary quic_port flags <<< "$variant"
            read -r -a variant_args <<< "$flags"
            read -r -a extra_args <<< "$extra"
            args=(--log error get "random:$round:$size" --repeat "$repeat" --server "$(target_of "$quic_port")"
                --ca "$cert_dir/ca.pem" --cert "$cert_dir/client.pem" --key "$cert_dir/client.key")
            [ -z "$server_name" ] || args+=(--server-name "$server_name")
            args+=("${variant_args[@]}" "${scenario_args[@]}" "${extra_args[@]}")
            status=0
            out=$("$binary" "${args[@]}" 2>&1) || status=$?
            mapfile -t goodput < <(goodputs_gbps <<< "$out" | awk '{ printf "%.3f\n", $1 * 1000 }')
            if [ "$status" -ne 0 ] || [ ${#goodput[@]} -eq 0 ]; then
                echo "round $round $sname / $vname FAILED:" >&2
                echo "$out" >&2
                continue
            fi
            rtt=$(grep -oE 'handshake RTT [^ ]+ [^ ,]+' <<< "$out" | head -n 1 | cut -d' ' -f3- || true)
            echo "round $round/$rounds $sname / $vname: $(printf '%.0f ' "${goodput[@]}")Mbit/s (handshake RTT $rtt)" >&2
            key="$sname|$vname"
            cold[$key]+="${goodput[0]} "
            warm[$key]+="$(drop_first "${goodput[@]}" | tr '\n' ' ')"
            beyond[$key]+="$(beyond_k <<< "$out" | tr '\n' ' ')"
            overhead[$key]+="$(overheads <<< "$out" | tr '\n' ' ')"
            loss[$key]+="$(observed_losses <<< "$out" | tr '\n' ' ')"
        done
    done
done

mean_of() { stats $1 | cut -d' ' -f1; } # values (space-separated)
{
    printf 'scenario\tvariant\tmbps_warm\tsd\tn\tmbps_cold\tbeyondK\toverhead\tloss\tvs_first\n'
    for scenario in "${scenario_list[@]}"; do
        sname=${scenario%%|*}
        baseline=""
        for variant in "${variants[@]}"; do
            vname=${variant%%|*}
            key="$sname|$vname"
            [ -n "${cold[$key]:-}" ] || continue
            values=${warm[$key]:-}
            [ -n "${values// /}" ] || values=${cold[$key]}
            # shellcheck disable=SC2086 # values is a space-separated list
            read -r mean sd n <<< "$(stats $values)"
            [ -n "$baseline" ] || baseline=$mean
            printf '%s\t%s\t%.0f\t%.0f\t%s\t%.0f\t%.2f%%\t%.2f%%\t%.2f%%\t%s\n' "$sname" "$vname" \
                "$mean" "$sd" "$n" "$(mean_of "${cold[$key]}")" "$(mean_of "${beyond[$key]}")" \
                "$(mean_of "${overhead[$key]}")" "$(mean_of "${loss[$key]}")" \
                "$(awk -v m="$mean" -v b="$baseline" 'BEGIN { printf "%+.1f%%", (m / b - 1) * 100 }')"
        done
    done
} | print_table
