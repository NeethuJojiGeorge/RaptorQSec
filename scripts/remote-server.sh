#!/usr/bin/env bash
# Starts the transport server for benchmarks between two machines. Run it on the server
# machine; run scripts/remote-bench.sh (Linux) or scripts\remote-bench.ps1 (Windows) on the
# client machine. Stop it with Ctrl+C.
#
#   # First run: create certificates for the names/addresses clients will connect to.
#   scripts/remote-server.sh --names 192.168.1.10,server.lan
#   # Cost of the protection: four servers with the AEAD and the ESI permutation on/off.
#   scripts/remote-server.sh --crypto --normal-exe target/release/transport
#
# Certificates: without <cert-dir>/server.pem, --names is required and `transport gen-certs`
# creates a CA plus server and client certificates there. Copy ca.pem, client.pem and
# client.key to the client machine's cert directory (client.key is secret; use scp).
#
# Ports (UDP, open them in the firewall): QUIC on --port, data channel on --port + 1. With
# --crypto, one server per protection variant (insecure-bench build, --exe):
#     port + 0  AEAD and permutation        port + 4  permutation only (no AEAD)
#     port + 2  AEAD only (no permutation)  port + 6  neither
#     port + 8  normal build (--normal-exe, optional)
# each with its data port one above. remote-bench --crypto uses the same layout. Their logs go
# to --log-dir. --extra is passed to every server (e.g. "--max-rate 1G"). Ctrl+C, SIGTERM or
# --stop-after SECONDS (e.g. for servers started over SSH) stop all servers.
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
source "$script_dir/common.sh"

names=""
cert_dir="$script_dir/../certs"
bind=0.0.0.0
port=4433
crypto=0
normal_exe=""
exe=""
extra=""
log_dir="$script_dir/../server-logs"
stop_after=0

usage() {
    sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
    echo "options: --names a,b --cert-dir DIR --bind ADDR --port N --crypto --normal-exe PATH"
    echo "         --exe PATH --extra \"ARGS\" --log-dir DIR --stop-after SECONDS"
}
while [ $# -gt 0 ]; do
    case "$1" in
        --names) names=$2; shift 2 ;;
        --cert-dir) cert_dir=$2; shift 2 ;;
        --bind) bind=$2; shift 2 ;;
        --port) port=$2; shift 2 ;;
        --crypto) crypto=1; shift ;;
        --normal-exe) normal_exe=$2; shift 2 ;;
        --exe) exe=$2; shift 2 ;;
        --extra) extra=$2; shift 2 ;;
        --log-dir) log_dir=$2; shift 2 ;;
        --stop-after) stop_after=$2; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
if [ -z "$exe" ]; then
    if [ "$crypto" = 1 ]; then exe="$script_dir/../target/insecure/release/transport"
    else exe="$script_dir/../target/release/transport"; fi
fi
if [ ! -x "$exe" ]; then
    if [ "$crypto" = 1 ]; then
        echo "no insecure-bench build at $exe (cargo build --release -p transport --features insecure-bench --target-dir target/insecure)" >&2
    else
        echo "no transport binary at $exe (cargo build --release -p transport)" >&2
    fi
    exit 1
fi
[ -z "$normal_exe" ] || [ -x "$normal_exe" ] || { echo "no transport binary at $normal_exe" >&2; exit 1; }
check_socket_buffers "$extra"

# Certificates.
if [ ! -f "$cert_dir/server.pem" ]; then
    if [ -z "$names" ]; then
        echo "no certificates in $cert_dir: pass --names with this machine's DNS names/IP addresses (as clients connect to it)" >&2
        exit 1
    fi
    gen_args=(gen-certs --out-dir "$cert_dir")
    IFS=',' read -r -a name_list <<< "$names"
    for name in "${name_list[@]}"; do gen_args+=(--name "$name"); done
    "$exe" "${gen_args[@]}"
elif [ -n "$names" ]; then
    echo "warning: $cert_dir already has certificates; --names ignored (delete the directory to regenerate)" >&2
fi
cert_dir=$(cd "$cert_dir" && pwd)
echo "Client files: $cert_dir/ca.pem, client.pem, client.key (client.key is secret)."
echo "  e.g. scp $cert_dir/{ca.pem,client.pem,client.key} user@client:raptorq-transport/certs/"

# Servers: name|binary|QUIC port|flags.
instances=()
if [ "$crypto" = 1 ]; then
    instances+=("AEAD and permutation|$exe|$port|")
    instances+=("AEAD only|$exe|$((port + 2))|--insecure-no-permutation")
    instances+=("permutation only|$exe|$((port + 4))|--insecure-no-aead")
    instances+=("neither|$exe|$((port + 6))|--insecure-no-aead --insecure-no-permutation")
    [ -n "$normal_exe" ] && instances+=("normal build|$normal_exe|$((port + 8))|")
else
    instances+=("server|$exe|$port|")
fi
last=${instances[-1]}
last_port=$(($(cut -d'|' -f3 <<< "$last") + 1))
echo "Firewall: allow inbound UDP $port-$last_port, e.g. sudo ufw allow $port:$last_port/udp"

server_args() { # quic_port flags
    local listen=$bind
    [[ $bind == *:* ]] && listen="[$bind]"
    local -a flag_args extra_args
    read -r -a flag_args <<< "$2"
    read -r -a extra_args <<< "$extra"
    args=(server --listen "$listen:$1" --data-port "$(($1 + 1))" --cert "$cert_dir/server.pem"
        --key "$cert_dir/server.key" --client-ca "$cert_dir/ca.pem" "${flag_args[@]}" "${extra_args[@]}")
}

if [ ${#instances[@]} -eq 1 ] && [ "$stop_after" -le 0 ]; then
    server_args "$port" ""
    echo "Serving on UDP $port (QUIC) and $((port + 1)) (data); Ctrl+C stops."
    exec "$exe" "${args[@]}"
fi

mkdir -p "$log_dir"
pids=()
timer=""
cleanup() {
    trap - EXIT INT TERM
    [ ${#pids[@]} -eq 0 ] || kill "${pids[@]}" 2> /dev/null || true
    [ -z "$timer" ] || kill "$timer" 2> /dev/null || true
    wait 2> /dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM
for instance in "${instances[@]}"; do
    IFS='|' read -r name binary quic_port flags <<< "$instance"
    server_args "$quic_port" "$flags"
    "$binary" "${args[@]}" > "$log_dir/server-$quic_port.out" 2> "$log_dir/server-$quic_port.log" &
    pids+=($!)
    echo "  port $quic_port: $name  (log $log_dir/server-$quic_port.log)"
done
if [ "$stop_after" -gt 0 ]; then
    sleep "$stop_after" &
    timer=$!
    echo "Serving ${#instances[@]} server(s); Ctrl+C stops all or after $stop_after s."
else
    echo "Serving ${#instances[@]} server(s); Ctrl+C stops all."
fi
# Returns when any server exits or the timer expires; the EXIT trap stops the rest.
wait -n
if [ -n "$timer" ] && ! kill -0 "$timer" 2> /dev/null; then
    timer=""
    echo "Stopping after $stop_after s."
    exit 0
fi
echo "a server process exited; see $log_dir" >&2
exit 1
