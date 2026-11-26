# Helpers shared by the benchmark scripts (sourced, not run). Needs bash 4+ and awk.

# Decimal points everywhere (printf and awk reject "3.12" under comma locales).
export LC_ALL=C

# Aligns tab-separated lines on stdin into columns.
print_table() {
    if command -v column > /dev/null 2>&1; then
        column -t -s $'\t'
    else
        cat
    fi
}

# Prints the goodput values of `transport bench`/`get` output (stdin) in Gbit/s, one per line.
goodputs_gbps() {
    grep -oE 's: [0-9.]+ [kMGT]?bit/s goodput' | awk '{
        v = $2; u = $3
        if (u ~ /^T/) v *= 1000; else if (u ~ /^M/) v /= 1e3; else if (u ~ /^k/) v /= 1e6; else if (u ~ /^bit/) v /= 1e9
        printf "%.6f\n", v
    }' || true
}

# Prints "symbols received vs source symbols" percentages of the output on stdin.
beyond_k() {
    grep -oE '\([+-][0-9.]+% vs source symbols\)' | grep -oE '[+-][0-9.]+' || true
}

# Prints the total overhead percentages of the output on stdin.
overheads() {
    grep -oE 'overhead [0-9.]+%' | grep -oE '[0-9.]+' || true
}

# Prints the observed loss percentages of the output on stdin.
observed_losses() {
    grep -oE 'observed loss [0-9.]+%' | grep -oE '[0-9.]+' || true
}

# Sums the first number of every match of the extended regex $1 in the output on stdin
# (e.g. '[0-9]+ sent by server'); prints 0 if nothing matches.
sum_matches() {
    { grep -oE "$1" || true; } | awk '{ match($0, /[0-9]+/); s += substr($0, RSTART, RLENGTH) }
        END { printf "%.0f\n", s }'
}

# Prints where the server's data packets went, over all transfers of a `bench` output on
# stdin, as "loss rxbuf pre_emu" in percent of the packets the server sent: observed loss,
# emulated receive-buffer drops, and packets that never reached the emulator (dropped by the
# kernel before the client read them; slightly negative from control packets is noise).
# "- - -" without emulation.
loss_breakdown() {
    local out sent offered drops received
    out=$(cat)
    sent=$(sum_matches '[0-9]+ sent by server' <<< "$out")
    offered=$(sum_matches 'downlink [0-9]+ packets' <<< "$out")
    drops=$(sum_matches '[0-9]+ receive-buffer drops' <<< "$out")
    received=$(sum_matches '[0-9]+ symbols received' <<< "$out")
    if [ "$sent" -eq 0 ] || [ "$offered" -eq 0 ]; then
        echo "- - -"
        return
    fi
    awk -v s="$sent" -v o="$offered" -v d="$drops" -v r="$received" \
        'BEGIN { printf "%.2f %.2f %.2f\n", (s - r) * 100 / s, d * 100 / s, (s - o) * 100 / s }'
}

# Prints "mean sd n" of the numbers in the arguments ("nan nan 0" if there are none).
stats() {
    printf '%s\n' "$@" | awk 'NF { s += $1; ss += $1 * $1; n++ }
        END {
            if (n == 0) { print "nan nan 0"; exit }
            m = s / n; var = n > 1 ? (ss - n * m * m) / (n - 1) : 0
            if (var < 0) var = 0
            printf "%.4f %.4f %d\n", m, sqrt(var), n
        }'
}

# Prints all but the first of the arguments, one per line (warm transfers of a session).
drop_first() {
    shift
    printf '%s\n' "$@"
}

# Prints the bytes of a size such as 8M, 1.5G or 65536 (binary suffixes, as `transport`
# parses them); fails for anything else.
size_bytes() {
    awk -v s="$1" 'BEGIN {
        if (match(s, /^[0-9.]+/) == 0) exit 1
        n = substr(s, 1, RLENGTH); u = toupper(substr(s, RLENGTH + 1))
        sub(/I?B$/, "", u)
        if (u == "") m = 1; else if (u == "K") m = 1024; else if (u == "M") m = 1024 ^ 2
        else if (u == "G") m = 1024 ^ 3; else if (u == "T") m = 1024 ^ 4; else exit 1
        printf "%.0f\n", n * m
    }'
}

# Prints the socket buffer size `transport` requests with the given arguments
# (--socket-buffer SIZE, default 8 MiB).
requested_socket_buffer() {
    local -a words
    local size=8M i
    read -r -a words <<< "$*"
    for ((i = 0; i < ${#words[@]}; i++)); do
        case "${words[i]}" in
            --socket-buffer) size=${words[i + 1]:-$size} ;;
            --socket-buffer=*) size=${words[i]#*=} ;;
        esac
    done
    size_bytes "$size"
}

# Warns when Linux would grant less socket buffer than `transport` requests with the given
# arguments: it silently caps requests at net.core.rmem_max / wmem_max (often 208 KiB), and at
# Gbit/s rates small buffers drop packets whenever a thread is briefly busy.
check_socket_buffers() {
    local requested file name limit dir=${PROC_NET_CORE:-/proc/sys/net/core}
    local -a raise=()
    requested=$(requested_socket_buffer "$@") || return 0
    for file in "$dir/rmem_max" "$dir/wmem_max"; do
        [ -r "$file" ] || continue
        name=$(basename "$file")
        limit=$(cat "$file")
        if [ "$limit" -lt "$requested" ]; then
            echo "warning: net.core.$name is $limit bytes, below the $requested-byte socket buffers the transport requests (--socket-buffer, default 8 MiB)." >&2
            raise+=("net.core.$name=$requested")
        fi
    done
    if [ ${#raise[@]} -gt 0 ]; then
        echo "         Linux grants at most that limit. Raise it: sudo sysctl -w ${raise[*]}" >&2
    fi
}
