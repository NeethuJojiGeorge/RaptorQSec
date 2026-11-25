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

# Warns when the kernel caps UDP socket buffers below the 8 MiB the transport requests: at
# Gbit/s rates small buffers drop packets whenever the receive thread is briefly busy.
check_socket_buffers() {
    local file limit
    for file in /proc/sys/net/core/rmem_max /proc/sys/net/core/wmem_max; do
        [ -r "$file" ] || continue
        limit=$(cat "$file")
        if [ "$limit" -lt 8388608 ]; then
            echo "warning: $(basename "$file") is $limit bytes; the transport asks for 8 MiB socket buffers." >&2
            echo "         Raise it for Gbit/s rates: sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216" >&2
        fi
    done
}
