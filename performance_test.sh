#!/bin/bash
#
# Performance test: PQDR-QUIC vs vanilla QUIC, end-to-end file transfer over
# loopback with the quiche-server and quiche-client apps.
#
# No test data is stored, on disk or in memory:
#
# - Timed runs serve a sparse file (created instantly with `truncate`, which
#   takes no disk space and reads back as zeros at memory speed), streamed by
#   the server as the connection takes it. The client's output is only
#   counted, so nothing else competes for CPU during the measurement.
#
# - Before the timed runs, one untimed run per configuration checks data
#   integrity: random data from /dev/urandom is streamed through a named
#   pipe and hashed on both sides. (Hashing during the timed runs would slow
#   them down noticeably on machines with few cores.)
#
# Plain QUIC and PQDR-QUIC take turns, PQDR-QUIC once with each of the
# payload ciphers given with --ciphers. By default TLS, and so plain QUIC,
# uses ChaCha20-Poly1305 (the apps prefer it), as do PQDR-QUIC payloads, so the
# comparison isolates the cost of PQDR-QUIC's per-packet ratchet. With
# --tls-cipher default, TLS picks AES-128-GCM on CPUs with AES instructions.
#
# With --perf, perf stat also counts the CPU cycles that client and server
# spend in user space during each timed run (and in the kernel where
# kernel.perf_event_paranoid allows it), reported per byte transferred.
# Cycles do not change with the CPU's frequency, unlike throughput. Without
# cycle counters (a VM without a PMU), it counts CPU time instead.

set -uo pipefail

cd "$(dirname "$0")"

FILE_SIZE_GB=20
RUNS=1
VERIFY=1
PORT=4433
CIPHERS="chacha20"
TLS_CIPHER=chacha20
PERF=0

usage() {
    echo "Usage: $0 [--runs N] [--size GB] [--no-verify] [--port PORT]"
    echo "  --runs N     Number of timed runs per configuration (default: 1)"
    echo "  --size GB    Transfer size in GiB (default: 20)"
    echo "  --no-verify  Skip the data integrity check"
    echo "  --port PORT  UDP port for the server (default: 4433)"
    echo "  --ciphers \"C ...\"  PQDR-QUIC payload ciphers to test, from chacha20,"
    echo "               aes256gcm and aegis256 (default: chacha20)"
    echo "  --tls-cipher chacha20|default  TLS cipher: ChaCha20-Poly1305, or the"
    echo "               TLS library's choice (default: chacha20)"
    echo "  --perf       Also count client and server CPU cycles per byte with"
    echo "               perf stat (CPU time where there are no cycle counters)"
    echo "  --help       Show this help message"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --runs)
            RUNS="$2"
            shift 2
            ;;
        --size)
            FILE_SIZE_GB="$2"
            shift 2
            ;;
        --no-verify)
            VERIFY=0
            shift
            ;;
        --port)
            PORT="$2"
            shift 2
            ;;
        --ciphers)
            CIPHERS="$2"
            shift 2
            ;;
        --tls-cipher)
            TLS_CIPHER="$2"
            shift 2
            ;;
        --perf)
            PERF=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# The name that the client prints for each PQDR-QUIC cipher.
cipher_name() {
    case $1 in
        chacha20) echo "ChaCha20-Poly1305" ;;
        aes256gcm) echo "AES-256-GCM" ;;
        aegis256) echo "AEGIS-256" ;;
        *) return 1 ;;
    esac
}

CONFIGS=(vanilla)
for cipher in $CIPHERS; do
    if ! cipher_name "$cipher" > /dev/null; then
        echo "Unknown cipher: $cipher"
        usage
        exit 1
    fi
    CONFIGS+=("pqdr-$cipher")
done

case $TLS_CIPHER in
    chacha20 | default) ;;
    *)
        echo "Unknown TLS cipher: $TLS_CIPHER"
        usage
        exit 1
        ;;
esac

# config_label <config>
config_label() {
    if [ "$1" = vanilla ]; then
        echo "Vanilla QUIC"
    else
        echo "PQDR-QUIC ($(cipher_name "${1#pqdr-}"))"
    fi
}

# config_args <config>: the app options for a configuration, on both ends.
config_args() {
    if [ "$TLS_CIPHER" = default ]; then
        echo --no-chacha20-preference
    fi

    if [ "$1" = vanilla ]; then
        echo --disable-pqdr
    else
        echo --pqdr-cipher "${1#pqdr-}"
    fi
}

SERVER_BIN=./target/release/quiche-server
CLIENT_BIN=./target/release/quiche-client
RESULTS_FILE="performance_results.txt"
FILE_SIZE_BYTES=$((FILE_SIZE_GB * 1024 * 1024 * 1024))

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
NC='\033[0m' # No Color

for tool in bc mkfifo truncate timeout; do
    if ! command -v "$tool" > /dev/null; then
        echo -e "${RED}Error: '$tool' is required but not installed${NC}"
        exit 1
    fi
done

if [ ! -x "$SERVER_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
    echo -e "${RED}Error: $SERVER_BIN and $CLIENT_BIN not found${NC}"
    echo "Build them first with: cargo build --release --package=quiche_apps"
    exit 1
fi

# Events for --perf: user-space cycles and instructions, kernel cycles where
# perf_event_paranoid allows them, and CPU time, which perf can always count.
PERF_EVENTS=
if [ "$PERF" = 1 ]; then
    if ! command -v perf > /dev/null; then
        echo -e "${RED}Error: --perf needs 'perf' (Arch: perf, Ubuntu: linux-tools-\$(uname -r))${NC}"
        exit 1
    fi

    if perf stat -e cycles:u true > /dev/null 2>&1; then
        PERF_EVENTS="cycles:u,instructions:u"
        if perf stat -e cycles:k true > /dev/null 2>&1; then
            PERF_EVENTS+=",cycles:k"
        fi
        PERF_EVENTS+=",task-clock"
    else
        PERF_EVENTS="task-clock"
        echo -e "${YELLOW}No CPU cycle counters (a VM without a PMU?): counting CPU time only${NC}"
    fi
fi

if command -v b3sum > /dev/null; then
    HASH_TOOL=b3sum
else
    HASH_TOOL=md5sum
fi

# Test data lives in a temporary directory (the sparse file takes no space).
WWW=$(mktemp -d)
SERVER_LOG="$WWW/server.log"
SERVER_PID=
PERF_SERVER_PID=

GENERATOR_PID=

# Stops the random data generator, which may be blocked on the named pipe.
stop_generator() {
    if [ -n "$GENERATOR_PID" ]; then
        # Opening the pipe for reading unblocks a writer waiting to open it;
        # closing it makes the writer fail.
        if [ -p "$WWW/random.bin" ]; then
            timeout 1 cat "$WWW/random.bin" > /dev/null 2>&1 || true
        fi

        wait "$GENERATOR_PID" 2> /dev/null || true
        GENERATOR_PID=
    fi

    rm -f "$WWW/random.bin"
}

cleanup() {
    stop_server
    stop_generator
    rm -rf "$WWW"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

truncate -s "$FILE_SIZE_BYTES" "$WWW/zeros.bin"

COMMON_ARGS=(
    --max-data 25000000000
    --max-stream-data 25000000000
    --idle-timeout 300000
)

echo "=============================================="
echo "QUIC Performance Test - ${FILE_SIZE_GB}GB File Transfer"
echo "Runs per configuration: $RUNS"
echo "Configurations: ${CONFIGS[*]} (TLS cipher: $TLS_CIPHER)"
if [ "$PERF" = 1 ]; then
    echo "perf stat events: $PERF_EVENTS"
fi
echo "=============================================="
echo ""

# start_server <config>
start_server() {
    local extra
    read -r -a extra <<< "$(config_args "$1" | tr '\n' ' ')"

    "$SERVER_BIN" \
        --listen "127.0.0.1:$PORT" \
        --cert apps/src/bin/cert.crt \
        --key apps/src/bin/cert.key \
        --root "$WWW" \
        "${COMMON_ARGS[@]}" \
        "${extra[@]}" > "$SERVER_LOG" 2>&1 &
    SERVER_PID=$!

    sleep 2

    if ! kill -0 "$SERVER_PID" 2> /dev/null; then
        echo -e "${RED}Server failed to start!${NC}" >&2
        cat "$SERVER_LOG" >&2
        exit 1
    fi

    # The server is counted from here, after its start-up, until
    # stop_server. perf stat prints its counts on SIGINT.
    if [ -n "${PERF_SERVER_OUT:-}" ]; then
        perf stat -x, -o "$PERF_SERVER_OUT" -e "$PERF_EVENTS" \
            -p "$SERVER_PID" 2> /dev/null &
        PERF_SERVER_PID=$!
        sleep 0.5
    fi
}

stop_server() {
    if [ -n "$PERF_SERVER_PID" ]; then
        kill -INT "$PERF_SERVER_PID" 2> /dev/null || true
        wait "$PERF_SERVER_PID" 2> /dev/null || true
        PERF_SERVER_PID=
    fi

    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2> /dev/null || true
        wait "$SERVER_PID" 2> /dev/null || true
        SERVER_PID=
    fi
}

# download <config> <file>: writes the response body to stdout, and the
# client's messages to $CLIENT_LOG.
CLIENT_LOG="$WWW/client.log"

download() {
    local extra
    read -r -a extra <<< "$(config_args "$1" | tr '\n' ' ')"

    local counted=()
    if [ -n "${PERF_CLIENT_OUT:-}" ]; then
        counted=(perf stat -x, -o "$PERF_CLIENT_OUT" -e "$PERF_EVENTS" --)
    fi

    "${counted[@]}" "$CLIENT_BIN" \
        --no-verify \
        "${COMMON_ARGS[@]}" \
        "${extra[@]}" \
        "https://127.0.0.1:$PORT/$2" 2> "$CLIENT_LOG"
}

# check_cipher <config>: fails if a PQDR-QUIC download did not use the
# configuration's cipher (the apps fall back to ChaCha20-Poly1305 if the
# endpoints ask for different ones).
check_cipher() {
    if [ "$1" = vanilla ]; then
        return 0
    fi

    local expected
    expected="PQDR-QUIC payload cipher: $(cipher_name "${1#pqdr-}")"

    if ! grep -q -x -F "$expected" "$CLIENT_LOG"; then
        echo -e "${RED}✗ Expected \"$expected\" from the client${NC}"
        grep 'payload cipher' "$CLIENT_LOG" || echo "  (no cipher reported)"
        return 1
    fi
}

# verify_integrity <config>: sets INTEGRITY to PASS or FAIL.
verify_integrity() {
    local config=$1
    local test_name
    test_name=$(config_label "$config")

    echo -e "${BLUE}Checking data integrity: $test_name (${FILE_SIZE_GB}GB of random data)...${NC}"

    rm -f "$WWW/random.bin" "$WWW/sent.hash"
    mkfifo "$WWW/random.bin"

    # The generator blocks until the server opens the pipe, and its output
    # is hashed as the server reads it.
    head -c "$FILE_SIZE_BYTES" /dev/urandom |
        tee "$WWW/random.bin" |
        "$HASH_TOOL" | awk '{print $1}' > "$WWW/sent.hash" &
    GENERATOR_PID=$!

    start_server "$config"

    local received
    received=$(download "$config" random.bin | "$HASH_TOOL" | awk '{print $1}')

    # If the transfer was cut short, the generator only stops once the
    # server has closed the pipe.
    stop_server
    stop_generator

    local sent
    sent=$(cat "$WWW/sent.hash" 2> /dev/null)

    if ! check_cipher "$config"; then
        INTEGRITY=FAIL
    elif [ -n "$sent" ] && [ "$sent" = "$received" ]; then
        echo -e "${GREEN}✓ Hashes match ($HASH_TOOL $sent)${NC}"
        INTEGRITY=PASS
    else
        echo -e "${RED}✗ Hashes do not match!${NC}"
        echo "  Sent:     $sent"
        echo "  Received: $received"
        INTEGRITY=FAIL
    fi
}

# bc prints numbers between -1 and 1 without the leading zero (".97"); add it.
leading_zero() {
    sed -e 's/^\./0./' -e 's/^-\./-0./'
}

# Function to calculate statistics
calculate_stats() {
    local values=("$@")
    local count=${#values[@]}

    if [ $count -eq 0 ]; then
        echo "0 0 0 0 0 0"
        return
    fi

    # Sort values for median calculation
    IFS=$'\n' sorted=($(sort -n <<<"${values[*]}"))
    unset IFS

    # Calculate mean
    local sum=0
    for val in "${values[@]}"; do
        sum=$(echo "$sum + $val" | bc)
    done
    local mean=$(echo "scale=2; $sum / $count" | bc)

    # Calculate median
    local median
    if [ $((count % 2)) -eq 0 ]; then
        local mid1=$((count / 2 - 1))
        local mid2=$((count / 2))
        median=$(echo "scale=2; (${sorted[$mid1]} + ${sorted[$mid2]}) / 2" | bc)
    else
        local mid=$((count / 2))
        median=${sorted[$mid]}
    fi

    # Calculate standard deviation
    local variance=0
    for val in "${values[@]}"; do
        local diff=$(echo "$val - $mean" | bc)
        local sq=$(echo "$diff * $diff" | bc)
        variance=$(echo "$variance + $sq" | bc)
    done
    variance=$(echo "scale=10; $variance / $count" | bc)
    # sqrt() keeps the 10 decimals of $variance; dividing by 1 at scale=2
    # truncates to 2.
    local stddev=$(echo "scale=10; s = sqrt($variance); scale=2; s / 1" | bc | leading_zero)

    # Min and max
    local min=${sorted[0]}
    local max=${sorted[$((count - 1))]}

    # Coefficient of variation (CV%)
    local cv=$(echo "scale=2; $stddev * 100 / $mean" | bc | leading_zero)

    echo "$mean $median $stddev $min $max $cv"
}

# perf_counts <csv>: prints the user cycles, kernel cycles and CPU time (ms)
# from perf stat's CSV output, summing the core types of hybrid CPUs (which
# perf lists as cpu_core/cycles/u and cpu_atom/cycles/u), with "-" for what
# was not counted.
perf_counts() {
    awk -F, '
        function out(have, v, fmt) {
            if (have) printf fmt, v; else printf "-"
        }
        /^#/ || NF < 3 || $1 !~ /^[0-9.]+$/ { next }
        $3 ~ /cycles/ && $3 ~ /[:\/]k\/?$/ { ck += $1; hk = 1; next }
        $3 ~ /cycles/ { cu += $1; hu = 1; next }
        $3 ~ /task-clock/ { ms += $1; hm = 1; next }
        END {
            out(hu, cu, "%.0f"); printf " "
            out(hk, ck, "%.0f"); printf " "
            out(hm, ms, "%.3f"); printf "\n"
        }' "$1" 2> /dev/null || echo "- - -"
}

# per_byte <csv>: prints user cycles, kernel cycles and CPU nanoseconds, each
# per byte of the transfer, with "-" for what was not counted.
per_byte() {
    local cu ck ms
    read -r cu ck ms <<< "$(perf_counts "$1")"

    local v
    for v in "$cu" "$ck"; do
        if [ "$v" = - ]; then
            printf -- "- "
        else
            printf "%s " "$(echo "scale=3; $v / $FILE_SIZE_BYTES" | bc | leading_zero)"
        fi
    done

    if [ "$ms" = - ]; then
        echo "-"
    else
        echo "scale=3; $ms * 1000000 / $FILE_SIZE_BYTES" | bc | leading_zero
    fi
}

# run_test <config> <run number>: sets DOWNLOAD_TIME, THROUGHPUT and
# BYTES_RECEIVED.
run_test() {
    local test_name
    test_name=$(config_label "$1")
    local config=$1
    local run_number=$2

    echo "=============================================="
    echo -e "${GREEN}Test: $test_name (Run $run_number/$RUNS)${NC}"
    echo "=============================================="

    if [ "$PERF" = 1 ]; then
        PERF_SERVER_OUT="$WWW/perf-server.csv"
        PERF_CLIENT_OUT="$WWW/perf-client.csv"
        rm -f "$PERF_SERVER_OUT" "$PERF_CLIENT_OUT"
    fi

    start_server "$config"

    echo -e "${BLUE}Downloading ${FILE_SIZE_GB}GB...${NC}"
    echo "Started at: $(date '+%Y-%m-%d %H:%M:%S')"

    local start_time end_time
    start_time=$(date +%s.%N)
    BYTES_RECEIVED=$(download "$config" zeros.bin | wc -c)
    end_time=$(date +%s.%N)

    stop_server

    PERF_SERVER_OUT=
    PERF_CLIENT_OUT=

    if ! check_cipher "$config"; then
        WRONG_CIPHER=$((WRONG_CIPHER + 1))
    fi

    echo "Download completed at: $(date '+%Y-%m-%d %H:%M:%S')"

    DOWNLOAD_TIME=$(echo "$end_time - $start_time" | bc)

    # Megabits computed as GiB * 1024 * 8, as in the published results.
    THROUGHPUT=$(echo "scale=2; (${FILE_SIZE_GB} * 1024 * 8) / $DOWNLOAD_TIME" | bc)

    if [ "$BYTES_RECEIVED" != "$FILE_SIZE_BYTES" ]; then
        echo -e "${RED}✗ Received $BYTES_RECEIVED bytes, expected $FILE_SIZE_BYTES${NC}"
        INCOMPLETE_TRANSFERS=$((INCOMPLETE_TRANSFERS + 1))
    fi

    echo ""
    echo "=== Run $run_number Results ==="
    echo "Download time:      ${DOWNLOAD_TIME}s"
    echo "Throughput:         ${THROUGHPUT} Mbps"
    echo "Bytes received:     ${BYTES_RECEIVED}"

    if [ "$PERF" = 1 ]; then
        read -r CLIENT_CU CLIENT_CK CLIENT_NS <<< "$(per_byte "$WWW/perf-client.csv")"
        read -r SERVER_CU SERVER_CK SERVER_NS <<< "$(per_byte "$WWW/perf-server.csv")"
        echo "Cycles per byte:    client $CLIENT_CU user, $CLIENT_CK kernel; server $SERVER_CU user, $SERVER_CK kernel"
        echo "CPU ns per byte:    client $CLIENT_NS, server $SERVER_NS"
    fi

    echo ""

    sleep 2
}

# Clear previous results
echo "Performance Test Results - $(date)" > "$RESULTS_FILE"
echo "Number of runs per configuration: $RUNS" >> "$RESULTS_FILE"
echo "Transfer size: ${FILE_SIZE_GB}GB" >> "$RESULTS_FILE"
echo "========================================" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"

# Integrity checks
declare -A INTEGRITY_OF
INTEGRITY_FAILED=0

for config in "${CONFIGS[@]}"; do
    INTEGRITY_OF[$config]=SKIPPED
done

if [ "$VERIFY" = "1" ]; then
    echo "Integrity check (random data, $HASH_TOOL):" >> "$RESULTS_FILE"

    for config in "${CONFIGS[@]}"; do
        verify_integrity "$config"
        INTEGRITY_OF[$config]=$INTEGRITY

        if [ "$INTEGRITY" = FAIL ]; then
            INTEGRITY_FAILED=1
        fi

        echo "  $(config_label "$config"): $INTEGRITY" >> "$RESULTS_FILE"
    done

    echo ""
    echo "" >> "$RESULTS_FILE"
fi

INCOMPLETE_TRANSFERS=0
WRONG_CIPHER=0

# Results by configuration, as space-separated values.
declare -A DOWNLOAD_TIMES
declare -A THROUGHPUTS

# With --perf, per byte: user and kernel cycles and CPU time, client and
# server, and the sums of both ends.
PERF_METRICS=(client_cu server_cu total_cu client_ck server_ck total_ck client_ns server_ns total_ns)
declare -A PERF_VALUES

# run_and_record <config> <run number>
run_and_record() {
    local config=$1
    local i=$2
    local name
    name=$(config_label "$config")

    run_test "$config" "$i"

    DOWNLOAD_TIMES[$config]+="$DOWNLOAD_TIME "
    THROUGHPUTS[$config]+="$THROUGHPUT "

    if [ "$PERF" = 1 ]; then
        record_perf "$config" client_cu "$CLIENT_CU" server_cu "$SERVER_CU" total_cu "$(add_values "$CLIENT_CU" "$SERVER_CU")"
        record_perf "$config" client_ck "$CLIENT_CK" server_ck "$SERVER_CK" total_ck "$(add_values "$CLIENT_CK" "$SERVER_CK")"
        record_perf "$config" client_ns "$CLIENT_NS" server_ns "$SERVER_NS" total_ns "$(add_values "$CLIENT_NS" "$SERVER_NS")"
    fi

    # Save individual result
    echo "=== $name - Run $i ===" >> "$RESULTS_FILE"
    echo "Download time:      ${DOWNLOAD_TIME}s" >> "$RESULTS_FILE"
    echo "Throughput:         ${THROUGHPUT} Mbps" >> "$RESULTS_FILE"
    echo "Bytes received:     ${BYTES_RECEIVED}" >> "$RESULTS_FILE"

    if [ "$PERF" = 1 ]; then
        {
            echo "Cycles per byte:    client $CLIENT_CU user, $CLIENT_CK kernel; server $SERVER_CU user, $SERVER_CK kernel"
            echo "CPU ns per byte:    client $CLIENT_NS, server $SERVER_NS"
        } >> "$RESULTS_FILE"
    fi

    echo "" >> "$RESULTS_FILE"
}

# add_values <a> <b>: a + b, or "-" if either is missing.
add_values() {
    if [ "$1" = - ] || [ "$2" = - ]; then
        echo -
    else
        echo "$1 + $2" | bc | leading_zero
    fi
}

# record_perf <config> <metric> <value> [<metric> <value> ...]: values that
# were not counted ("-") are left out.
record_perf() {
    local config=$1
    shift

    while [ $# -gt 0 ]; do
        if [ "$2" != - ]; then
            PERF_VALUES[$config,$1]+="$2 "
        fi
        shift 2
    done
}

# The configurations take turns, so that slow changes in machine speed
# during the test (thermal throttling, background load, a busy VM host)
# affect all alike instead of favoring whichever ran first.
echo ""
echo "=============================================="
echo -e "${YELLOW}Running ${CONFIGS[*]}, alternating${NC}"
echo "=============================================="
echo ""

for i in $(seq 1 "$RUNS"); do
    for config in "${CONFIGS[@]}"; do
        run_and_record "$config" "$i"
    done
done

# print_stats <name> <throughputs...> -- <download times...>
print_stats() {
    local name=$1
    shift

    local throughputs=()
    while [ "$1" != "--" ]; do
        throughputs+=("$1")
        shift
    done
    shift

    local mean median stddev min max cv
    read -r mean median stddev min max cv <<< "$(calculate_stats "${throughputs[@]}")"

    local dl_mean dl_median dl_stddev dl_min dl_max dl_cv
    read -r dl_mean dl_median dl_stddev dl_min dl_max dl_cv <<< "$(calculate_stats "$@")"

    {
        echo "Throughput:"
        echo "  Mean:     ${mean} Mbps"
        echo "  Median:   ${median} Mbps"
        echo "  StdDev:   ${stddev} Mbps"
        echo "  Min:      ${min} Mbps"
        echo "  Max:      ${max} Mbps"
        echo "  CV:       ${cv}%"
        echo ""
        echo "Download Time:"
        echo "  Mean:     ${dl_mean}s"
        echo "  Median:   ${dl_median}s"
        echo "  StdDev:   ${dl_stddev}s"
        echo "  Min:      ${dl_min}s"
        echo "  Max:      ${dl_max}s"
        echo ""
    } > "$WWW/stats.txt"

    echo -e "${BLUE}$name Statistics:${NC}"
    sed 's/^/  /' "$WWW/stats.txt"

    {
        echo "=================================="
        echo "$name - Aggregate Statistics"
        echo "=================================="
        cat "$WWW/stats.txt"
    } >> "$RESULTS_FILE"

    LAST_MEAN=$mean
    LAST_DL_MEAN=$dl_mean
}

# Calculate and display aggregate statistics
echo ""
echo "=============================================="
echo -e "${GREEN}Aggregate Statistics${NC}"
echo "=============================================="
echo ""

declare -A MEAN_OF
declare -A DL_MEAN_OF

for config in "${CONFIGS[@]}"; do
    # The values are split into separate arguments on purpose.
    # shellcheck disable=SC2086
    print_stats "$(config_label "$config")" ${THROUGHPUTS[$config]} -- ${DOWNLOAD_TIMES[$config]}
    MEAN_OF[$config]=$LAST_MEAN
    DL_MEAN_OF[$config]=$LAST_DL_MEAN
done

# perf_label <metric>
perf_label() {
    local side=${1%_*}
    case ${1#*_} in
        cu) echo "Cycles per byte, $side, user space" ;;
        ck) echo "Cycles per byte, $side, kernel" ;;
        ns) echo "CPU ns per byte, $side" ;;
    esac
}

# The median of each perf metric, by configuration; the statistics keep
# three decimals here, as cycles per byte are small numbers.
declare -A PERF_MEDIAN_OF

if [ "$PERF" = 1 ]; then
    echo -e "${BLUE}CPU cost per byte (perf stat), median [min-max] of $RUNS runs:${NC}"
    {
        echo "=================================="
        echo "CPU cost per byte (perf stat), median [min-max] of $RUNS runs"
        echo "=================================="
    } >> "$RESULTS_FILE"

    for config in "${CONFIGS[@]}"; do
        label=$(config_label "$config")
        echo "  $label:"
        echo "$label:" >> "$RESULTS_FILE"

        for metric in "${PERF_METRICS[@]}"; do
            values=${PERF_VALUES[$config,$metric]:-}
            if [ -z "$values" ]; then
                continue
            fi

            # shellcheck disable=SC2086
            sorted=($(printf '%s\n' $values | sort -n))
            count=${#sorted[@]}
            if [ $((count % 2)) -eq 0 ]; then
                median=$(echo "scale=3; (${sorted[$((count / 2 - 1))]} + ${sorted[$((count / 2))]}) / 2" | bc | leading_zero)
            else
                median=${sorted[$((count / 2))]}
            fi
            PERF_MEDIAN_OF[$config,$metric]=$median

            line="$(perf_label "$metric"): $median [${sorted[0]}-${sorted[$((count - 1))]}]"
            echo "    $line"
            echo "  $line" >> "$RESULTS_FILE"
        done
    done

    echo ""
    echo "" >> "$RESULTS_FILE"
fi

# Performance comparison
echo -e "${BLUE}Performance Comparison:${NC}"

{
    echo ""
    echo "=================================="
    echo "Performance Comparison"
    echo "=================================="
} >> "$RESULTS_FILE"

mean=${MEAN_OF[vanilla]}
dl_mean=${DL_MEAN_OF[vanilla]}

for config in "${CONFIGS[@]}"; do
    if [ "$config" = vanilla ]; then
        continue
    fi

    # Multiply before dividing: bc truncates every intermediate result to
    # `scale` decimal places.
    overhead=$(echo "scale=2; (${DL_MEAN_OF[$config]} - $dl_mean) * 100 / $dl_mean" | bc | leading_zero)
    throughput_diff=$(echo "scale=2; ($mean - ${MEAN_OF[$config]}) * 100 / $mean" | bc | leading_zero)

    label=$(config_label "$config")

    echo "  $label vs Vanilla:"
    echo "    Throughput difference: ${throughput_diff}%"
    echo "    Download time overhead: ${overhead}%"

    {
        echo "$label vs Vanilla:"
        echo "  Throughput difference: ${throughput_diff}%"
        echo "  Download time overhead: ${overhead}%"
    } >> "$RESULTS_FILE"

    # Client and server together, from the medians.
    for metric in total_cu total_ck total_ns; do
        base=${PERF_MEDIAN_OF[vanilla,$metric]:-}
        value=${PERF_MEDIAN_OF[$config,$metric]:-}
        if [ -z "$base" ] || [ -z "$value" ] || [ "$(echo "$base == 0" | bc)" = 1 ]; then
            continue
        fi

        diff=$(echo "scale=2; ($value - $base) * 100 / $base" | bc | leading_zero)
        line="$(perf_label "$metric" | sed 's/, total//'), both ends: ${diff}%"
        echo "    $line"
        echo "  $line" >> "$RESULTS_FILE"
    done
done
echo ""

echo "=============================================="
echo -e "${GREEN}Performance testing complete!${NC}"
echo "=============================================="
echo ""
echo "Results saved to: $RESULTS_FILE"

if [ "$INTEGRITY_FAILED" = 1 ]; then
    echo -e "${RED}Data integrity check FAILED (see above)${NC}"
    exit 1
fi

if [ "$INCOMPLETE_TRANSFERS" -gt 0 ]; then
    echo -e "${RED}$INCOMPLETE_TRANSFERS timed transfer(s) were incomplete (see above)${NC}"
    exit 1
fi

if [ "$WRONG_CIPHER" -gt 0 ]; then
    echo -e "${RED}$WRONG_CIPHER timed transfer(s) used another cipher (see above)${NC}"
    exit 1
fi
