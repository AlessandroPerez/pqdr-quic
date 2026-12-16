#!/bin/bash
# Builds the example servers of other QUIC stacks, unmodified, for
# interop_credit.py: does each server count the datagrams that fill a
# client's first flight toward its anti-amplification budget? Sources and
# builds stay under this directory (src/, bin/, logs/); each stack is built
# on its own, and a stack that fails to build does not stop the others.
#
#   work/stacks/build.sh [STACK...]    # default: all
#
# Versions: the latest release tag of each, on 16 December 2026, or the
# head of the default branch where there are none (picoquic).
# ngtcp2's server is built by work/ngtcp2/build.sh.
set -uo pipefail
cd "$(dirname "$0")"
here=$PWD
mkdir -p src bin logs  # (zlib and libevent: the system's, shared)
# bindgen (s2n-tls-sys, boring-sys) needs libclang.
source ../buildenv.sh
renice -n 10 -p $$ >/dev/null
jobs=${JOBS:-4}

clone() { # DIR URL [REF]
    [ -d "src/$1" ] && return 0
    if [ -n "${3:-}" ]; then
        git clone -q --depth 1 --branch "$3" --recursive --shallow-submodules \
            "$2" "src/$1"
    else
        git clone -q --depth 1 --recursive --shallow-submodules "$2" "src/$1"
    fi
}

build_quic-go() {
    clone quic-go https://github.com/quic-go/quic-go.git v0.66.0 &&
    (cd src/quic-go && go build -o "$here/bin/quic-go-server" ./example)
}

build_aioquic() {
    # The wheel on PyPI (abi3), and a minimal server (aioquic_server.py):
    # its example server needs a web framework, which a silent client never
    # reaches.
    python3 -m venv venv &&
    venv/bin/pip install -q aioquic==1.9.3
}

build_quinn() {
    clone quinn https://github.com/quinn-rs/quinn.git quinn-0.11.12 &&
    (cd src/quinn && cargo build -q --release -j "$jobs" -p quinn \
        --example server) &&
    cp src/quinn/target/release/examples/server bin/quinn-server
}

build_picoquic() {
    # With the picotls commit that picoquic pins (fetched by its CMake).
    clone picoquic https://github.com/private-octopus/picoquic.git &&
    cmake -S src/picoquic -B build/picoquic -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DPICOQUIC_FETCH_PTLS=ON \
        -DBUILD_TESTING=OFF >/dev/null &&
    ninja -C build/picoquic -j "$jobs" picoquicdemo >/dev/null &&
    cp build/picoquic/picoquicdemo bin/picoquic-server
}

build_lsquic() {
    # lsquic needs BoringSSL, at the version its README names.
    clone boringssl https://github.com/google/boringssl.git 0.20250807.0 &&
    clone lsquic https://github.com/litespeedtech/lsquic.git v4.13.0 &&
    cmake -S src/boringssl -B build/boringssl -G Ninja \
        -DCMAKE_BUILD_TYPE=Release >/dev/null &&
    ninja -C build/boringssl -j "$jobs" ssl crypto >/dev/null &&
    cmake -S src/lsquic -B build/lsquic -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DBORINGSSL_INCLUDE="$here/src/boringssl/include" \
        -DBORINGSSL_LIB_ssl="$here/build/boringssl/libssl.a" \
        -DBORINGSSL_LIB_crypto="$here/build/boringssl/libcrypto.a" \
        -DZLIB_LIB=/usr/lib/libz.so -DEVENT_LIB=/usr/lib/libevent.so \
        -DLSQUIC_BIN=ON >/dev/null &&
    ninja -C build/lsquic -j "$jobs" http_server >/dev/null &&
    cp build/lsquic/bin/http_server bin/lsquic-server
}

build_neqo() {
    # With the system's NSS (pkg-config).
    clone neqo https://github.com/mozilla/neqo.git v0.37.0 &&
    (cd src/neqo && cargo build -q --release -j "$jobs" --bin neqo-server) &&
    cp src/neqo/target/release/neqo-server bin/neqo-server
}

build_s2n-quic() {
    clone s2n-quic https://github.com/aws/s2n-quic.git v1.93.0 &&
    (cd src/s2n-quic && cargo build -q --release -j "$jobs" \
        --bin s2n-quic-qns) &&
    cp src/s2n-quic/target/release/s2n-quic-qns bin/s2n-quic-qns
}

build_tquic() {
    clone tquic https://github.com/Tencent/tquic.git v1.6.0 &&
    (cd src/tquic && cargo build -q --release -j "$jobs" -p tquic_tools \
        --bin tquic_server) &&
    cp src/tquic/target/release/tquic_server bin/tquic-server
}

stacks=("$@")
[ ${#stacks[@]} -eq 0 ] && stacks=(quic-go aioquic quinn picoquic lsquic
                                   neqo s2n-quic tquic)
status=0
for s in "${stacks[@]}"; do
    start=$SECONDS
    if "build_$s" >"logs/$s.log" 2>&1; then
        echo "built $s ($((SECONDS - start)) s)"
    else
        echo "FAILED $s ($((SECONDS - start)) s): see $here/logs/$s.log"
        status=1
    fi
done
exit $status
