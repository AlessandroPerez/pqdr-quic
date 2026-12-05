#!/bin/bash
# Builds ngtcp2's example server (osslserver), unmodified, for run.py's
# "server": "ngtcp2" knob: ngtcp2 v1.26.0 with the system's OpenSSL (3.5 or
# later, for ML-KEM and ML-DSA) and nghttp3, and libev 4.33 built here
# (the examples need it). Everything stays under this directory.
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD
mkdir -p src prefix
if [ ! -d src/ngtcp2 ]; then
    git clone --depth 1 --branch v1.26.0 https://github.com/ngtcp2/ngtcp2.git \
        src/ngtcp2
    git -C src/ngtcp2 submodule update --init --depth 1
fi
if [ ! -f prefix/lib/libev.a ]; then
    mkdir -p src/libev
    (cd src/libev &&
        curl -sSfL -o libev-4.33.tar.gz \
            http://dist.schmorp.de/libev/libev-4.33.tar.gz &&
        echo "507eb7b8d1015fbec5b935f34ebed15bf346bed04a11ab82b8eee848c4205aea  libev-4.33.tar.gz" |
            sha256sum -c - &&
        tar xzf libev-4.33.tar.gz &&
        cd libev-4.33 &&
        ./configure -q --prefix="$here/prefix" --disable-shared --with-pic &&
        make -s -j2 && make -s install)
fi
cmake -S src/ngtcp2 -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DENABLE_OPENSSL=ON -DENABLE_GNUTLS=OFF -DENABLE_BORINGSSL=OFF \
    -DENABLE_LIB_ONLY=OFF \
    -DLIBEV_INCLUDE_DIR="$here/prefix/include" \
    -DLIBEV_LIBRARY="$here/prefix/lib/libev.a"
make -C build -j2 osslserver
echo "built $here/build/examples/osslserver"
