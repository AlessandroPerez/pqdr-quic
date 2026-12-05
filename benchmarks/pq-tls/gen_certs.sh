#!/bin/bash
#
# Generates a certificate chain for every signature algorithm in the benchmark:
# a root CA (the client's trust anchor), an intermediate CA and a leaf for
# "localhost", all with the same algorithm, as in a web PKI chain. The server
# sends the leaf and the intermediate.
#
# CHAIN selects how realistic the certificates are:
#
#   bare    (default) the minimum: short names, one-byte serial numbers, and
#           only the extensions path validation needs. The handshake carries
#           3 signatures and 2 public keys.
#   webpki  shaped like a public CA's certificates under the CA/Browser Forum
#           Baseline Requirements: organization names, 18-byte random serial
#           numbers, authority information access (CA issuers), CRL
#           distribution points, the domain-validated policy, extended key
#           usage, and two embedded SCTs (Chrome's Certificate Transparency
#           policy asks for two in certificates valid up to 180 days). The
#           handshake carries 5 signatures and 2 public keys, as in Cloudflare's
#           and Kampanakis & Childs-Klein's counts (see LITERATURE.md). The SCTs
#           of the ML-DSA chains are signed with the chain's algorithm (an
#           all-post-quantum web PKI); those of the classical chains with ECDSA
#           P-256, as today's CT logs do. They have the real structure and size,
#           but sign a stand-in message, as the client does not check them. The
#           validity stays at 10 years (the dates' encoding has the same size),
#           so that the benchmark keeps working.
#
# Two more chain shapes, by name in ALGS (with CHAIN=webpki):
#
#   mldsa44-mixed  an ML-DSA-44 leaf (and SCTs) under an ML-DSA-65 intermediate
#                  and an ML-DSA-87 root: CAs at higher levels than the
#                  subscriber, as long-lived keys might be.
#   <alg>-mtc      the size of a landmark-relative Merkle Tree Certificate
#                  (draft-ietf-plants-merkle-tree-certs-09, section 6.5: an
#                  inclusion proof of 23 SHA-256 hashes, 736 bytes, "with no
#                  signatures"), with the subscriber's <alg> key: the leaf
#                  alone, no SCTs, no intermediate. Emulated, not
#                  implemented: an Ed25519 key stands in for the landmark,
#                  which the client trusts directly, and the leaf carries
#                  random bytes in a private extension, so that its 64-byte
#                  signature and that extension take about the 758 bytes of
#                  an MTCProof (start, end, the proof, empty extensions and
#                  signatures, and their length prefixes).
#
# Needs OpenSSL 3.5 or later (for ML-DSA), and Python 3 for CHAIN=webpki.
#
# Usage: [CHAIN=bare|webpki] gen_certs.sh [OUTPUT_DIR]
#        (default: certs/ next to this script)
#
# Output, per algorithm: OUTPUT_DIR/<alg>/{root.pem,chain.pem,leaf.key}

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-"$HERE/certs"}
CHAIN=${CHAIN:-bare}
DAYS=3650

case $CHAIN in
    bare|webpki) ;;
    *) echo "unknown CHAIN: $CHAIN" >&2; exit 1 ;;
esac

# name -> openssl genpkey arguments
declare -A KEYGEN=(
    [ed25519]="-algorithm ED25519"
    [ecdsa-p256]="-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
    [ecdsa-p384]="-algorithm EC -pkeyopt ec_paramgen_curve:P-384"
    [ecdsa-p521]="-algorithm EC -pkeyopt ec_paramgen_curve:P-521"
    [rsa-2048]="-algorithm RSA -pkeyopt rsa_keygen_bits:2048"
    [rsa-3072]="-algorithm RSA -pkeyopt rsa_keygen_bits:3072"
    # BoringSSL only reads ML-DSA private keys in the seed-only form.
    [mldsa44]="-algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only"
    [mldsa65]="-algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only"
    [mldsa87]="-algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only"
)

# name -> digest for the certificate signatures (EdDSA and ML-DSA take none)
declare -A DIGEST=(
    [ecdsa-p256]="-sha256"
    [ecdsa-p384]="-sha384"
    [ecdsa-p521]="-sha512"
    [rsa-2048]="-sha256"
    [rsa-3072]="-sha256"
)

# CHAIN=webpki: the CT logs' algorithm, as the SCT's (HashAlgorithm,
# SignatureAlgorithm) bytes. For ML-DSA these are its TLS SignatureScheme code
# points (0x0904-0x0906), split in two.
declare -A SCT_ALG=(
    [mldsa44]="0x09 0x04"
    [mldsa65]="0x09 0x05"
    [mldsa87]="0x09 0x06"
)
ECDSA_SCT_ALG="0x04 0x03"   # SHA-256, ECDSA

ALGS=${ALGS:-"ed25519 ecdsa-p256 ecdsa-p384 ecdsa-p521 rsa-2048 rsa-3072 mldsa44 mldsa65 mldsa87"}

# 18 random bytes, positive, as a public CA's serial number.
serial() {
    echo "0x03$(openssl rand -hex 17)"
}

# Two embedded SCTs for the leaf in ./leaf.key, as an extension line.
sct_extension() {
    local alg=$1 log_keygen sct_alg sign
    if [[ -n ${SCT_ALG[$alg]:-} ]]; then
        log_keygen=${KEYGEN[$alg]}
        sct_alg=${SCT_ALG[$alg]}
        sign=(openssl pkeyutl -sign -rawin)
    else
        log_keygen="-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
        sct_alg=$ECDSA_SCT_ALG
        sign=(openssl pkeyutl -sign -rawin -digest sha256)
    fi

    local ts files=() i
    ts=$(($(date +%s) * 1000))
    openssl pkey -in leaf.key -pubout -outform DER -out sct-msg.bin
    printf '%016x' "$ts" >> sct-msg.bin
    for i in 1 2; do
        # shellcheck disable=SC2086
        openssl genpkey $log_keygen -out "log$i.key"
        openssl pkey -in "log$i.key" -pubout -outform DER -out "log$i.pub"
        "${sign[@]}" -inkey "log$i.key" -in sct-msg.bin -out "log$i.sig"
        files+=("log$i.pub" "log$i.sig")
    done
    # shellcheck disable=SC2086
    echo "1.3.6.1.4.1.11129.2.4.2 = $(python3 "$HERE/sct.py" $sct_alg "$ts" "${files[@]}")"
    rm -f log1.* log2.* sct-msg.bin
}

# Chains whose certificates use different algorithms: name -> leaf,
# intermediate and root algorithms.
declare -A MIXED=(
    [mldsa44-mixed]="mldsa44 mldsa65 mldsa87"
)

# <alg>-mtc: bytes of the private extension (758 bytes of MTCProof, less the
# 64-byte Ed25519 signature and the extension's 19 bytes of DER framing).
MTC_FILLER=675

# Generates an <alg>-mtc chain in the current directory.
mtc_chain() {
    local alg=$1 base=${1%-mtc}
    openssl genpkey -algorithm ED25519 -out root.key
    # shellcheck disable=SC2086
    openssl genpkey ${KEYGEN[$base]} -out leaf.key
    cat > ext.cnf <<CNF
[req]
distinguished_name = dn

[dn]

[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid:always
certificatePolicies = 2.23.140.1.2.1
# Stands in for the inclusion proof (an unregistered private OID).
1.3.6.1.4.1.55555.1 = ASN1:FORMAT:HEX,OCTETSTRING:$(openssl rand -hex $MTC_FILLER)
CNF
    openssl req -x509 -new -key root.key -days $DAYS \
        -subj "/C=US/O=PQ TLS Benchmark Trust/CN=PQ TLS Benchmark MTC landmark ($base)" \
        -config ext.cnf -extensions ca -out root.pem
    openssl req -new -key leaf.key -config ext.cnf -subj "/CN=localhost" \
        -out leaf.csr
    openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -days $DAYS \
        -set_serial "$(serial)" -extfile ext.cnf -extensions leaf -out leaf.pem
    openssl verify -CAfile root.pem leaf.pem >/dev/null

    # What the server sends: the leaf alone.
    cp leaf.pem chain.pem
    rm -f ./*.csr ext.cnf root.key

    echo "$alg: leaf (chain sent) $(openssl x509 -in leaf.pem -outform DER | wc -c) bytes"
}

openssl version

for alg in $ALGS; do
    dir="$OUT/$alg"
    mkdir -p "$dir"
    cd "$dir"

    if [[ $alg == *-mtc ]]; then
        mtc_chain "$alg"
        cd - >/dev/null
        continue
    fi

    leaf_alg=$alg int_alg=$alg root_alg=$alg
    if [[ -n ${MIXED[$alg]:-} ]]; then
        read -r leaf_alg int_alg root_alg <<< "${MIXED[$alg]}"
    fi

    # Mixed chains are all ML-DSA, which takes no digest.
    digest=${DIGEST[$alg]:-}

    # shellcheck disable=SC2086
    {
        openssl genpkey ${KEYGEN[$root_alg]} -out root.key
        openssl genpkey ${KEYGEN[$int_alg]} -out intermediate.key
        openssl genpkey ${KEYGEN[$leaf_alg]} -out leaf.key
    }

    if [[ $CHAIN == bare ]]; then
        root_subj="/CN=PQ TLS benchmark root ($alg)"
        int_subj="/CN=PQ TLS benchmark intermediate ($alg)"
        int_serial=2
        leaf_serial=3
        cat > ext.cnf <<EOF
[req]
distinguished_name = dn

[dn]

[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
    else
        root_subj="/C=US/O=PQ TLS Benchmark Trust/CN=PQ TLS Benchmark Root ($alg)"
        int_subj="/C=US/O=PQ TLS Benchmark Trust/CN=PQ TLS Benchmark TLS CA 1 ($alg)"
        int_serial=$(serial)
        leaf_serial=$(serial)
        # The leaf follows the Baseline Requirements' subscriber profile (no
        # subject key identifier: "NOT RECOMMENDED"), and like Let's Encrypt's
        # current certificates it has no OCSP URL.
        cat > ext.cnf <<EOF
[req]
distinguished_name = dn

[dn]

[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
authorityInfoAccess = caIssuers;URI:http://root.pki.pq-tls-benchmark.example/$alg.der
crlDistributionPoints = URI:http://root.pki.pq-tls-benchmark.example/$alg.crl
certificatePolicies = 2.23.140.1.2.1

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid:always
authorityInfoAccess = caIssuers;URI:http://ca1.pki.pq-tls-benchmark.example/$alg.der
crlDistributionPoints = URI:http://ca1.pki.pq-tls-benchmark.example/$alg/17.crl
certificatePolicies = 2.23.140.1.2.1
$(sct_extension "$leaf_alg")
EOF
    fi

    # shellcheck disable=SC2086
    {
        openssl req -x509 -new -key root.key $digest -days $DAYS \
            -subj "$root_subj" \
            -config ext.cnf -extensions ca -out root.pem

        openssl req -new -key intermediate.key $digest -config ext.cnf \
            -subj "$int_subj" -out intermediate.csr
        openssl x509 -req -in intermediate.csr -CA root.pem -CAkey root.key \
            $digest -days $DAYS -set_serial "$int_serial" \
            -extfile ext.cnf -extensions intermediate -out intermediate.pem

        openssl req -new -key leaf.key $digest -config ext.cnf \
            -subj "/CN=localhost" -out leaf.csr
        openssl x509 -req -in leaf.csr -CA intermediate.pem -CAkey intermediate.key \
            $digest -days $DAYS -set_serial "$leaf_serial" \
            -extfile ext.cnf -extensions leaf -out leaf.pem
    }

    openssl verify -CAfile root.pem -untrusted intermediate.pem leaf.pem >/dev/null

    # What the server sends: the leaf, then the intermediate.
    cat leaf.pem intermediate.pem > chain.pem

    rm -f ./*.csr ext.cnf root.key intermediate.key

    leaf_der=$(openssl x509 -in leaf.pem -outform DER | wc -c)
    int_der=$(openssl x509 -in intermediate.pem -outform DER | wc -c)
    echo "$alg ($CHAIN): leaf $leaf_der bytes, intermediate $int_der bytes, chain sent $((leaf_der + int_der)) bytes"

    cd - >/dev/null
done
