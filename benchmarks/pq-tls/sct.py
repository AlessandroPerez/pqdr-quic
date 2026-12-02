#!/usr/bin/env python3
"""Prints an embedded SCT list as an OpenSSL "DER:" extension value.

Usage: sct.py HASH SIG TIMESTAMP_MS LOG_PUB.der LOG.sig [LOG_PUB.der LOG.sig ...]

Builds the value of the X.509 extension 1.3.6.1.4.1.11129.2.4.2 (RFC 6962,
section 3.3): an OCTET STRING holding a SignedCertificateTimestampList with
one v1 SCT per log. Each SCT has the log's ID (the SHA-256 of its DER public
key), the timestamp, no extensions, and the log's signature with the given
HashAlgorithm and SignatureAlgorithm bytes.

For the benchmark only the SCTs' size and structure matter: the client does
not check them, and gen_certs.sh signs a stand-in message rather than the
precertificate.
"""

import hashlib
import struct
import sys


def octet_string(data):
    n = len(data)
    if n < 0x80:
        head = bytes([n])
    elif n < 0x100:
        head = bytes([0x81, n])
    else:
        head = bytes([0x82]) + struct.pack(">H", n)
    return b"\x04" + head + data


def sct(log_pub, sig, hash_alg, sig_alg, timestamp_ms):
    return (b"\x00"  # v1
            + hashlib.sha256(log_pub).digest()
            + struct.pack(">Q", timestamp_ms)
            + struct.pack(">H", 0)  # no extensions
            + bytes([hash_alg, sig_alg])
            + struct.pack(">H", len(sig)) + sig)


def main():
    if len(sys.argv) < 6 or len(sys.argv) % 2:
        sys.exit(__doc__)
    hash_alg, sig_alg, timestamp_ms = (int(a, 0) for a in sys.argv[1:4])
    files = sys.argv[4:]

    scts = b""
    for pub_path, sig_path in zip(files[::2], files[1::2]):
        with open(pub_path, "rb") as f:
            pub = f.read()
        with open(sig_path, "rb") as f:
            sig = f.read()
        s = sct(pub, sig, hash_alg, sig_alg, timestamp_ms)
        scts += struct.pack(">H", len(s)) + s

    value = octet_string(struct.pack(">H", len(scts)) + scts)
    print("DER:" + ":".join(f"{b:02X}" for b in value))


if __name__ == "__main__":
    main()
