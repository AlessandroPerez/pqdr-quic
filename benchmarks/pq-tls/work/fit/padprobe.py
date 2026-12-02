import os, sys, time, types, pathlib
BENCH = pathlib.Path("/home/dev/pqdr-quic/benchmarks/pq-tls")
sys.path.insert(0, str(BENCH)); sys.path.insert(0, str(BENCH / "work/fit"))
import run
from fitcheck import DiagNet
args = types.SimpleNamespace(bin_dir=os.environ["BIN"], work_dir=str(BENCH / "work"), loopback=False, seed=1)
b = run.Bench(args); b.certs = BENCH / "work/certs-webpki"; b.net = DiagNet(); b.net.setup()
net = sys.argv[1]; suite = sys.argv[2]
try:
    rtt, down, up = run.NETWORKS[net]; b.net.shape(rtt, down, up, [])
    port = 5700
    for spec in sys.argv[3:]:
        k = dict(run.DEFAULT_KNOBS)
        for kv in spec.split(","):
            a, v = kv.split("="); k[a] = v
        port += 1; b.start_server(port, suite, k); time.sleep(0.3)
        t, err = b.run_client(port, suite, k, "1KB")
        print(spec, err, {f: t.get(f) for f in ("handshake_ms", "hs_sent_datagrams", "hs_sent_udp_bytes", "hs_recv_datagrams", "hs_recv_udp_bytes", "hs_pto_count", "sent_datagrams")})
        b.stop_servers()
finally:
    b.stop_servers(); b.net.teardown()
