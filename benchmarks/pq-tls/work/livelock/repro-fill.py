#!/usr/bin/env python3
"""Reproduce the stuck L3-pq handshakes of the loss-irtt experiment with
qlog enabled, in namespaces of its own so the running benchmark is not
touched. Stops at the first failed connection and keeps its qlogs."""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

BENCH = pathlib.Path("/home/dev/pqdr-quic/benchmarks/pq-tls")
sys.path.insert(0, str(BENCH))
import run  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
BIN = BENCH / "work/target-qlog/release"
CERTS = BENCH / "work/certs"
WWW = BENCH / "work/www"


class DiagNet(run.Netns):
    SRV, CLI = "pqdiag-srv", "pqdiag-cli"
    SRV_IF, CLI_IF = "pqdiag-s", "pqdiag-c"
    SRV_IP, CLI_IP = "10.98.0.1", "10.98.0.2"
    server_ip = SRV_IP


def main():
    suite = sys.argv[1] if len(sys.argv) > 1 else "L3-pq"
    loss = sys.argv[2] if len(sys.argv) > 2 else "bern5"
    max_runs = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
    knobs = dict(run.DEFAULT_KNOBS)
    for kv in sys.argv[4:]:
        k, v = kv.split("=")
        knobs[k] = v
    _, kex, cert = run.SUITES[suite]
    port = 5500

    out = HERE / (f"out-{suite}-{loss}-" + "-".join(
        f"{k}{v}" for k, v in sorted(knobs.items())))
    shutil.rmtree(out, ignore_errors=True)
    srv_q = out / "server"
    srv_q.mkdir(parents=True)

    net = DiagNet()
    net.setup()
    net.shape(50, None, None, run.LOSS_MODELS[loss][1])
    knob_args = run.knob_args(knobs)
    server = subprocess.Popen(
        net.server_prefix() + [
            "nice", "-n", "19", "env", f"QLOGDIR={srv_q}",
            str(BIN / "pq-server"),
            "--listen", f"{net.server_ip}:{port}",
            "--chain", str(CERTS / cert / "chain.pem"),
            "--key", str(CERTS / cert / "leaf.key"),
            "--root", str(WWW),
            "--groups", run.SERVER_GROUPS,
            "--sigalgs", run.SIGALGS[cert],
            "--idle-timeout", "30000",
        ] + knob_args,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)

    failures = 0
    try:
        for i in range(max_runs):
            cli_q = out / f"run-{i}"
            cli_q.mkdir()
            before = set(os.listdir(srv_q))
            proc = subprocess.run(
                net.client_prefix() + [
                    "nice", "-n", "19", "env", f"QLOGDIR={cli_q}",
                    str(BIN / "pq-client"),
                    "--connect", f"{net.server_ip}:{port}",
                    "--ca", str(CERTS / cert / "root.pem"),
                    "--groups", kex,
                    "--sigalgs", run.SIGALGS[cert],
                    "--idle-timeout", "10000",
                    "--deadline", os.environ.get("DEADLINE", "5000"),
                ] + knob_args + [f"https://localhost:{port}/1KB.bin"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                timeout=30)
            timing = None
            for line in proc.stderr.splitlines():
                if line.startswith("TIMING "):
                    timing = json.loads(line[7:])
            ok = (proc.returncode == 0 and timing and
                  timing.get("ttlb_ms") is not None)
            if ok:
                shutil.rmtree(cli_q)
                # Server qlogs of finished connections are not needed.
                for f in before:
                    try:
                        os.unlink(srv_q / f)
                    except FileNotFoundError:
                        pass
                continue
            failures += 1
            new = sorted(set(os.listdir(srv_q)) - before)
            (cli_q / "timing.json").write_text(json.dumps(timing, indent=1))
            (cli_q / "server-files.txt").write_text("\n".join(new))
            print(f"run {i}: FAILED {json.dumps(timing)}", flush=True)
            print(f"  server qlogs: {new}", flush=True)
            break
        print(f"{i + 1} runs, {failures} failed; output in {out}")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
        subprocess.run(["sudo", "-n", "pkill", "-KILL", "-f",
                        f"pq-server --listen {net.server_ip}:"], check=False)
        net.teardown()


if __name__ == "__main__":
    main()
