#!/usr/bin/env python3
"""Print a compact timeline of a quiche JSON-SEQ qlog."""
import json, sys

def frames(fs):
    out = []
    for f in fs or []:
        t = f.get("frame_type")
        if t == "crypto":
            out.append(f"CRYPTO[{f['offset']}+{f.get('length', f.get('raw', {}).get('payload_length'))}]")
        elif t == "ack":
            out.append("ACK" + ",".join(
                f"{r[0]}-{r[-1]}" if len(r) > 1 else f"{r[0]}"
                for r in f.get("acked_ranges", [])))
        elif t in ("padding",):
            continue
        else:
            out.append(t)
    return " ".join(out)

limit = float(sys.argv[2]) if len(sys.argv) > 2 else 1e12
for rec in open(sys.argv[1]).read().split("\x1e"):
    rec = rec.strip()
    if not rec:
        continue
    j = json.loads(rec)
    n, t, d = j.get("name"), j.get("time"), j.get("data", {})
    if n is None or t > limit:
        continue
    if n in ("quic:packet_sent", "quic:packet_received"):
        h = d["header"]
        print(f"{t:9.1f} {'SEND' if n.endswith('sent') else 'RECV'} "
              f"{h['packet_type']:9} pn={h.get('packet_number')} "
              f"len={d.get('raw', {}).get('length', '')} {frames(d.get('frames'))}")
    elif n == "quic:recovery_metrics_updated":
        print(f"{t:9.1f}      metrics " + " ".join(
            f"{k}={v}" for k, v in d.items()
            if k in ("congestion_window", "bytes_in_flight", "smoothed_rtt",
                     "pto_count", "latest_rtt")))
    elif n in ("quic:packet_dropped", "quic:packet_lost",
               "quic:congestion_state_updated", "quic:key_updated",
               "quic:key_discarded", "quic:connection_closed",
               "quic:loss_timer_updated"):
        print(f"{t:9.1f}      {n.split(':')[1]} {json.dumps(d)[:160]}")
