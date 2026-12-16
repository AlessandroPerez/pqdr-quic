"""A QUIC server on aioquic's own API, with its defaults, for
interop_credit.py. aioquic's example server needs a web framework; a client
that stays silent after its first flight never reaches the application, so
the connection's protocol is aioquic's base one (no Retry, as by default).

    venv/bin/python aioquic_server.py --host IP --port PORT --cert CHAIN --key KEY
"""

import argparse
import asyncio

from aioquic.asyncio import QuicConnectionProtocol
from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration


async def main(args):
    config = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3", "hq-interop"],
        idle_timeout=10.0,
    )
    config.load_cert_chain(args.cert, args.key)
    await serve(args.host, args.port, configuration=config,
                create_protocol=QuicConnectionProtocol)
    await asyncio.Future()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    asyncio.run(main(parser.parse_args()))
