"""Run the FlowWeft engine on a loopback interface only."""

from __future__ import annotations

import argparse
import ipaddress
import sys


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the FlowWeft local engine.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4174)
    args = parser.parse_args(argv)
    try:
        address = ipaddress.ip_address(args.host)
    except ValueError:
        parser.error("--host must be a loopback IP address.")
    if not address.is_loopback:
        parser.error("--host must be a loopback IP address.")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535.")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    import uvicorn

    uvicorn.run(
        "flowweft.http.app:app",
        host=args.host,
        port=args.port,
        log_level="warning",
        access_log=False,
        server_header=False,
        date_header=False,
        timeout_keep_alive=1,
        timeout_graceful_shutdown=2,
        limit_concurrency=64,
        backlog=128,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
