"""Entry point for running the HoneyTrace low-interaction SSH decoy."""

import asyncio
import logging

from app.ssh_server import start_ssh_decoy_server

HOST = "127.0.0.1"
PORT = 2222


async def run_forever() -> None:
    """Bind the SSH decoy strictly to 127.0.0.1:2222 and serve until stopped."""
    server, _ = await start_ssh_decoy_server(host=HOST, port=PORT)
    print(f"HoneyTrace SSH decoy listening on {HOST}:{PORT} (localhost only)")
    async with server:
        await server.wait_closed()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    try:
        asyncio.run(run_forever())
    except KeyboardInterrupt:
        print("\nSSH decoy stopped.")


if __name__ == "__main__":
    main()
