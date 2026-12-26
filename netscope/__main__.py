import sys

import uvicorn


def main(port=8765):
    # On Windows a reset during Proactor shutdown can skip transport detachment.
    # Uvicorn 0.36+ accepts a custom loop factory for this socket-only server.
    use_selector = sys.platform == "win32" and hasattr(uvicorn.Config, "get_loop_factory")
    uvicorn.run(
        "netscope.main:app",
        host="127.0.0.1",
        port=port,
        access_log=False,
        loop="asyncio:SelectorEventLoop" if use_selector else "auto",
        # Bound the transport drain so a disconnected browser cannot hold up the final SQLite flush.
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
