import asyncio
import runpy
import sqlite3
import sys
from contextlib import closing

import uvicorn


def test_desktop_server_uses_a_reset_safe_windows_loop(monkeypatch):
    async def check_loop(server, sockets=None):
        assert server.config.host == "127.0.0.1"
        assert server.config.port == 8765
        if sys.platform == "win32":
            assert isinstance(asyncio.get_running_loop(), asyncio.SelectorEventLoop)
        server.started = True

    monkeypatch.setattr(uvicorn.Server, "serve", check_loop)
    runpy.run_module("netscope.__main__", run_name="__main__")


def test_desktop_entrypoint_finishes_lifespan_when_transport_close_stalls(tmp_path, monkeypatch):
    database = tmp_path / "shutdown.sqlite"
    monkeypatch.setenv("NETSCOPE_DB", str(database))

    def run_on_free_port(app, **options):
        async def exercise():
            options["port"] = 0
            server = uvicorn.Server(uvicorn.Config(app, **options))
            serving = asyncio.create_task(server.serve())
            async with asyncio.timeout(10):
                while not server.started:
                    await asyncio.sleep(0.01)

            # Reproduce a transport that hasn't detached after Chromium disconnected.
            # The application, Uvicorn shutdown code and SQLite lifespan are real.
            closing_transport = asyncio.Event()

            async def stalled():
                closing_transport.set()
                await asyncio.Event().wait()

            monkeypatch.setattr(server.servers[0], "wait_closed", stalled)
            server.should_exit = True
            await asyncio.wait_for(serving, timeout=9)
            assert closing_transport.is_set()

        asyncio.run(exercise())

    monkeypatch.setattr(uvicorn, "run", run_on_free_port)
    runpy.run_module("netscope.__main__", run_name="__main__")
    with closing(sqlite3.connect(database)) as db:
        assert db.execute(
            "SELECT count(*) FROM monitor_logs WHERE action='collector.stop'"
        ).fetchone() == (1,)
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
