from fastapi.testclient import TestClient
from sqlalchemy import insert

from netscope import packets, speed
from netscope.main import create_app
from netscope.telemetry_store import minutes


def test_report_end_excludes_exact_boundary_and_keeps_fraction_before_it(tmp_path):
    app = create_app(tmp_path / "reports.sqlite")
    with TestClient(app, base_url="http://localhost") as client:
        assert (
            client.post(
                "/api/auth/register", json={"username": "report-test", "password": "example-password"}
            ).status_code
            == 201
        )
        with app.state.db.begin() as db:
            for ts in (119.9997, 120):
                db.execute(insert(speed.results).values(at=ts))
                db.execute(
                    insert(packets.sessions).values(
                        source="live",
                        interface="fixture",
                        started_at=ts,
                        ended_at=ts,
                        total=0,
                        bytes=0,
                        protocols=[],
                        endpoints=[],
                    )
                )
            for ts in (60, 120):
                db.execute(
                    insert(minutes).values(
                        ts=ts,
                        interface="fixture",
                        seconds=1,
                        rx_bytes=1,
                        tx_bytes=0,
                        rx_packets=1,
                        tx_packets=0,
                    )
                )
        for route, key in (("speed/history", "at"), ("capture/history", "started_at")):
            params = {"start": 119.9995, "end": 120}
            inclusive = client.get("/api/" + route, params=params)
            assert [row[key] for row in inclusive.json()] == [120, 119.9997]
            filtered = client.get("/api/" + route, params={**params, "end_exclusive": True})
            assert [row[key] for row in filtered.json()] == [119.9997]
        params = {"start": 119.9, "end": 120, "interface": "fixture", "end_exclusive": True}
        assert [r["ts"] for r in client.get("/api/history", params=params).json()["items"]] == [60]
        csv = client.get("/api/history.csv", params=params).text.splitlines()
        assert len(csv) == 2 and csv[1].startswith("60,fixture,")
        params.update(start=120, end=120.0002)
        assert [r["ts"] for r in client.get("/api/history", params=params).json()["items"]] == [120]
