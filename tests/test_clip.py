"""Clipul incidentului: memoria de pre-înregistrare din vision.py, cererea hub-ului și redarea."""

from __future__ import annotations

import json
import threading
import time
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest


def _wait_for(path: Path, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while not path.is_file() and time.time() < deadline:
        time.sleep(0.02)
    assert path.is_file(), f"{path} nu a apărut"


@pytest.fixture
def vision_clips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    pytest.importorskip("cv2")
    pytest.importorskip("numpy")
    import vision

    monkeypatch.setattr(vision, "SSD_MOUNT_POINT", tmp_path / "nossd")
    monkeypatch.setattr(vision, "FALLBACK_CLIP_DIR", tmp_path / "clips")
    return vision


def test_recorder_keeps_preroll_and_saves_clip(vision_clips: Any, tmp_path: Path) -> None:
    import numpy as np

    vision = vision_clips
    rec = vision.ClipRecorder(pre_sec=10.0, post_sec=20.0, fps=5.0, max_files=2)
    frame = np.zeros((36, 64, 3), dtype=np.uint8)

    # 30 s de cadre la 10/s: se reține unul din două și doar ultimele 10 s
    t = 100.0
    while t < 130.0:
        rec.add(frame, t)
        t += 0.1
    assert 49 <= len(rec._ring) <= 52
    assert rec._ring[-1][0] - rec._ring[0][0] <= 10.0

    name, ready_in = rec.start(now_mono=t)
    assert ready_in == pytest.approx(20.0)
    # O a doua cerere în timpul înregistrării nu pornește alt clip
    assert rec.start(now_mono=t + 5.0) == (name, pytest.approx(15.0))

    end = t + 20.3
    while t < end:
        rec.add(frame, t)
        t += 0.1
    out = tmp_path / "clips" / name
    _wait_for(out)

    with zipfile.ZipFile(out) as archive:
        names = sorted(n for n in archive.namelist() if n.endswith(".jpg"))
        meta = json.loads(archive.read("clip.json"))
        first = archive.read(names[0])
    assert first[:2] == b"\xff\xd8"
    assert meta["frames"] == len(names) and 140 <= len(names) <= 155
    assert 9500 <= meta["trigger_ms"] <= 10100  # declanșarea e la ~10 s de la începutul clipului
    assert 29500 <= meta["duration_ms"] <= 30500
    offsets = [int(n.removesuffix(".jpg").split("_")[2]) for n in names]
    assert offsets[0] == 0 and offsets == sorted(offsets)
    assert not list((tmp_path / "clips").glob("*.part"))

    # Se păstrează doar ultimele `max_files` clipuri
    for _ in range(3):
        clip_name, _ready = rec.start(now_mono=t)
        rec.add(frame, t + 21.0)
        _wait_for(tmp_path / "clips" / clip_name)
        t += 30.0
    assert len(list((tmp_path / "clips").glob("clip_*.zip"))) == 2


def test_vision_http_clip_endpoint(vision_clips: Any) -> None:
    vision = vision_clips
    rec = vision.ClipRecorder()
    for recorder, expected in ((rec, 200), (None, 503)):
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), vision.create_snapshot_handler(vision.FrameBuffer(), recorder=recorder)
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            resp = httpx.post(f"http://127.0.0.1:{server.server_address[1]}/clip", json={}, timeout=2.0)
        finally:
            server.shutdown()
            server.server_close()
        assert resp.status_code == expected
        if expected == 200:
            body = resp.json()
            assert body["name"].startswith("clip_") and body["ready_in_sec"] == pytest.approx(vision.CLIP_POST_SEC, abs=0.5)


async def _arm(hub_module: Any) -> None:
    h = hub_module.hub
    await h.process_telemetry(
        hub_module.TelemetryIn(gas_raw=100, mq_warming_up=False, pir=False, rfid_uid=None, temp_c=22.0)
    )
    h.security.update_settings({"exit_delay_sec": 0})
    await h.security.arm(by="test")


def _write_clip(directory: Path, name: str, count: int = 3) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(directory / name, "w") as archive:
        archive.writestr("clip.json", "{}")
        for i in range(count):
            archive.writestr(f"f_{i:05d}_{i * 20:07d}.jpg", b"\xff\xd8frame%d\xff\xd9" % i)


async def test_incident_gets_clip_and_hub_plays_it(
    hub_module: Any, make_client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import edgeguard.config as config

    h = hub_module.hub
    name = "clip_20261210_120000_a1b2c3.zip"
    clip_dir = tmp_path / "clips"
    monkeypatch.setattr(config, "CLIP_DIRS", (clip_dir,))
    calls: list[int] = []

    async def fake_clip() -> dict[str, Any]:
        calls.append(1)
        return {"name": name, "ready_in_sec": 20.0}

    monkeypatch.setattr(h, "_request_clip", fake_clip)
    await _arm(hub_module)
    await h.security.on_motion("pir")
    for task in list(h._background_tasks):
        await task
    assert h.security.incident is not None and calls == [1]
    clip = h.security.snapshot()["incident"]["clip"]
    assert clip["name"] == name and clip["ready_at"].endswith("Z")

    # A doua sursă confirmă același incident: nu se cere alt clip
    await h.security.on_motion("vision")
    for task in list(h._background_tasks):
        await task
    assert calls == [1]

    async with make_client("127.0.0.1") as client:
        # Încă nu e scris pe disc / nume care încearcă să iasă din director
        assert (await client.get("/api/vision/clip", params={"name": name})).status_code == 404
        for bad in ("../../etc/passwd", "clip_x.zip", "clip_20261210_120000_a1b2c3.zip/../x"):
            assert (await client.get("/api/vision/clip", params={"name": bad})).status_code == 422

        _write_clip(clip_dir, name)
        resp = await client.get("/api/vision/clip", params={"name": name})
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("multipart/x-mixed-replace")
        positions = [resp.content.index(b"frame%d" % i) for i in range(3)]
        assert positions == sorted(positions) and resp.content.endswith(b"--frame--\r\n")


async def test_clip_from_stale_incident_is_ignored(hub_module: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Răspunsul camerei sosit după ce incidentul s-a închis nu se lipește de altceva."""
    h = hub_module.hub

    async def fake_clip() -> dict[str, Any]:
        await h.security.disarm(by="test")
        return {"name": "clip_20261210_120000_a1b2c3.zip", "ready_in_sec": 20.0}

    monkeypatch.setattr(h, "_request_clip", fake_clip)
    await _arm(hub_module)
    await h.security.on_motion("pir")
    for task in list(h._background_tasks):
        await task
    assert h.security.state == "disarmed" and h.security.incident is None
