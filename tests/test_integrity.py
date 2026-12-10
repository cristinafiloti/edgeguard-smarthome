"""Etapa 5: telemetrie semnată (HMAC + contor), jurnal de evenimente înlănțuit, clipuri criptate."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import pytest

from edgeguard import integrity
from tests.conftest import TEST_API_KEY

TELEMETRY = {"gas_raw": 100, "mq_warming_up": False, "pir": False, "rfid_uid": None, "temp_c": 22.0}


def _signed(session: str, counter: int, path: str, body: bytes, sender: str = "bridge", key: str = TEST_API_KEY) -> dict[str, str]:
    return {
        "X-API-Key": TEST_API_KEY,
        "Content-Type": "application/json",
        "X-EG-Sender": sender,
        "X-EG-Session": session,
        "X-EG-Counter": str(counter),
        "X-EG-Signature": integrity.sign_message(
            integrity.derive_key(key, "telemetry"), sender, session, counter, path, body
        ),
    }


def test_auth_rejects_tampering_replay_and_old_sessions() -> None:
    auth = integrity.TelemetryAuth("secret")
    session = auth.open_session("bridge")
    body = b'{"pir":true}'
    headers = _signed(session, 1, "/api/telemetry", body, key="secret")
    assert auth.verify(headers, "/api/telemetry", body) == "bridge"

    def rejected(h: dict[str, str], path: str = "/api/telemetry", data: bytes = body) -> tuple[int, str]:
        with pytest.raises(integrity.SignatureError) as err:
            auth.verify(h, path, data)
        return err.value.status, err.value.reason

    assert rejected(headers) == (409, "replay")  # același mesaj, retrimis
    fresh = _signed(session, 2, "/api/telemetry", body, key="secret")
    assert rejected(fresh, data=b'{"pir":false}') == (401, "signature")  # conținut schimbat pe drum
    assert rejected(fresh, path="/api/vision") == (401, "signature")  # trimis spre altă rută
    assert rejected({**fresh, "X-EG-Counter": "9"}) == (401, "signature")  # contor umflat fără cheie
    assert rejected(_signed(session, 2, "/api/telemetry", body, key="alta-cheie")) == (401, "signature")
    assert rejected({"X-API-Key": "x"}) == (401, "unsigned")
    assert auth.verify({}, "/api/telemetry", body, required=False) is None
    assert auth.verify(fresh, "/api/telemetry", body) == "bridge"  # mesajul bun trece în continuare

    # Sesiune nouă (hub sau expeditor repornit): tot ce era semnat pe cea veche e respins
    new_session = auth.open_session("bridge")
    assert rejected(_signed(session, 3, "/api/telemetry", body, key="secret")) == (401, "session")
    assert auth.verify(_signed(new_session, 1, "/api/telemetry", body, key="secret"), "/api/telemetry", body)
    # Expeditorii au contoare separate
    vision = auth.open_session("vision")
    assert auth.verify(_signed(vision, 1, "/api/vision", body, sender="vision", key="secret"), "/api/vision", body)
    with pytest.raises(integrity.SignatureError):
        auth.open_session("Nume Greșit!")
    assert auth.stats()["rejected"] == 7


def test_signer_counts_up_and_recovers_after_hub_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    auth = integrity.TelemetryAuth("secret")
    signer = integrity.TelemetrySigner("http://127.0.0.1:8000/api/telemetry", "secret", "bridge")
    monkeypatch.setattr(signer, "_open_session", lambda: auth.open_session("bridge"))
    for expected in (1, 2, 3):
        headers = signer.headers(b"{}")
        assert headers["X-EG-Counter"] == str(expected)
        assert auth.verify(headers, "/api/telemetry", b"{}") == "bridge"

    auth = integrity.TelemetryAuth("secret")  # hub repornit: sesiunile din memorie s-au pierdut
    with pytest.raises(integrity.SignatureError) as err:
        auth.verify(signer.headers(b"{}"), "/api/telemetry", b"{}")
    assert err.value.reason == "session"
    signer.reset()
    headers = signer.headers(b"{}")
    assert headers["X-EG-Counter"] == "1" and auth.verify(headers, "/api/telemetry", b"{}") == "bridge"

    # Hub oprit: mesajul pleacă nesemnat în loc să blocheze expeditorul
    signer.reset()
    monkeypatch.setattr(signer, "_open_session", lambda: (_ for _ in ()).throw(OSError("refuzat")))
    assert signer.headers(b"{}") == {}


@pytest.fixture
def strict_hub(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("EDGE_SIGNED_TELEMETRY", "local")
    return request.getfixturevalue("hub_module")


async def test_api_requires_signature_from_local_services(strict_hub: Any, make_client: Any) -> None:
    body = json.dumps(TELEMETRY).encode()
    plain = {"X-API-Key": TEST_API_KEY, "Content-Type": "application/json"}
    async with make_client("127.0.0.1") as local, make_client("192.168.4.20") as mega:
        # Fără semnătură: respins de pe Pi, acceptat doar de la nodul Mega prin Wi-Fi (nu poate semna)
        resp = await local.post("/api/telemetry", content=body, headers=plain)
        assert resp.status_code == 401 and resp.headers["x-eg-reason"] == "unsigned"
        assert (await mega.post("/api/telemetry", content=body, headers=plain)).status_code == 200
        vision_body = json.dumps(
            {"person_present": True, "motion_in_roi": True, "roi_id": "main_zone", "confidence": 0.9,
             "timestamp": "2026-12-10T12:00:00Z"}
        ).encode()
        assert (await local.post("/api/vision", content=vision_body, headers=plain)).status_code == 401

        # Sesiunea se dă doar cu cheia API
        assert (await local.post("/api/telemetry/session", json={"sender": "bridge"})).status_code == 401
        session = (await local.post("/api/telemetry/session", json={"sender": "bridge"}, headers=plain)).json()["session"]

        ok = await local.post("/api/telemetry", content=body, headers=_signed(session, 1, "/api/telemetry", body))
        assert ok.status_code == 200 and ok.json()["ok"] is True
        replay = await local.post("/api/telemetry", content=body, headers=_signed(session, 1, "/api/telemetry", body))
        assert replay.status_code == 409 and replay.headers["x-eg-reason"] == "replay"
        forged = json.dumps({**TELEMETRY, "pir": True}).encode()
        bad = await local.post("/api/telemetry", content=forged, headers=_signed(session, 2, "/api/telemetry", body))
        assert bad.status_code == 401 and bad.headers["x-eg-reason"] == "signature"
        # Semnătura se verifică înaintea câmpurilor: un mesaj nesemnat cu date greșite primește 401, nu 422
        assert (await local.post("/api/telemetry", content=b'{"gas_raw":"x"}', headers=plain)).status_code == 401

        vsession = (await local.post("/api/telemetry/session", json={"sender": "vision"}, headers=plain)).json()["session"]
        signed_vision = _signed(vsession, 1, "/api/vision", vision_body, sender="vision")
        assert (await local.post("/api/vision", content=vision_body, headers=signed_vision)).status_code == 200

        report = (await local.get("/api/home/integrity")).json()
        assert report["telemetry"]["mode"] == "local" and report["telemetry"]["accepted"] == 2
        assert report["telemetry"]["rejected"] >= 4 and report["events"]["ok"] is True

    events = await strict_hub.store.get_events(limit=50)
    rejected = [e for e in events if e["rule"] == "telemetry_rejected"]
    assert len(rejected) == 1 and "nesemnat" in rejected[0]["message"]  # o singură intrare pe minut


async def test_event_chain_detects_edits_and_deletions(hub_module: Any) -> None:
    store = hub_module.store
    for i in range(5):
        await store.insert_event(rule="test", severity="info", message=f"eveniment {i}", details={"i": i})
    report = await store.verify_event_chain()
    assert report == {"ok": True, "count": 5, "verified": 5, "broken_at": None, "head": report["head"]}
    assert len(report["head"]) == 64 and report["head"] != integrity.GENESIS_HASH
    ids = [e["id"] for e in reversed(await store.get_events(limit=10))]

    # Confirmarea alertelor e o schimbare legitimă: nu rupe lanțul
    await store.acknowledge_all_events()
    assert (await store.verify_event_chain())["ok"] is True

    def raw(sql: str, *params: Any) -> None:
        store._execute_write_sync(sql, params)

    raw("UPDATE events SET message = ? WHERE id = ?", "nimic de văzut aici", ids[2])
    report = await store.verify_event_chain()
    assert report["ok"] is False and report["broken_at"] == ids[2] and report["verified"] == 2
    raw("UPDATE events SET message = ? WHERE id = ?", "eveniment 2", ids[2])
    assert (await store.verify_event_chain())["ok"] is True

    raw("UPDATE events SET details_json = ? WHERE id = ?", '{"i": 99}', ids[4])
    assert (await store.verify_event_chain())["broken_at"] == ids[4]
    raw("UPDATE events SET details_json = ? WHERE id = ?", '{"i": 4}', ids[4])

    raw("DELETE FROM events WHERE id = ?", ids[1])  # ștergere din mijloc
    assert (await store.verify_event_chain())["broken_at"] == ids[2]
    raw("DELETE FROM events WHERE id = ?", ids[0])  # ștergere de la început
    assert (await store.verify_event_chain())["broken_at"] == ids[2]

    # Un eveniment nou se leagă de ultimul existent
    await store.insert_event(rule="test", severity="info", message="după")
    assert (await store.verify_event_chain())["broken_at"] == ids[2]


async def test_events_written_by_older_versions_are_sealed_on_upgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib
    import sys

    db = tmp_path / "events.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, rule TEXT NOT NULL,"
        " severity TEXT NOT NULL, message TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0, details_json TEXT)"
    )
    conn.executemany(
        "INSERT INTO events (timestamp, rule, severity, message) VALUES (?, 'vechi', 'info', ?)",
        [("2026-01-01T00:00:00.000Z", f"vechi {i}") for i in range(3)],
    )
    conn.commit()
    conn.close()

    monkeypatch.setenv("EDGE_SSD_MOUNT", str(tmp_path / "nossd"))
    monkeypatch.setenv("EDGE_FALLBACK_DB", str(db))
    for name in [m for m in sys.modules if m == "edgeguard" or m.startswith("edgeguard.")]:
        monkeypatch.delitem(sys.modules, name)
    store_mod = importlib.import_module("edgeguard.store")
    monkeypatch.setattr(store_mod.time, "sleep", lambda _s: None)
    store = store_mod.SQLiteStore()
    await store.initialize()
    try:
        assert (await store.verify_event_chain()) | {"head": ""} == {
            "ok": True, "count": 3, "verified": 3, "broken_at": None, "head": ""}
        await store.insert_event(rule="nou", severity="info", message="nou")
        report = await store.verify_event_chain()
        assert report["ok"] is True and report["count"] == 4
    finally:
        await store.close()


def _zip_bytes(tmp_path: Path) -> bytes:
    path = tmp_path / "plain.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("clip.json", "{}")
        for i in range(3):
            archive.writestr(f"f_{i:05d}_{i * 20:07d}.jpg", b"\xff\xd8frame%d\xff\xd9" % i)
    return path.read_bytes()


def test_clip_encryption_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EDGE_CLIP_KEY", raising=False)
    key = integrity.clip_key("secret")
    assert key is not None and len(key) == 32 and key != integrity.derive_key("secret", "telemetry")
    plain = _zip_bytes(tmp_path)
    blob = integrity.encrypt_clip(key, "clip_a.egc", plain)
    assert blob.startswith(b"EGC1") and b"frame1" not in blob and b"clip.json" not in blob
    assert integrity.decrypt_clip(key, "clip_a.egc", blob) == plain
    assert integrity.encrypt_clip(key, "clip_a.egc", plain) != blob  # nonce nou la fiecare clip

    for bad_key, name, data in (
        (integrity.clip_key("altceva"), "clip_a.egc", blob),  # altă cheie
        (key, "clip_b.egc", blob),  # fișier redenumit / pus în locul altui clip
        (key, "clip_a.egc", blob[:-1] + bytes([blob[-1] ^ 1])),  # modificat
        (key, "clip_a.egc", plain),  # necriptat cu extensie de criptat
    ):
        with pytest.raises(ValueError):
            integrity.decrypt_clip(bad_key, name, data)

    monkeypatch.setenv("EDGE_CLIP_KEY", "ab" * 32)
    assert integrity.clip_key("secret") == bytes.fromhex("ab" * 32)
    assert integrity.clip_key("") == bytes.fromhex("ab" * 32)
    monkeypatch.setenv("EDGE_CLIP_KEY", "prea-scurt")
    assert integrity.clip_key("secret") == key and integrity.clip_key("") is None


async def test_hub_plays_encrypted_clip(hub_module: Any, make_client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import edgeguard.config as config

    clip_dir = tmp_path / "clips"
    clip_dir.mkdir()
    monkeypatch.setattr(config, "CLIP_DIRS", (clip_dir,))
    monkeypatch.delenv("EDGE_CLIP_KEY", raising=False)
    name = "clip_20261210_120000_a1b2c3.egc"
    key = integrity.clip_key(TEST_API_KEY)
    blob = integrity.encrypt_clip(key, name, _zip_bytes(tmp_path))
    (clip_dir / name).write_bytes(blob)
    async with make_client("127.0.0.1") as client:
        resp = await client.get("/api/vision/clip", params={"name": name})
        assert resp.status_code == 200 and resp.content.count(b"Content-Type: image/jpeg") == 3

        # Un clip modificat pe disc nu se redă
        (clip_dir / name).write_bytes(blob[:40] + bytes([blob[40] ^ 1]) + blob[41:])
        assert (await client.get("/api/vision/clip", params={"name": name})).status_code == 404


def test_recorder_writes_only_ciphertext_when_it_has_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cv2")
    np = pytest.importorskip("numpy")
    import time

    import vision

    monkeypatch.setattr(vision, "SSD_MOUNT_POINT", tmp_path / "nossd")
    monkeypatch.setattr(vision, "FALLBACK_CLIP_DIR", tmp_path / "clips")
    key = integrity.derive_key("secret", "clips")
    rec = vision.ClipRecorder(pre_sec=2.0, post_sec=1.0, fps=5.0, key=key)
    frame = np.zeros((36, 64, 3), dtype=np.uint8)
    for i in range(10):
        rec.add(frame, 10.0 + i * 0.2)
    name, _ready = rec.start(now_mono=12.0)
    assert name.endswith(".egc")
    rec.add(frame, 13.1)
    out = tmp_path / "clips" / name
    deadline = time.time() + 5
    while not out.is_file() and time.time() < deadline:
        time.sleep(0.02)
    blob = out.read_bytes()
    assert blob.startswith(b"EGC1") and b"\xff\xd8\xff" not in blob and not zipfile.is_zipfile(out)
    import io

    with zipfile.ZipFile(io.BytesIO(integrity.decrypt_clip(key, name, blob))) as archive:
        assert len([n for n in archive.namelist() if n.endswith(".jpg")]) >= 10
