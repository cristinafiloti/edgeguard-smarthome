"""Etapa 6: protocolul SIA DC-09 și legătura cu dispeceratul (coadă, confirmări, supraveghere)."""

from __future__ import annotations

import asyncio
import datetime as dt
import importlib.util
from pathlib import Path
from typing import Any

import pytest

from edgeguard import dc09

KEY_HEX = "00112233445566778899AABBCCDDEEFF"
KEY = bytes.fromhex(KEY_HEX)
NOW = dt.datetime(2026, 12, 10, 18, 30, 5, tzinfo=dt.timezone.utc)


def test_crc_and_plain_frame_layout() -> None:
    assert dc09.crc16(b"123456789") == 0xBB3D  # vectorul de test standard pentru CRC-16/ARC
    data = dc09.contact_id("1234", 1, dc09.CID_BURGLARY, 1, 1)
    assert data == "#1234|1130 01 001"
    raw = dc09.build_frame("ADM-CID", 7, "1234", data, now=NOW)
    body = b'"ADM-CID"0007L0#1234[#1234|1130 01 001]_18:30:05,12-10-2026'
    assert raw == b"\n" + f"{dc09.crc16(body):04X}0{len(body):03X}".encode() + body + b"\r"

    frame = dc09.parse_frame(raw)
    assert (frame.token, frame.seq, frame.account, frame.encrypted, frame.timestamp) == ("ADM-CID", 7, "1234", False, NOW)
    assert frame.event == {
        "account": "1234", "qualifier": 1, "code": 130, "partition": 1, "zone": 1, "label": "ALARMĂ EFRACȚIE"}

    for broken in (
        raw.replace(b"1130", b"3130"),  # conținut schimbat, CRC vechi
        raw[:5] + b"0FF" + raw[8:],  # lungime greșită
        b"\nXXXX0010abc\r",
        b"\n\r",
    ):
        with pytest.raises(dc09.Dc09Error):
            dc09.parse_frame(broken)
    for bad_account in ("12", "12G4", ""):
        with pytest.raises(dc09.Dc09Error):
            dc09.build_frame("NULL", 1, bad_account)


def test_encrypted_frame_hides_content_and_round_trips() -> None:
    data = dc09.contact_id("1234", 1, dc09.CID_DURESS)
    raw = dc09.build_frame("ADM-CID", 12, "1234", data, key=KEY, now=NOW)
    assert raw.startswith(b"\n") and b'"*ADM-CID"0012L0#1234[' in raw
    assert b"1121" not in raw and b"18:30" not in raw  # nici evenimentul, nici ora nu se văd pe fir
    blob = raw.split(b"[", 1)[1].rstrip(b"\r")
    assert len(bytes.fromhex(blob.decode())) % 16 == 0
    assert dc09.build_frame("ADM-CID", 12, "1234", data, key=KEY, now=NOW) != raw  # umplutură aleatoare

    frame = dc09.parse_frame(raw, KEY)
    assert frame.encrypted and frame.data == data and frame.timestamp == NOW and frame.event["code"] == 121

    with pytest.raises(dc09.Dc09Error):
        dc09.parse_frame(raw)  # fără cheie
    with pytest.raises(dc09.Dc09Error):
        dc09.parse_frame(raw, bytes(16))  # altă cheie

    # Semnalul de supraveghere: fără date, dar tot criptat și cu umplutură completă
    null = dc09.parse_frame(dc09.build_frame("NULL", 1, "1234", key=KEY, now=NOW), KEY)
    assert (null.token, null.data, null.event) == ("NULL", "", None)
    assert dc09.parse_key("") is None and dc09.parse_key(KEY_HEX) == KEY
    for bad in ("zz", "0011"):
        with pytest.raises(dc09.Dc09Error):
            dc09.parse_key(bad)


def test_dispatcher_replies() -> None:
    raw = dc09.build_frame("ADM-CID", 5, "1234", dc09.contact_id("1234", 1, 130), key=KEY, now=NOW)
    reply, frame, verdict = dc09.build_reply(raw, KEY, now=NOW + dt.timedelta(seconds=3))
    ack = dc09.parse_frame(reply, KEY)
    assert verdict == "ack" and frame.seq == 5 and (ack.token, ack.seq, ack.account, ack.encrypted) == ("ACK", 5, "1234", True)

    # Un cadru vechi, retrimis mai târziu, cade în afara ferestrei de timp: NAK
    assert dc09.build_reply(raw, KEY, now=NOW + dt.timedelta(seconds=25))[2] == "nak"
    assert dc09.build_reply(raw, KEY, now=NOW - dt.timedelta(seconds=45))[2] == "nak"
    # Cheie greșită sau gunoi: DUH
    reply, frame, verdict = dc09.build_reply(raw, bytes(16), now=NOW)
    assert verdict == "duh" and frame is None and dc09.parse_frame(reply).token == "DUH"
    assert dc09.build_reply(b"salut\r", KEY, now=NOW)[2] == "duh"


def _load_receiver() -> Any:
    path = Path(__file__).resolve().parent.parent / "tools" / "dc09_receiver.py"
    spec = importlib.util.spec_from_file_location("dc09_receiver", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def dc09_port(monkeypatch: pytest.MonkeyPatch) -> int:
    """Configurează hub-ul (înainte să fie încărcat) spre un port liber de pe această mașină."""
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("EDGE_DC09_HOST", "127.0.0.1")
    monkeypatch.setenv("EDGE_DC09_PORT", str(port))
    monkeypatch.setenv("EDGE_DC09_ACCOUNT", "1234")
    monkeypatch.setenv("EDGE_DC09_KEY", KEY_HEX)
    return port


@pytest.fixture
async def station(dc09_port: int, hub_module: Any) -> Any:
    """Dispeceratul simulat din tools/ + un hub configurat să-i trimită."""
    lines: list[str] = []
    receiver = _load_receiver().Receiver(KEY, supervision_sec=200.0, out=lines.append)
    server = await asyncio.start_server(receiver.handle, "127.0.0.1", dc09_port)
    port = dc09_port

    class Station:
        pass

    st = Station()
    st.receiver, st.lines, st.server, st.port, st.hub_module = receiver, lines, server, port, hub_module
    st.events = lambda: [(f.event["qualifier"], f.event["code"]) for f in receiver.frames if f.event]
    try:
        yield st
    finally:
        server.close()
        await server.wait_closed()


async def _arm(hub_module: Any) -> Any:
    h = hub_module.hub
    await h.process_telemetry(
        hub_module.TelemetryIn(gas_raw=100, mq_warming_up=False, pir=False, rfid_uid=None, temp_c=22.0)
    )
    h.security.update_settings({"exit_delay_sec": 0, "entry_delay_sec": 0})
    await h.security.arm(by="test")
    return h


async def test_escalation_reaches_dispatcher_and_is_confirmed(station: Any) -> None:
    h = await _arm(station.hub_module)
    link = h.monitoring
    assert link.enabled and link.status()["link"] == "unknown" and link.status()["encrypted"] is True

    await link.process_once()
    assert station.events() == [(3, 401)]  # armarea („închidere”)
    assert link.status()["link"] == "ok" and link.status()["pending"] == 0

    await h.security.on_motion("pir")
    assert h.security.state == "owner_alert"
    await link.process_once()
    assert station.events() == [(3, 401)]  # alerta proprietarului nu pleacă încă la pază

    await h.security.escalate("no_response")
    snap = h.security.snapshot()
    assert snap["incident"]["dispatch"] == {"status": "pending", "code": 130}
    await link.process_once()
    assert station.events() == [(3, 401), (1, 130)]
    dispatch = h.security.snapshot()["incident"]["dispatch"]
    assert dispatch["status"] == "acked" and dispatch["at"].endswith("Z")
    events = await station.hub_module.store.get_events(limit=20)
    assert any(e["rule"] == "security_dispatch_ack" for e in events)
    assert any("ALARMĂ EFRACȚIE" in line and "criptat" in line for line in station.lines)

    # „E ok” după escaladare anunță dispeceratul că alarma e anulată; dezarmarea trimite „deschidere”
    await h.security.resolve(by="test")
    await h.security.disarm(by="test")
    await link.process_once()
    assert station.events() == [(3, 401), (1, 130), (1, 406), (1, 401)]
    seqs = [f.seq for f in station.receiver.frames]
    assert seqs == sorted(set(seqs))  # numere de secvență crescătoare, fără repetări


async def test_tamper_and_duress_codes(station: Any, fake_clock: Any) -> None:
    h = await _arm(station.hub_module)
    await h.security.escalate("tamper_node_offline")
    await h.security._note_code_use("duress", "disarm", "test")
    await h.monitoring.process_once()
    assert station.events() == [(3, 401), (1, 383), (1, 121)]
    # Constrângerea nu lasă nimic vizibil în jurnal sau pe panou
    events = await station.hub_module.store.get_events(limit=20)
    assert sum(e["rule"] == "security_dispatch_ack" for e in events) == 1
    assert not any("constrâng" in e["message"].lower() for e in events)


async def test_queue_survives_outage_and_restart(station: Any, fake_clock: Any) -> None:
    h = await _arm(station.hub_module)
    link = h.monitoring
    link.timeout_sec = 0.5
    station.server.close()
    await station.server.wait_closed()

    await h.security.escalate("owner_request", by="test")
    await link.process_once()
    assert link.status()["pending"] == 2 and link.status()["link"] == "unknown"
    fake_clock.advance(6)
    await link.process_once()
    status = link.status()
    assert status["link"] == "down" and status["pending"] == 2 and status["last_error"]
    assert h.security.snapshot()["incident"]["dispatch"]["status"] == "pending"  # nu pretindem că a ajuns
    events = await station.hub_module.store.get_events(limit=20)
    down = [e for e in events if e["rule"] == "monitoring_link_down"]
    assert len(down) == 1 and down[0]["severity"] == "critical" and "NU a ajuns" in down[0]["message"]

    # Imediat după eșec nu se reîncearcă (pauză crescătoare)
    await link.process_once()
    assert len([e for e in await station.hub_module.store.get_events(limit=20) if e["rule"] == "monitoring_link_down"]) == 1

    # Hub repornit: coada vine din baza de date
    from edgeguard.monitoring import MonitoringLink

    reborn = MonitoringLink(h)
    await reborn.load()
    assert [(i["qualifier"], i["code"]) for i in reborn.queue] == [(3, 401), (1, 130)]

    # Dispeceratul revine pe același port: totul se livrează, în ordine
    receiver = station.receiver
    server = await asyncio.start_server(receiver.handle, "127.0.0.1", station.port)
    try:
        fake_clock.advance(120)
        await link.process_once()
    finally:
        server.close()
        await server.wait_closed()
    assert station.events() == [(3, 401), (1, 130)] and link.status()["link"] == "ok"
    assert h.security.snapshot()["incident"]["dispatch"]["status"] == "acked"
    events = await station.hub_module.store.get_events(limit=30)
    assert any(e["rule"] == "monitoring_link_restored" for e in events)


async def test_supervision_heartbeats(station: Any, fake_clock: Any) -> None:
    h = station.hub_module.hub
    link = h.monitoring
    await link.process_once()
    assert [f.token for f in station.receiver.frames] == ["NULL"]
    fake_clock.advance(30)
    await link.process_once()
    assert len(station.receiver.frames) == 1  # încă nu a trecut intervalul
    fake_clock.advance(70)
    await link.process_once()
    assert [f.token for f in station.receiver.frames] == ["NULL", "NULL"]


async def test_without_dispatcher_nothing_claims_to_be_sent(hub_module: Any) -> None:
    h = await _arm(hub_module)
    assert h.monitoring.enabled is False and h.security.snapshot()["monitoring"]["link"] == "off"
    await h.security.escalate("no_response")
    assert h.security.snapshot()["incident"]["dispatch"]["status"] == "not_configured"
    assert h.monitoring.queue == []
    events = await hub_module.store.get_events(limit=10)
    escalated = next(e for e in events if e["rule"] == "security_escalated")
    assert "nu este configurat niciun dispecerat" in escalated["message"]


@pytest.fixture
def bad_dc09_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EDGE_DC09_HOST", "127.0.0.1")
    monkeypatch.setenv("EDGE_DC09_KEY", "nu-e-hex")


async def test_bad_dispatcher_config_disables_link(bad_dc09_env: None, hub_module: Any) -> None:
    status = hub_module.hub.monitoring.status()
    assert status["enabled"] is False and status["config_error"]
