"""Gestul de urgență la cameră, partea de hub: raportul camerei cu `gesture="sos_palm"` pornește
alarma SOS (alarmă critică pe panou + notificare pe telefon). Fără OpenCV: rulează oriunde."""

from __future__ import annotations

import json
from typing import Any

import pytest

def _vision(hub_module: Any, **extra: Any) -> Any:
    return hub_module.VisionIn(
        person_present=True, motion_in_roi=True, roi_id="main_zone", confidence=0.9,
        timestamp="2026-12-11T03:00:00Z", **extra,
    )


async def _sos_events(hub_module: Any) -> list[dict[str, Any]]:
    return [e for e in await hub_module.store.get_events(limit=50) if e["rule"] == "sos"]


async def test_gesture_raises_the_sos_alarm_once_per_cooldown(hub_module: Any, fake_clock: Any) -> None:
    from edgeguard.rules import GESTURE_SOS_COOLDOWN_SEC

    h = hub_module.hub
    h.current_profile_rules()["vision_roi_alert"]["enabled"] = False  # doar gestul contează aici

    await h.process_vision(_vision(hub_module))
    assert await _sos_events(hub_module) == []

    out = await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.82))
    assert out.alarm is True and h.alarm_level == "critical" and "sos" in h.active_rules
    events = await _sos_events(hub_module)
    assert len(events) == 1 and events[0]["severity"] == "critical"
    assert "palma" in events[0]["message"]
    with hub_module.store._lock:
        raw = hub_module.store._require_conn().execute(
            "SELECT details_json FROM events WHERE id = ?", (events[0]["id"],)
        ).fetchone()[0]
    details = json.loads(raw)
    assert details["source"] == "gesture" and details["confidence"] == 0.82

    # Mâna rămâne ridicată: camera mai trimite gestul, dar alarma nu se repetă
    fake_clock.advance(20.0)
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.9))
    assert len(await _sos_events(hub_module)) == 1

    # După răgaz, un gest nou pornește o alarmă nouă chiar dacă prima nu a fost confirmată
    fake_clock.advance(GESTURE_SOS_COOLDOWN_SEC + 1.0)
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.9))
    assert len(await _sos_events(hub_module)) == 2 and h.alarm_active


async def test_gesture_after_acknowledge_is_a_new_call_for_help(hub_module: Any, fake_clock: Any) -> None:
    """Cineva confirmă alarma (poate din greșeală); persoana ridică iar palma după câteva secunde."""
    h = hub_module.hub
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.8))
    fake_clock.advance(15.0)
    await h.acknowledge()
    assert not h.alarm_active
    fake_clock.advance(10.0)
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.8))
    assert len(await _sos_events(hub_module)) == 2 and h.alarm_active and "sos" in h.active_rules


async def test_failed_alarm_does_not_start_the_cooldown(
    hub_module: Any, fake_clock: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dacă alarma nu a putut fi înregistrată, reîncercarea camerei trebuie să o poată porni."""
    h = hub_module.hub
    real_insert = hub_module.store.insert_event
    calls = {"n": 0}

    async def flaky_insert(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("rule") == "sos":
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("disc plin")
        return await real_insert(*args, **kwargs)

    monkeypatch.setattr(hub_module.store, "insert_event", flaky_insert)
    with pytest.raises(RuntimeError):
        await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.8))
    assert await _sos_events(hub_module) == []
    fake_clock.advance(1.0)
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.8))
    assert len(await _sos_events(hub_module)) == 1


async def test_gesture_works_with_the_house_armed_and_is_queued_for_the_phone(
    hub_module: Any, fake_clock: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = hub_module.hub

    async def _fake_sender(_client: Any, _row: dict[str, Any]) -> tuple[str, None]:
        return "sent", None

    h.outbox_sender = _fake_sender  # ca și cum un telefon ar fi abonat la notificări
    h.security.update_settings({"exit_delay_sec": 0, "entry_delay_sec": 0})
    await h.process_telemetry(
        hub_module.TelemetryIn(gas_raw=100, mq_warming_up=False, pir=False, rfid_uid=None, temp_c=22.0)
    )
    await h.security.arm(by="test")
    assert h.security.is_armed
    await h.process_vision(_vision(hub_module, gesture="sos_palm", gesture_confidence=0.75))
    for task in list(h._background_tasks):
        await task
    rows = await hub_module.store.fetch_pending_outbox(limit=20)
    sos = [r for r in rows if "] sos: " in r["message"]]
    assert len(sos) == 1 and sos[0]["priority"] == 3

    from edgeguard.push import alert_payload

    payload = alert_payload(sos[0]["message"], row_id=sos[0]["id"])
    assert payload["title"] == "SOS — cineva cere ajutor" and payload["tag"] == "sos"
    assert "palma" in payload["body"] and payload["url"] == "/app/#/alerte"


def test_vision_report_rejects_unknown_gestures(hub_module: Any) -> None:
    from pydantic import ValidationError

    assert _vision(hub_module).gesture is None
    with pytest.raises(ValidationError):
        _vision(hub_module, gesture="wave")
    with pytest.raises(ValidationError):
        _vision(hub_module, gesture="sos_palm", gesture_confidence=1.5)
