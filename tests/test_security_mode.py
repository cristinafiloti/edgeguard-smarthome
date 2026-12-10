"""Modul „Securitate casă": armare, confirmare din două surse, „e ok", escaladare, sabotaj, restart."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from tests.conftest import FakeMonotonicClock


async def _telemetry(hub_module: Any, *, pir: bool = False, gas_raw: int = 100) -> Any:
    return await hub_module.hub.process_telemetry(
        hub_module.TelemetryIn(
            gas_raw=gas_raw, mq_warming_up=False, pir=pir, rfid_uid=None, temp_c=22.0
        )
    )


async def _vision(hub_module: Any, *, motion: bool = False) -> Any:
    return await hub_module.hub.process_vision(
        hub_module.VisionIn(
            person_present=motion,
            motion_in_roi=motion,
            roi_id="main_zone",
            confidence=0.9 if motion else 0.05,
            timestamp="2026-12-10T12:00:00Z",
        )
    )


async def _arm_and_leave(
    hub_module: Any, clock: FakeMonotonicClock, entry_delay_sec: int = 0
) -> Any:
    """Armează și lasă să treacă timpul de ieșire; camera raportează, deci nu e considerată căzută."""
    sec = hub_module.hub.security
    # Fără timp de intrare, mișcarea confirmată devine imediat alertă (timpul de intrare are testele lui)
    sec.update_settings({"entry_delay_sec": entry_delay_sec})
    await _telemetry(hub_module)
    await sec.arm(by="test")
    assert sec.state == "exit_delay"
    clock.advance(46)
    await _vision(hub_module)
    await sec.tick()
    assert sec.state == "armed"
    return sec


async def _rules(hub_module: Any) -> list[str]:
    return [ev["rule"] for ev in await hub_module.store.get_recent_events(limit=50)]


async def test_arming_needs_sensors_and_ignores_motion_during_exit_delay(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = hub_module.hub.security
    security_mod = __import__("edgeguard.security", fromlist=["SecurityError"])

    # Fără telemetrie de la Mega, armarea e refuzată
    with pytest.raises(security_mod.SecurityError):
        await sec.arm()
    assert sec.state == "disarmed"

    await _telemetry(hub_module)
    snap = await sec.arm(by="Ana")
    assert snap["state"] == "exit_delay" and snap["seconds_remaining"] == 45.0
    assert sec.is_armed and not sec.is_monitoring

    # Mișcarea din timpul ieșirii nu deschide incident
    fake_clock.advance(10)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "exit_delay" and sec.incident is None

    fake_clock.advance(34)
    await sec.tick()
    assert sec.state == "exit_delay"
    fake_clock.advance(2)
    await sec.tick()
    assert sec.state == "armed" and sec.armed_by == "Ana"
    assert "security_armed" in await _rules(hub_module)

    with pytest.raises(security_mod.SecurityError):
        await sec.arm()


async def test_single_source_motion_is_not_an_alert(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)

    await _telemetry(hub_module, pir=True)
    assert sec.state == "suspect" and sec.incident["sources"] == ["pir"]
    assert hub_module.hub.alarm_active is False

    # Camera funcționează, dar nu vede nimic: fereastra expiră fără alertă
    fake_clock.advance(10)
    await _vision(hub_module, motion=False)
    await sec.tick()
    assert sec.state == "suspect"
    fake_clock.advance(6)
    await sec.tick()
    assert sec.state == "armed" and sec.incident is None
    assert hub_module.hub.alarm_active is False
    assert "security_unconfirmed" in await _rules(hub_module)


async def test_confirmed_motion_alerts_owner_then_resolve_keeps_armed(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    sec = await _arm_and_leave(hub_module, fake_clock)

    # Ordinea surselor nu contează: întâi camera, apoi PIR-ul
    await _vision(hub_module, motion=True)
    assert sec.state == "suspect"
    fake_clock.advance(4)
    await _telemetry(hub_module, pir=True)
    assert sec.state == "owner_alert"
    assert sorted(sec.incident["sources"]) == ["pir", "vision"]
    assert h.alarm_active and h.alarm_level == "critical"
    assert "security_intrusion" in h.active_rules
    assert sec.snapshot()["seconds_remaining"] == 180.0

    # „E ok": incidentul se închide, sistemul rămâne armat, alarma de pe panou se stinge
    fake_clock.advance(30)
    snap = await sec.resolve(by="Ana")
    assert snap["state"] == "armed" and snap["armed"] is True
    assert h.alarm_active is False and not h.active_rules
    assert snap["cooldown_remaining_sec"] == 180.0

    # În pauză, aceeași mișcare nu redeschide incidentul
    fake_clock.advance(60)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "armed"

    # După pauză, mișcarea contează din nou
    fake_clock.advance(130)
    await _vision(hub_module, motion=True)
    await _telemetry(hub_module, pir=True)
    assert sec.state == "owner_alert"


async def test_no_response_escalates_and_can_be_cancelled(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "owner_alert"

    fake_clock.advance(179)
    await _telemetry(hub_module)  # nodul rămâne viu
    await sec.tick()
    assert sec.state == "owner_alert"
    fake_clock.advance(2)
    await sec.tick()
    assert sec.state == "escalated"
    assert sec.incident["reason"] == "no_response"
    assert "security_escalated" in h.active_rules

    # Confirmarea obișnuită a alarmei de pe panou nu închide incidentul de securitate
    await h.acknowledge()
    assert sec.state == "escalated"

    snap = await sec.resolve(by="Ana")
    assert snap["state"] == "armed"
    events = await hub_module.store.get_recent_events(limit=10)
    resolved = next(ev for ev in events if ev["rule"] == "security_resolved")
    assert "după escaladare" in resolved["message"]


async def test_owner_can_escalate_immediately(hub_module: Any, fake_clock: FakeMonotonicClock) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    snap = await sec.escalate("owner_request", by="Ana")
    assert snap["state"] == "escalated" and snap["incident"]["reason"] == "owner_request"
    # A doua cerere nu schimbă nimic
    assert (await sec.escalate("owner_request"))["incident"]["id"] == snap["incident"]["id"]


async def test_dead_camera_lets_pir_alone_raise_the_alert(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)
    assert sec.snapshot()["camera_ok"] is True

    # vision.py nu mai raportează nimic de peste 45s
    fake_clock.advance(60)
    await _telemetry(hub_module)
    assert sec.snapshot()["camera_ok"] is False
    await _telemetry(hub_module, pir=True)
    assert sec.state == "owner_alert" and sec.incident["sources"] == ["pir"]


async def test_dual_confirmation_can_be_turned_off(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)
    sec.update_settings({"require_dual_confirmation": False, "response_timeout_sec": 5, "bogus": 1})
    assert sec.settings["response_timeout_sec"] == 15  # limitat la minimul permis
    assert "bogus" not in sec.settings
    await _vision(hub_module, motion=True)
    assert sec.state == "owner_alert"


async def test_silent_node_while_armed_is_tamper(hub_module: Any, fake_clock: FakeMonotonicClock) -> None:
    h = hub_module.hub
    sec = await _arm_and_leave(hub_module, fake_clock)
    h.node_status = "offline"  # ce setează watchdog-ul când Mega tace
    await sec.tick()
    assert sec.state == "escalated"
    assert sec.incident["reason"] == "tamper_node_offline"

    # Dezarmat, un nod căzut nu escaladează nimic
    await sec.disarm()
    await sec.tick()
    assert sec.state == "disarmed" and h.alarm_active is False


async def test_disarm_clears_incident_and_only_security_alarm(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    sec = await _arm_and_leave(hub_module, fake_clock)

    # Gazul rămâne supravegheat și cu casa armată
    await _telemetry(hub_module, gas_raw=900)
    assert "gas_threshold" in h.active_rules

    await _telemetry(hub_module, pir=True, gas_raw=900)
    await _vision(hub_module, motion=True)
    assert sec.state == "owner_alert"

    fake_clock.advance(20)
    snap = await sec.disarm(by="Ana")
    assert snap["state"] == "disarmed" and snap["incident"] is None
    # Alarma de gaz nu e stinsă de dezarmare
    assert h.alarm_active and h.active_rules == {"gas_threshold"}
    assert h.last_activity_mono == fake_clock.now


async def test_profile_motion_rules_are_suspended_while_armed(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    h.active_profile = "child"  # are pir_requires_rfid_window_sec activ
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _vision(hub_module, motion=False)
    await _telemetry(hub_module, pir=True)
    assert sec.state == "suspect"
    assert "pir_requires_rfid_window_sec" not in h.active_rules

    await sec.disarm()
    fake_clock.advance(100)
    await _telemetry(hub_module, pir=True)
    assert "pir_requires_rfid_window_sec" in h.active_rules


async def test_armed_state_survives_restart(
    hub_module: Any, fake_clock: FakeMonotonicClock, tmp_path: Path
) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)
    sec.update_settings({"cooldown_sec": 300})
    await hub_module.hub.save_runtime_state()

    persisted = json.loads((tmp_path / "runtime_state.json").read_text(encoding="utf-8"))
    assert persisted["security"]["state"] == "armed"

    reloaded = hub_module.EdgeGuardHub(hub_module.store)
    assert reloaded.security.state == "armed" and reloaded.security.armed_by == "test"
    assert reloaded.security.settings["cooldown_sec"] == 300
    await reloaded.security.tick()
    assert "security_restored" in await _rules(hub_module)

    # Dacă Mega nu mai apare după restart, e tratat ca sabotaj
    fake_clock.advance(2 * reloaded.current_watchdog_timeout() + 1)
    await reloaded.security.tick()
    assert reloaded.security.state == "escalated"
    assert reloaded.security.incident["reason"] == "tamper_node_offline"


async def test_open_alert_survives_restart_with_fresh_timer(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    incident_id = sec.incident["id"]

    reloaded = hub_module.EdgeGuardHub(hub_module.store)
    assert reloaded.security.state == "owner_alert"
    assert reloaded.security.incident["id"] == incident_id
    assert reloaded.security.snapshot()["seconds_remaining"] == 180.0

    await sec.disarm()
    assert hub_module.EdgeGuardHub(hub_module.store).security.state == "disarmed"


async def test_demo_mode_shortens_timers(hub_module: Any, fake_clock: FakeMonotonicClock) -> None:
    h = hub_module.hub
    h.demo_mode = True
    await _telemetry(hub_module)
    snap = await h.security.arm()
    assert snap["seconds_remaining"] == 10.0
    assert snap["settings"]["exit_delay_sec"] == 45  # setarea salvată nu se schimbă


async def test_security_api(
    hub_module: Any, fake_clock: FakeMonotonicClock, make_client: Callable[[str, int], Any]
) -> None:
    async with make_client("192.168.4.20", 1234) as ap_client:
        assert (await ap_client.get("/api/security")).status_code == 403
        assert (await ap_client.post("/api/security/disarm")).status_code == 403

    async with make_client("127.0.0.1", 1234) as client:
        resp = await client.get("/api/security")
        assert resp.status_code == 200 and resp.json()["state"] == "disarmed"

        # Fără senzori: 409, nu 500
        assert (await client.post("/api/security/arm")).status_code == 409
        assert (await client.post("/api/security/resolve")).status_code == 409
        assert (await client.post("/api/security/escalate")).status_code == 409

        resp = await client.put(
            "/api/security/settings",
            json={"exit_delay_sec": 0, "cooldown_sec": 60, "card_required_for_disarm": False},
        )
        assert resp.status_code == 200 and resp.json()["settings"]["exit_delay_sec"] == 0
        assert (await client.put("/api/security/settings", json={"exit_delay_sec": 9999})).status_code == 422
        assert (await client.put("/api/security/settings", json={"nope": 1})).status_code == 422

        await _telemetry(hub_module)
        resp = await client.post("/api/security/arm")
        assert resp.status_code == 200 and resp.json()["state"] == "armed"  # timp de ieșire 0

        snapshot = await hub_module.hub.build_ws_snapshot()
        assert snapshot["security"]["state"] == "armed"

        resp = await client.post("/api/security/disarm")
        assert resp.status_code == 200 and resp.json()["state"] == "disarmed"


# =============================================================================
# Etapa 2: card RFID, cod, timp de intrare, cod sub constrângere
# =============================================================================

PARENT_CARD = "04A1B2C3"  # card demo autorizat din profiles.json
ADMIN_CODE = "4821"
DURESS_CODE = "1379"


async def _tap(hub_module: Any, uid: str = PARENT_CARD) -> Any:
    return await hub_module.hub.process_telemetry(
        hub_module.TelemetryIn(gas_raw=100, mq_warming_up=False, pir=False, rfid_uid=uid, temp_c=22.0)
    )


async def test_double_tap_arms_and_single_tap_does_not(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    sec = hub_module.hub.security

    await _tap(hub_module)
    assert sec.state == "disarmed"

    # Prea târziu pentru dubla apropiere: rămâne dezarmat și numărătoarea reîncepe
    fake_clock.advance(11)
    await _tap(hub_module)
    assert sec.state == "disarmed"

    # Un card necunoscut apropiat de două ori nu armează
    fake_clock.advance(20)
    await _tap(hub_module, "DEADBEEF")
    fake_clock.advance(4)
    await _tap(hub_module, "DEADBEEF")
    assert sec.state == "disarmed"

    fake_clock.advance(20)
    await _tap(hub_module)
    fake_clock.advance(4)
    await _tap(hub_module)
    assert sec.state == "exit_delay" and sec.armed_by == "Părinte Principal"

    # Retransmisia aceleiași apropieri (sub 1,5s) nu anulează armarea
    fake_clock.advance(0.5)
    await _tap(hub_module)
    assert sec.state == "exit_delay"

    # O nouă apropiere în timpul de ieșire anulează armarea, fără cod
    fake_clock.advance(5)
    await _tap(hub_module)
    assert sec.state == "disarmed"


async def test_entry_delay_then_card_and_code_disarm(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    await h.access.set_code(ADMIN_CODE)
    sec = await _arm_and_leave(hub_module, fake_clock, entry_delay_sec=30)

    # Intri în casă: mișcare confirmată -> timp de intrare, încă fără alertă
    await _vision(hub_module, motion=True)
    await _telemetry(hub_module, pir=True)
    assert sec.state == "entry_delay"
    assert h.alarm_active is False
    assert sec.snapshot()["seconds_remaining"] == 30.0

    # Codul corect fără card nu dezarmează de pe panou
    assert await sec.disarm_with_code(ADMIN_CODE) == "card_required"
    assert sec.state == "entry_delay"

    fake_clock.advance(5)
    await _tap(hub_module)
    assert sec.card_presented() and sec.state == "entry_delay"
    # Cu casa armată, cardul singur nu deblochează panoul
    assert h.access.effective_level() != "admin" or h.access.setup_mode

    assert await sec.disarm_with_code("0000") == "bad"
    assert sec.state == "entry_delay"
    assert await sec.disarm_with_code(ADMIN_CODE) == "ok"
    assert sec.state == "disarmed" and h.alarm_active is False
    events = await hub_module.store.get_recent_events(limit=10)
    disarmed = next(ev for ev in events if ev["rule"] == "security_disarmed")
    assert "Părinte Principal" in disarmed["message"]


async def test_entry_delay_expiry_alerts_owner(hub_module: Any, fake_clock: FakeMonotonicClock) -> None:
    h = hub_module.hub
    sec = await _arm_and_leave(hub_module, fake_clock, entry_delay_sec=30)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "entry_delay"

    fake_clock.advance(31)
    await sec.tick()
    assert sec.state == "owner_alert" and "security_intrusion" in h.active_rules


async def test_card_alone_starts_entry_delay_and_never_disarms(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    await h.access.set_code(ADMIN_CODE)
    sec = await _arm_and_leave(hub_module, fake_clock, entry_delay_sec=30)

    # Card (posibil clonat) fără cod: după timpul de intrare devine alertă
    await _tap(hub_module)
    assert sec.state == "entry_delay" and sec.incident["sources"] == ["card"]
    fake_clock.advance(31)
    await _telemetry(hub_module)
    await sec.tick()
    assert sec.state == "owner_alert"

    # Fereastra cardului (60s) a expirat între timp: codul singur nu mai ajunge de pe panou
    fake_clock.advance(40)
    await _telemetry(hub_module)
    assert await sec.disarm_with_code(ADMIN_CODE) == "card_required"
    # ...dar un telefon asociat ține loc de card
    assert await sec.disarm_with_code(ADMIN_CODE, trusted_device=True) == "ok"
    assert sec.state == "disarmed"


async def test_resolve_needs_code_and_lockout_applies(
    hub_module: Any, fake_clock: FakeMonotonicClock
) -> None:
    h = hub_module.hub
    await h.access.set_code(ADMIN_CODE)
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "owner_alert"

    assert await sec.resolve_with_code(None) == "bad"  # cod lipsă: refuzat, fără să consume o încercare
    for _ in range(4):
        assert await sec.resolve_with_code("0000") == "bad"
    assert await sec.resolve_with_code("0000") == "locked"  # a 5-a greșeală
    # Blocat: nici codul corect nu trece timp de un minut
    assert await sec.resolve_with_code(ADMIN_CODE) == "locked"
    assert sec.state == "owner_alert"

    fake_clock.advance(61)
    await _telemetry(hub_module)
    assert await sec.resolve_with_code(ADMIN_CODE) == "ok"
    assert sec.state == "armed" and h.alarm_active is False


async def test_duress_code_looks_normal_but_leaves_silent_alarm(
    hub_module: Any, fake_clock: FakeMonotonicClock, tmp_path: Path
) -> None:
    h = hub_module.hub
    security_mod = __import__("edgeguard.security", fromlist=["SecurityError"])
    await h.access.set_code(ADMIN_CODE)
    sec = h.security

    with pytest.raises(security_mod.SecurityError):
        await sec.set_duress_code(ADMIN_CODE)  # nu poate fi același cu codul normal
    await sec.set_duress_code(DURESS_CODE)
    assert sec.snapshot()["duress_code_set"] is True
    # Se păstrează doar hash-ul
    stored = await hub_module.store.kv_get("security_duress_code")
    assert DURESS_CODE not in json.dumps(stored)

    await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)
    assert sec.state == "owner_alert"

    normal_shape = set(sec.snapshot())
    assert await sec.resolve_with_code(DURESS_CODE) == "duress"
    snap = sec.snapshot()
    # Pentru cine se uită la panou, arată exact ca un „e ok" obișnuit
    assert snap["state"] == "armed" and h.alarm_active is False
    assert set(snap) == normal_shape and "silent_alarm" not in json.dumps(snap)
    assert "security_duress_used" not in await _rules(hub_module)
    assert "constrâng" not in json.dumps(await hub_module.store.get_recent_events(limit=20), ensure_ascii=False)

    # Alarma silențioasă există și supraviețuiește unui restart
    assert sec.silent_alarm["action"] == "resolve"
    persisted = json.loads((tmp_path / "runtime_state.json").read_text(encoding="utf-8"))
    assert persisted["security"]["silent_alarm"]["action"] == "resolve"
    assert hub_module.EdgeGuardHub(hub_module.store).security.silent_alarm is not None

    # Primul cod normal de după o scoate la lumină în jurnal
    assert await sec.disarm_with_code(ADMIN_CODE, trusted_device=True) == "ok"
    assert sec.silent_alarm is None
    assert "security_duress_used" in await _rules(hub_module)

    # Reîncărcare din baza de date, apoi ștergere
    sec.duress_record = None
    await sec.load()
    assert sec.duress_record is not None
    await sec.set_duress_code(None)
    assert sec.check_code(DURESS_CODE) == "bad"


async def test_security_code_api(
    hub_module: Any, fake_clock: FakeMonotonicClock, make_client: Callable[[str, int], Any]
) -> None:
    h = hub_module.hub
    await h.access.set_code(ADMIN_CODE)
    await h.security.set_duress_code(DURESS_CODE)
    sec = await _arm_and_leave(hub_module, fake_clock)
    await _telemetry(hub_module, pir=True)
    await _vision(hub_module, motion=True)

    async with make_client("127.0.0.1", 1234) as client:
        resp = await client.post("/api/security/resolve", json={"code": "0000"})
        assert resp.status_code == 403 and resp.json()["reason"] == "bad_code"
        assert (await client.post("/api/security/resolve", json={"code": "12"})).status_code == 422

        normal = await client.post("/api/security/resolve", json={"code": ADMIN_CODE})
        assert normal.status_code == 200 and normal.json()["state"] == "armed"

        # Același răspuns pentru codul sub constrângere
        fake_clock.advance(200)
        await _vision(hub_module, motion=True)
        await _telemetry(hub_module, pir=True)
        assert sec.state == "owner_alert"
        duress = await client.post("/api/security/resolve", json={"code": DURESS_CODE})
        assert duress.status_code == 200
        assert set(duress.json()) == set(normal.json()) and duress.json()["state"] == "armed"
        assert sec.silent_alarm is not None

        resp = await client.post("/api/security/disarm", json={"code": ADMIN_CODE})
        assert resp.status_code == 403 and resp.json()["reason"] == "card_required"
        await _tap(hub_module)
        resp = await client.post("/api/security/disarm", json={"code": ADMIN_CODE})
        assert resp.status_code == 200 and resp.json()["state"] == "disarmed"

        resp = await client.put("/api/security/duress-code", json={"code": ADMIN_CODE})
        assert resp.status_code == 409
        resp = await client.put("/api/security/duress-code", json={"code": None})
        assert resp.status_code == 200 and resp.json()["duress_code_set"] is False
