"""Modul „Securitate casă": automatul de stări pentru armare, confirmarea mișcării și escaladare.

Stări:

    disarmed ──arm──▶ exit_delay ──(timp de ieșire)──▶ armed
    armed ──mișcare (PIR sau cameră)──▶ suspect ──confirmare──▶ entry_delay
    suspect ──(fereastra expiră fără confirmare)──▶ armed
    armed / suspect ──card autorizat──▶ entry_delay
    entry_delay ──card + PIN──▶ disarmed
    entry_delay ──(timpul de intrare expiră)──▶ owner_alert
    owner_alert ──resolve („e ok")──▶ armed (cu pauză de câteva minute)
    owner_alert ──(fără răspuns) / escalate──▶ escalated
    orice stare ──disarm──▶ disarmed

Este separat de alarmele de gaz și de regulile de profil din `rules.py`: acelea rămân active și
cât timp casa e armată; doar regulile de mișcare/inactivitate ale profilului sunt suspendate,
fiindcă aici mișcarea înseamnă intrus, nu activitate normală.

Cardul RFID singur nu dezarmează niciodată (UID-urile MIFARE Classic se pot clona): armarea se
face cu dublă apropiere a cardului, dezarmarea cu card + cod. Un al doilea cod, „sub constrângere",
se comportă la fel ca cel normal, dar lasă o alarmă silențioasă pentru pază.

Toate duratele se măsoară cu `time.monotonic()`. Starea se persistă în `runtime_state.json`,
deci un restart al hub-ului cu sistemul armat îl lasă armat.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import time
import uuid
from typing import TYPE_CHECKING, Any, Literal

from edgeguard import dc09
from edgeguard.config import logger, utc_now_iso

if TYPE_CHECKING:
    from edgeguard.rules import EdgeGuardHub

SecurityState = Literal[
    "disarmed", "exit_delay", "armed", "suspect", "entry_delay", "owner_alert", "escalated"
]
MotionSource = Literal["pir", "vision"]

CodeResult = Literal["ok", "duress", "bad", "locked"]

STATES: tuple[str, ...] = (
    "disarmed", "exit_delay", "armed", "suspect", "entry_delay", "owner_alert", "escalated",
)
DURESS_KV_KEY = "security_duress_code"
DURESS_ITERATIONS = 120_000
# Dublă apropiere a aceluiași card = armare: a doua apropiere trebuie să vină în acest interval
ARM_TAP_MIN_GAP_SEC = 1.5

RULE_INTRUSION = "security_intrusion"
RULE_ESCALATED = "security_escalated"
SECURITY_ALARM_RULES = frozenset({RULE_INTRUSION, RULE_ESCALATED})

DEFAULT_SETTINGS: dict[str, Any] = {
    # Timp de ieșire din casă după armare (mișcarea este ignorată)
    "exit_delay_sec": 45,
    # Timp de intrare: de la mișcarea confirmată (sau card) până la alertă, cât să introduci codul
    "entry_delay_sec": 30,
    # Fereastra în care a doua sursă (PIR / cameră) trebuie să confirme mișcarea
    "confirm_window_sec": 15,
    # Cât are proprietarul să răspundă înainte de escaladarea automată la pază
    "response_timeout_sec": 180,
    # Pauză după „e ok", ca aceeași mișcare să nu redeschidă imediat un incident
    "cooldown_sec": 180,
    # True: alertă doar dacă PIR-ul și camera văd amândouă mișcare
    "require_dual_confirmation": True,
    # Dacă vision.py nu a raportat nimic de atâta timp, camera e considerată căzută și PIR-ul ajunge
    "vision_stale_sec": 45,
    # A doua apropiere a cardului, în cel mult atâtea secunde, armează sistemul
    "arm_double_tap_sec": 10,
    # Cât timp după apropierea cardului mai e acceptat codul de dezarmare de pe panou
    "card_window_sec": 60,
    # True: de pe panou, dezarmarea cere și cardul, nu doar codul (telefonul asociat ține loc de card)
    "card_required_for_disarm": True,
}
BOOL_SETTINGS = frozenset({"require_dual_confirmation", "card_required_for_disarm"})

SETTING_LIMITS: dict[str, tuple[int, int]] = {
    "exit_delay_sec": (0, 300),
    "entry_delay_sec": (0, 120),
    "arm_double_tap_sec": (3, 30),
    "card_window_sec": (10, 300),
    "confirm_window_sec": (3, 120),
    "response_timeout_sec": (15, 1800),
    "cooldown_sec": (0, 1800),
    "vision_stale_sec": (10, 600),
}

# În Demo Mode duratele se scurtează, ca fluxul să poată fi arătat în sub un minut
DEMO_CAPS: dict[str, int] = {
    "exit_delay_sec": 10,
    "entry_delay_sec": 15,
    "response_timeout_sec": 30,
    "cooldown_sec": 15,
}


class SecurityError(Exception):
    """Tranziție cerută într-o stare în care nu are sens (ex. armare cu senzorii căzuți)."""


class SecurityController:
    def __init__(self, hub: "EdgeGuardHub") -> None:
        self.hub = hub
        self.state: SecurityState = "disarmed"
        self.settings: dict[str, Any] = dict(DEFAULT_SETTINGS)
        self.armed_at: str | None = None
        self.armed_by: str | None = None
        self.incident: dict[str, Any] | None = None

        # Scadența stării curente (exit_delay / suspect / owner_alert), pe time.monotonic()
        self._deadline_mono: float | None = None
        self._cooldown_until_mono: float = 0.0
        self._last_vision_report_mono: float | None = None
        self._boot_mono: float = time.monotonic()
        self._restored_from: str | None = None
        self._restore_logged: bool = False

        # Carduri: ultima apropiere (pentru dubla apropiere) și fereastra în care codul e acceptat
        self._last_tap: tuple[str, float] | None = None
        self._card_ok_until_mono: float = 0.0
        self._card_label: str | None = None
        # Codul sub constrângere (hash PBKDF2 în kv_settings) și alarma silențioasă lăsată de el
        self.duress_record: dict[str, Any] | None = None
        self.silent_alarm: dict[str, Any] | None = None

    # ------------------------------------------------------------------ setări

    def effective(self, key: str) -> float:
        value = float(self.settings[key])
        if self.hub.demo_mode and key in DEMO_CAPS:
            return min(value, float(DEMO_CAPS[key]))
        return value

    def update_settings(self, changes: dict[str, Any]) -> dict[str, Any]:
        for key, value in changes.items():
            if value is None or key not in DEFAULT_SETTINGS:
                continue
            if key in BOOL_SETTINGS:
                self.settings[key] = bool(value)
            else:
                lo, hi = SETTING_LIMITS[key]
                self.settings[key] = max(lo, min(hi, int(value)))
        return dict(self.settings)

    # ------------------------------------------------------------- interogări

    @property
    def is_armed(self) -> bool:
        """Adevărat din clipa armării (inclusiv timpul de ieșire) până la dezarmare."""
        return self.state != "disarmed"

    @property
    def is_monitoring(self) -> bool:
        """Adevărat când mișcarea contează (după timpul de ieșire)."""
        return self.state in ("armed", "suspect", "entry_delay", "owner_alert", "escalated")

    def card_presented(self, now_mono: float | None = None) -> bool:
        now = time.monotonic() if now_mono is None else now_mono
        return now < self._card_ok_until_mono

    def _vision_is_stale(self, now_mono: float) -> bool:
        if self._last_vision_report_mono is None:
            return True
        return (now_mono - self._last_vision_report_mono) > self.effective("vision_stale_sec")

    def _remaining(self, now_mono: float) -> float | None:
        if self._deadline_mono is None:
            return None
        return round(max(0.0, self._deadline_mono - now_mono), 1)

    def snapshot(self, now_mono: float | None = None) -> dict[str, Any]:
        now = time.monotonic() if now_mono is None else now_mono
        return {
            "state": self.state,
            "armed": self.is_armed,
            "armed_at": self.armed_at,
            "armed_by": self.armed_by,
            "seconds_remaining": self._remaining(now),
            "cooldown_remaining_sec": round(max(0.0, self._cooldown_until_mono - now), 1),
            "camera_ok": not self._vision_is_stale(now),
            "card_presented": self.card_presented(now),
            "duress_code_set": self.duress_record is not None,
            "incident": dict(self.incident) if self.incident else None,
            "settings": dict(self.settings),
            "monitoring": self.hub.monitoring.status(),
        }

    # ------------------------------------------------------------ persistență

    def persist_payload(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "armed_at": self.armed_at,
            "armed_by": self.armed_by,
            "incident": dict(self.incident) if self.incident else None,
            "settings": dict(self.settings),
            "silent_alarm": dict(self.silent_alarm) if self.silent_alarm else None,
        }

    def restore(self, raw: Any) -> None:
        """Reîncarcă starea după restart. Timerele monotonice nu supraviețuiesc, așa că fiecare
        stare se reia în varianta cea mai prudentă: timpul de ieșire și suspiciunea devin `armed`,
        iar alerta către proprietar își reia de la zero timpul de răspuns."""
        if not isinstance(raw, dict):
            return
        if isinstance(raw.get("settings"), dict):
            self.update_settings(raw["settings"])
        if isinstance(raw.get("silent_alarm"), dict):
            self.silent_alarm = raw["silent_alarm"]
        state = raw.get("state")
        if state not in STATES or state == "disarmed":
            return

        self.armed_at = raw.get("armed_at") if isinstance(raw.get("armed_at"), str) else None
        self.armed_by = raw.get("armed_by") if isinstance(raw.get("armed_by"), str) else None
        incident = raw.get("incident") if isinstance(raw.get("incident"), dict) else None
        now = time.monotonic()
        self._restored_from = state

        if state in ("exit_delay", "armed", "suspect", "entry_delay"):
            self.state = "armed"
            self.incident = None
            self._deadline_mono = None
        elif state == "owner_alert":
            self.state = "owner_alert"
            self.incident = incident
            self._deadline_mono = now + self.effective("response_timeout_sec")
        else:
            self.state = "escalated"
            self.incident = incident
            self._deadline_mono = None
        logger.warning("Securitate: stare restaurată după restart (%s -> %s).", state, self.state)

    # ------------------------------------------------------------------ coduri

    async def load(self) -> None:
        raw = await self.hub.store.kv_get(DURESS_KV_KEY)
        if isinstance(raw, dict) and {"salt", "hash", "iterations"} <= set(raw):
            self.duress_record = raw

    @staticmethod
    def _hash(code: str, salt: str, iterations: int) -> str:
        return hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), bytes.fromhex(salt), iterations).hex()

    def _duress_matches(self, code: str) -> bool:
        r = self.duress_record
        if r is None:
            return False
        candidate = self._hash(code, str(r["salt"]), int(r["iterations"]))
        return hmac.compare_digest(candidate, str(r["hash"]))

    async def set_duress_code(self, code: str | None) -> None:
        """Setează sau șterge (None) codul sub constrângere. Nu poate fi identic cu codul de admin."""
        if code is None:
            self.duress_record = None
            await self.hub.store.kv_set(DURESS_KV_KEY, None)
            return
        access = self.hub.access
        if access is not None and access._code_matches(code):
            raise SecurityError("Codul sub constrângere trebuie să difere de codul de administrator.")
        salt = secrets.token_hex(16)
        record = {
            "salt": salt,
            "hash": self._hash(code, salt, DURESS_ITERATIONS),
            "iterations": DURESS_ITERATIONS,
            "set_at": utc_now_iso(),
        }
        await self.hub.store.kv_set(DURESS_KV_KEY, record)
        self.duress_record = record

    def check_code(self, code: str | None, now_mono: float | None = None) -> CodeResult:
        """Verifică un cod introdus pentru „e ok" / dezarmare. Folosește limitarea comună de încercări
        (5 greșeli -> 60s blocare). Cât timp nu există cod de administrator, nu se cere niciun cod,
        ca o instalare proaspătă să nu poată rămâne blocată în starea armat."""
        now = time.monotonic() if now_mono is None else now_mono
        access = self.hub.access
        if access is None or not access.code_configured:
            return "ok"
        locked_until = access.pin_locked_until_mono
        if locked_until is not None and now < locked_until:
            return "locked"
        if not code:
            return "bad"
        if self._duress_matches(code):
            return "duress"
        result = access.verify_code(code, now)
        return "ok" if result == "ok" else ("locked" if result == "locked" else "bad")

    async def _note_code_use(self, result: CodeResult, action: str, by: str) -> None:
        if result == "duress":
            # Nimic vizibil pe panou: doar fișierul de stare și jurnalul serviciului. Canalul către
            # pază (dispecerat) citește `silent_alarm` și trimite codul de eveniment „constrângere".
            self.silent_alarm = {"at": utc_now_iso(), "action": action, "by": by}
            await self.hub.monitoring.report(1, dc09.CID_DURESS, silent=True)
            logger.warning("Securitate: cod sub constrângere folosit (%s).", action)
        elif self.silent_alarm is not None:
            # Primul cod normal de după: acum se poate scrie în jurnalul vizibil ce s-a întâmplat
            previous = self.silent_alarm
            self.silent_alarm = None
            await self._event(
                "security_duress_used",
                "critical",
                f"Codul sub constrângere a fost folosit la {previous.get('at')} ({previous.get('action')}).",
                previous,
            )

    # ------------------------------------------------------------------ carduri

    async def on_card(
        self, uid: str, label: str, authorized: bool, now_mono: float | None = None
    ) -> None:
        """Apropierea unui card de cititor. Dezarmat: a doua apropiere a aceluiași card armează.
        În timpul ieșirii: anulează armarea. Armat: pornește timpul de intrare și deschide fereastra
        în care panoul acceptă codul de dezarmare."""
        now = time.monotonic() if now_mono is None else now_mono
        if not authorized:
            return

        if self.state == "disarmed":
            previous = self._last_tap
            self._last_tap = (uid, now)
            if previous is not None and previous[0] == uid:
                gap = now - previous[1]
                if ARM_TAP_MIN_GAP_SEC <= gap <= self.effective("arm_double_tap_sec"):
                    self._last_tap = None
                    try:
                        await self.arm(by=label, now_mono=now)
                    except SecurityError as exc:
                        logger.warning("Armare cu cardul refuzată: %s", exc)
            return

        if self.state == "exit_delay":
            # Te-ai răzgândit înainte să pleci: cardul anulează armarea, fără cod
            if self._last_tap is None or (now - self._last_tap[1]) >= ARM_TAP_MIN_GAP_SEC:
                await self.disarm(by=label, now_mono=now)
            return

        self._card_ok_until_mono = now + self.effective("card_window_sec")
        self._card_label = label
        if self.state in ("armed", "suspect"):
            if self.incident is None:
                self.incident = self._new_incident("card")
                self._request_clip()
            elif "card" not in self.incident["sources"]:
                self.incident["sources"].append("card")
            await self._event(
                "security_card", "info", f"Card apropiat cu sistemul armat: {label}. Se așteaptă codul."
            )
            await self._start_entry_delay(now)
        else:
            await self.hub.broadcast_state()

    # -------------------------------------------------------------- utilitare

    @staticmethod
    def _new_incident(source: str | None = None) -> dict[str, Any]:
        return {
            "id": uuid.uuid4().hex[:12],
            "started_at": utc_now_iso(),
            "sources": [source] if source else [],
            "confirmed": False,
            "reason": None,
        }

    def _request_clip(self) -> None:
        """La deschiderea unui incident: camera salvează ce a văzut chiar înainte și imediat după."""
        if self.incident is not None:
            self.hub._spawn_bg_task(self._attach_clip(self.incident["id"]))

    async def _attach_clip(self, incident_id: str) -> None:
        info = await self.hub._request_clip()
        if info is None or self.incident is None or self.incident.get("id") != incident_id:
            return
        # Fișierul apare abia după ce camera a strâns și secundele de după declanșare
        ready_at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=info["ready_in_sec"] + 2.0)
        self.incident["clip"] = {
            "name": info["name"],
            "ready_at": ready_at.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        await self._commit()

    async def on_dispatch_ack(self, item: dict[str, Any]) -> None:
        """Dispeceratul a confirmat primirea unui eveniment. Alarma silențioasă nu lasă nicio urmă vizibilă."""
        if item.get("silent") or item.get("qualifier") != 1:
            return
        if item.get("code") not in (dc09.CID_BURGLARY, dc09.CID_TAMPER):
            return
        if self.incident is not None and self.incident.get("id") == item.get("incident_id"):
            self.incident["dispatch"] = {"status": "acked", "code": item["code"], "at": utc_now_iso()}
        await self._event(
            "security_dispatch_ack",
            "info",
            "Dispeceratul a confirmat primirea alertei.",
            {"incident_id": item.get("incident_id"), "code": item.get("code"), "attempts": item.get("attempts")},
        )
        await self._commit()

    async def _start_entry_delay(self, now_mono: float) -> None:
        delay = self.effective("entry_delay_sec")
        if delay <= 0:
            await self._raise_owner_alert(now_mono)
            return
        self.state = "entry_delay"
        self._deadline_mono = now_mono + delay
        await self._commit()

    async def _event(
        self,
        rule: str,
        severity: Literal["info", "warning", "critical"],
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        await self.hub.store.insert_event(
            rule=rule, severity=severity, message=message, acknowledged=True, details=details
        )

    async def _commit(self) -> None:
        await self.hub.save_runtime_state()
        await self.hub.broadcast_state()

    async def _clear_hub_alarm(self) -> None:
        """Stinge pe panou alarma pornită de securitate, fără să atingă alte alarme (ex. gaz)."""
        hub = self.hub
        if not (hub.active_rules & SECURITY_ALARM_RULES):
            return
        hub.active_rules -= SECURITY_ALARM_RULES
        if not hub.active_rules:
            hub.alarm_active = False
            hub.alarm_level = "ok"
            hub.alarm_acknowledged = True
            hub._alarm_started_mono = None
            await hub.store.acknowledge_all_events()

    def _node_down(self, now_mono: float) -> bool:
        hub = self.hub
        if hub.node_ever_seen:
            return hub.node_status == "offline"
        # După un restart cu sistemul armat: nodul trebuie să reapară într-un timp rezonabil
        if self._restored_from is not None:
            return (now_mono - self._boot_mono) > 2.0 * hub.current_watchdog_timeout()
        return False

    # -------------------------------------------------------------- tranziții

    async def arm(self, by: str = "panou", now_mono: float | None = None) -> dict[str, Any]:
        now = time.monotonic() if now_mono is None else now_mono
        if self.state != "disarmed":
            raise SecurityError("Sistemul este deja armat.")
        if not self.hub.node_ever_seen or self.hub.node_status == "offline":
            raise SecurityError("Senzorii nu răspund; sistemul nu poate fi armat.")

        delay = self.effective("exit_delay_sec")
        self.armed_at = utc_now_iso()
        self.armed_by = by
        self.incident = None
        self._cooldown_until_mono = 0.0
        self._restored_from = None
        self._card_ok_until_mono = 0.0
        # Reține momentul armării: o retransmisie a aceleiași apropieri nu trebuie s-o anuleze
        self._last_tap = ("", now)
        if delay > 0:
            self.state = "exit_delay"
            self._deadline_mono = now + delay
            await self._event(
                "security_arming", "info", f"Armare pornită de {by}: {int(delay)}s pentru ieșire."
            )
        else:
            self.state = "armed"
            self._deadline_mono = None
            await self._event("security_armed", "info", f"Sistem armat de {by}.")
            await self.hub.monitoring.report(3, dc09.CID_OPEN_CLOSE)
        await self._commit()
        return self.snapshot(now)

    async def disarm(self, by: str = "panou", now_mono: float | None = None) -> dict[str, Any]:
        now = time.monotonic() if now_mono is None else now_mono
        if self.state == "disarmed":
            return self.snapshot(now)
        previous = self.state
        if previous == "escalated" and (self.incident or {}).get("dispatch", {}).get("status") in ("pending", "acked"):
            await self.hub.monitoring.report(1, dc09.CID_CANCEL)
        if previous != "exit_delay":
            await self.hub.monitoring.report(1, dc09.CID_OPEN_CLOSE)
        self.state = "disarmed"
        self.incident = None
        self.armed_at = None
        self.armed_by = None
        self._deadline_mono = None
        self._cooldown_until_mono = 0.0
        self._restored_from = None
        self._card_ok_until_mono = 0.0
        self._last_tap = None
        # Cât a fost armat nu s-a numărat activitatea; regula de inactivitate pornește de acum
        self.hub.last_activity_mono = now
        await self._clear_hub_alarm()
        await self._event(
            "security_disarmed", "info", f"Sistem dezarmat de {by}.", {"from_state": previous}
        )
        await self._commit()
        return self.snapshot(now)

    def note_vision_report(self, now_mono: float) -> None:
        """Orice raport de la vision.py (cu sau fără mișcare) arată că aparatul foto funcționează."""
        self._last_vision_report_mono = now_mono

    async def on_motion(
        self,
        source: MotionSource,
        now_mono: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        now = time.monotonic() if now_mono is None else now_mono
        if self.state == "armed":
            if now < self._cooldown_until_mono:
                return
            self.incident = self._new_incident(source)
            self._request_clip()
            self.state = "suspect"
            self._deadline_mono = now + self.effective("confirm_window_sec")
            await self._event(
                "security_motion",
                "warning",
                f"Mișcare în casa armată ({source}); se așteaptă confirmarea.",
                {"incident_id": self.incident["id"], "source": source, **(details or {})},
            )
        elif self.state == "suspect" and self.incident is not None:
            if source not in self.incident["sources"]:
                self.incident["sources"].append(source)
        elif self.state in ("entry_delay", "owner_alert", "escalated") and self.incident is not None:
            # Incidentul e deja deschis: reținem doar că a văzut și cealaltă sursă
            if source not in self.incident["sources"]:
                self.incident["sources"].append(source)
                await self.hub.save_runtime_state()
            return
        else:
            return

        if self._is_confirmed(now):
            self.incident["confirmed"] = True
            await self._start_entry_delay(now)
        else:
            await self._commit()

    def _is_confirmed(self, now_mono: float) -> bool:
        if self.incident is None:
            return False
        if not self.settings["require_dual_confirmation"]:
            return True
        sources = set(self.incident["sources"])
        if {"pir", "vision"} <= sources:
            return True
        # Camera căzută nu are voie să lase casa fără alarmă: atunci PIR-ul singur e de ajuns
        return "pir" in sources and self._vision_is_stale(now_mono)

    async def _raise_owner_alert(self, now_mono: float) -> None:
        assert self.incident is not None
        timeout = self.effective("response_timeout_sec")
        self.state = "owner_alert"
        self._deadline_mono = now_mono + timeout
        self.incident["confirmed"] = True
        sources = ", ".join(self.incident["sources"]) or "card fără cod"
        await self.hub.trigger_alert(
            rule=RULE_INTRUSION,
            severity="critical",
            message=(
                f"Mișcare confirmată în casa armată ({sources}). "
                f"Fără răspuns în {int(timeout)}s, alerta pleacă la pază."
            ),
            latch_relay=False,
            now_mono=now_mono,
            request_snapshot=True,
            details={"incident_id": self.incident["id"], "sources": list(self.incident["sources"])},
        )
        await self._commit()

    async def resolve(self, by: str = "panou", now_mono: float | None = None) -> dict[str, Any]:
        """„E ok": închide incidentul, dar sistemul rămâne armat."""
        now = time.monotonic() if now_mono is None else now_mono
        if self.state not in ("suspect", "entry_delay", "owner_alert", "escalated"):
            raise SecurityError("Nu există niciun incident de închis.")
        was_escalated = self.state == "escalated"
        incident_id = self.incident["id"] if self.incident else None
        if was_escalated and (self.incident or {}).get("dispatch", {}).get("status") in ("pending", "acked"):
            # Dispeceratul află că alarma a fost anulată cu cod de proprietar
            await self.hub.monitoring.report(1, dc09.CID_CANCEL, incident_id=incident_id)
        self.state = "armed"
        self.incident = None
        self._deadline_mono = None
        self._cooldown_until_mono = now + self.effective("cooldown_sec")
        await self._clear_hub_alarm()
        await self._event(
            "security_resolved",
            "info",
            (
                f"Incident anulat de {by} după escaladare; sistemul rămâne armat."
                if was_escalated
                else f"Incident închis de {by} („e ok”); sistemul rămâne armat."
            ),
            {"incident_id": incident_id, "after_escalation": was_escalated},
        )
        await self._commit()
        return self.snapshot(now)

    async def escalate(
        self, reason: str, by: str = "sistem", now_mono: float | None = None
    ) -> dict[str, Any]:
        """Trimite alerta mai departe, la dispeceratul firmei de pază (dacă este configurat)."""
        now = time.monotonic() if now_mono is None else now_mono
        if not self.is_monitoring:
            raise SecurityError("Sistemul nu este armat.")
        if self.state == "escalated":
            return self.snapshot(now)
        if self.incident is None:
            self.incident = self._new_incident()
            self._request_clip()
        self.incident["reason"] = reason
        self.incident["escalated_at"] = utc_now_iso()
        self.state = "escalated"
        self._deadline_mono = None
        code = dc09.CID_TAMPER if reason == "tamper_node_offline" else dc09.CID_BURGLARY
        queued = await self.hub.monitoring.report(1, code, zone=1, incident_id=self.incident["id"])
        # „pending" până la confirmarea (ACK) dispeceratului; fără dispecerat nu pretindem că a plecat ceva
        self.incident["dispatch"] = {"status": "pending" if queued else "not_configured", "code": code}
        labels = {
            "no_response": "proprietarul nu a răspuns la timp",
            "owner_request": f"cerută de {by}",
            "tamper_node_offline": "senzorii au tăcut cu sistemul armat (posibil sabotaj)",
        }
        await self.hub.trigger_alert(
            rule=RULE_ESCALATED,
            severity="critical",
            message=(
                f"Alertă trimisă la pază: {labels.get(reason, reason)}."
                if queued
                else f"Escaladare ({labels.get(reason, reason)}), dar nu este configurat niciun dispecerat:"
                " alerta rămâne doar pe telefon."
            ),
            latch_relay=False,
            now_mono=now,
            request_snapshot=True,
            details={"incident_id": self.incident["id"], "reason": reason, "by": by},
        )
        await self._commit()
        return self.snapshot(now)

    async def tick(self, now_mono: float | None = None) -> None:
        """Rulat o dată pe secundă din bucla watchdog: expirări de timere și detecția sabotajului."""
        now = time.monotonic() if now_mono is None else now_mono

        if self._restored_from is not None and self.is_armed and not self._restore_logged:
            self._restore_logged = True
            await self._event(
                "security_restored",
                "warning",
                f"Hub repornit cu sistemul armat; starea a fost păstrată ({self.state}).",
                {"from_state": self._restored_from, "state": self.state},
            )

        if self.is_monitoring and self.state != "escalated" and self._node_down(now):
            await self.escalate("tamper_node_offline", now_mono=now)
            return

        if self._deadline_mono is None or now < self._deadline_mono:
            return

        if self.state == "exit_delay":
            self.state = "armed"
            self._deadline_mono = None
            await self._event("security_armed", "info", f"Sistem armat de {self.armed_by or 'panou'}.")
            await self.hub.monitoring.report(3, dc09.CID_OPEN_CLOSE)
            await self._commit()
        elif self.state == "suspect":
            sources = ", ".join(self.incident["sources"]) if self.incident else "?"
            incident_id = self.incident["id"] if self.incident else None
            self.state = "armed"
            self.incident = None
            self._deadline_mono = None
            await self._event(
                "security_unconfirmed",
                "info",
                f"Mișcare neconfirmată de a doua sursă (doar {sources}); fără alertă.",
                {"incident_id": incident_id},
            )
            await self._commit()
        elif self.state == "entry_delay":
            # Nimeni nu a introdus codul la timp: nu e proprietarul
            await self._raise_owner_alert(now)
        elif self.state == "owner_alert":
            await self.escalate("no_response", now_mono=now)

    # ------------------------------------------------------ operații cu cod

    async def resolve_with_code(
        self, code: str | None, by: str = "panou", now_mono: float | None = None
    ) -> CodeResult:
        """„E ok" protejat de cod. Cu codul sub constrângere totul arată la fel, dar rămâne o
        alarmă silențioasă."""
        if self.state not in ("suspect", "entry_delay", "owner_alert", "escalated"):
            raise SecurityError("Nu există niciun incident de închis.")
        result = self.check_code(code, now_mono)
        if result in ("ok", "duress"):
            await self._note_code_use(result, "resolve", by)
            await self.resolve(by=by, now_mono=now_mono)
        return result

    async def disarm_with_code(
        self,
        code: str | None,
        by: str = "panou",
        *,
        trusted_device: bool = False,
        now_mono: float | None = None,
    ) -> CodeResult | Literal["card_required"]:
        """Dezarmare: cod + card apropiat recent. Un telefon asociat ține loc de card.
        În timpul de ieșire nu se cere nimic (armarea abia a fost pornită de cineva din casă)."""
        now = time.monotonic() if now_mono is None else now_mono
        if self.state in ("disarmed", "exit_delay"):
            await self.disarm(by=by, now_mono=now)
            return "ok"
        if (
            self.settings["card_required_for_disarm"]
            and not trusted_device
            and not self.card_presented(now)
        ):
            return "card_required"
        result = self.check_code(code, now)
        if result in ("ok", "duress"):
            await self._note_code_use(result, "disarm", by)
            await self.disarm(by=self._card_label or by, now_mono=now)
        return result
