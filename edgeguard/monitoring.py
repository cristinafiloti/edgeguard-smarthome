"""Legătura cu dispeceratul firmei de pază (SIA DC-09 peste TCP).

- evenimentele (efracție, sabotaj, constrângere, armare/dezarmare) stau într-o coadă păstrată în
  baza de date și sunt retrimise până când dispeceratul le confirmă cu ACK;
- când nu e nimic de trimis, pleacă periodic un semnal de supraveghere (mesaj NULL): dacă dispeceratul
  nu mai primește nimic, știe că legătura a căzut sau că sistemul a fost oprit;
- dacă dispeceratul nu răspunde, panoul arată asta — alerta NU este considerată trimisă.

Configurare prin mediu: EDGE_DC09_HOST, EDGE_DC09_PORT, EDGE_DC09_ACCOUNT, EDGE_DC09_KEY (hex, opțional),
EDGE_DC09_SUPERVISION_SEC. Fără EDGE_DC09_HOST legătura este oprită.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import TYPE_CHECKING, Any

from edgeguard import dc09
from edgeguard.config import logger, utc_now_iso

if TYPE_CHECKING:
    from edgeguard.rules import EdgeGuardHub

QUEUE_KEY = "dc09_queue"
MAX_QUEUE = 50
RETRY_BACKOFF_SEC = (5.0, 10.0, 20.0, 40.0, 60.0)
FAILURES_BEFORE_DOWN = 2


class MonitoringLink:
    def __init__(self, hub: "EdgeGuardHub") -> None:
        self.hub = hub
        self.host = os.environ.get("EDGE_DC09_HOST", "").strip()
        self.port = int(os.environ.get("EDGE_DC09_PORT", "5090") or "5090")
        self.account = (os.environ.get("EDGE_DC09_ACCOUNT", "1234").strip() or "1234").upper()
        self.supervision_sec = max(10.0, float(os.environ.get("EDGE_DC09_SUPERVISION_SEC", "90") or "90"))
        self.timeout_sec = 5.0
        self.config_error: str | None = None
        try:
            self.key = dc09.parse_key(os.environ.get("EDGE_DC09_KEY"))
            dc09.build_frame("NULL", 0, self.account)
        except dc09.Dc09Error as exc:
            self.key = None
            self.config_error = str(exc)
            logger.error("Dispecerat: configurare greșită (%s); legătura rămâne oprită.", exc)

        self.queue: list[dict[str, Any]] = []
        self.link: str = "unknown"  # unknown | ok | down
        self.last_ack_at: str | None = None
        self.last_error: str | None = None
        self._seq = 0
        self._next_id = 1
        self._failures = 0
        self._retry_at_mono = 0.0
        self._last_contact_mono: float | None = None
        self._wake = asyncio.Event()
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.host) and self.config_error is None

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "link": self.link if self.enabled else "off",
            "encrypted": self.key is not None,
            "account": self.account if self.enabled else None,
            "pending": len(self.queue),
            "last_ack_at": self.last_ack_at,
            "last_error": self.last_error if self.link == "down" else None,
            "config_error": self.config_error,
        }

    async def load(self) -> None:
        saved = await self.hub.store.kv_get(QUEUE_KEY)
        if isinstance(saved, list):
            self.queue = [item for item in saved if isinstance(item, dict) and "code" in item][:MAX_QUEUE]
            self._next_id = max((int(item.get("id", 0)) for item in self.queue), default=0) + 1

    async def _persist(self) -> None:
        await self.hub.store.kv_set(QUEUE_KEY, self.queue)

    async def report(
        self,
        qualifier: int,
        code: int,
        zone: int = 0,
        *,
        incident_id: str | None = None,
        silent: bool = False,
    ) -> bool:
        """Pune un eveniment în coadă. Întoarce False dacă nu există dispecerat configurat."""
        if not self.enabled:
            return False
        item = {
            "id": self._next_id,
            "qualifier": qualifier,
            "code": code,
            "zone": zone,
            "incident_id": incident_id,
            "silent": silent,
            "created_at": utc_now_iso(),
            "attempts": 0,
        }
        self._next_id += 1
        self.queue.append(item)
        del self.queue[:-MAX_QUEUE]
        await self._persist()
        self._retry_at_mono = 0.0
        self._wake.set()
        return True

    def _next_seq(self) -> int:
        self._seq = self._seq % 9999 + 1
        return self._seq

    async def _exchange(self, token: str, data: str) -> None:
        """Trimite un cadru și așteaptă ACK-ul lui. Ridică o excepție pentru orice altceva."""
        seq = self._next_seq()
        frame = dc09.build_frame(token, seq, self.account, data, key=self.key)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(self.host, self.port), self.timeout_sec)
        try:
            writer.write(frame)
            await writer.drain()
            raw = await asyncio.wait_for(reader.readuntil(b"\r"), self.timeout_sec)
        finally:
            writer.close()
        reply = dc09.parse_frame(raw, self.key)
        if reply.token == "NAK":
            raise dc09.Dc09Error("dispeceratul a refuzat mesajul (ceasul nu este sincronizat)")
        if reply.token != "ACK" or reply.seq != seq or reply.account != self.account:
            raise dc09.Dc09Error(f"răspuns neașteptat: {reply.token}")

    async def _link_ok(self, now_mono: float) -> None:
        self._failures = 0
        self._last_contact_mono = now_mono
        self.last_ack_at = utc_now_iso()
        self.last_error = None
        was_down = self.link == "down"
        self.link = "ok"
        if was_down:
            await self.hub.store.insert_event(
                rule="monitoring_link_restored", severity="info", message="Legătura cu dispeceratul a revenit."
            )

    async def _link_failed(self, now_mono: float, error: str) -> None:
        self._failures += 1
        self.last_error = error
        self._retry_at_mono = now_mono + RETRY_BACKOFF_SEC[min(self._failures, len(RETRY_BACKOFF_SEC)) - 1]
        logger.warning("Dispecerat: %s (încercarea %d).", error, self._failures)
        if self._failures >= FAILURES_BEFORE_DOWN and self.link != "down":
            self.link = "down"
            alarm_waiting = any(not item.get("silent") and item["code"] != dc09.CID_OPEN_CLOSE for item in self.queue)
            await self.hub.store.insert_event(
                rule="monitoring_link_down",
                severity="critical" if alarm_waiting else "warning",
                message=(
                    "Dispeceratul nu răspunde: alerta NU a ajuns la pază. Se reîncearcă."
                    if alarm_waiting
                    else "Dispeceratul nu răspunde la semnalul de supraveghere. Se reîncearcă."
                ),
                details={"error": error},
            )

    async def process_once(self, now_mono: float | None = None) -> None:
        """Trimite ce e în coadă (în ordine); dacă nu e nimic și a trecut intervalul, trimite supravegherea."""
        if not self.enabled:
            return
        now = time.monotonic() if now_mono is None else now_mono
        async with self._lock:
            if now < self._retry_at_mono:
                return
            changed = False
            try:
                while self.queue:
                    item = self.queue[0]
                    item["attempts"] = int(item.get("attempts", 0)) + 1
                    await self._exchange(
                        "ADM-CID", dc09.contact_id(self.account, item["qualifier"], item["code"], 1, item["zone"])
                    )
                    self.queue.pop(0)
                    changed = True
                    await self._link_ok(now)
                    await self.hub.security.on_dispatch_ack(item)
                if not changed and (
                    self._last_contact_mono is None or now - self._last_contact_mono >= self.supervision_sec
                ):
                    await self._exchange("NULL", "")
                    await self._link_ok(now)
                    changed = True
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, dc09.Dc09Error) as exc:
                await self._link_failed(now, str(exc) or type(exc).__name__)
                changed = True
            if changed:
                await self._persist()
                await self.hub.broadcast_state()

    async def loop(self, stop_event: asyncio.Event) -> None:
        if not self.enabled:
            return
        logger.info(
            "Dispecerat DC-09: %s:%d, cont %s, %s, supraveghere la %ds.",
            self.host, self.port, self.account, "criptat" if self.key else "NECRIPTAT", int(self.supervision_sec),
        )
        while not stop_event.is_set():
            try:
                await self.process_once()
            except Exception:
                logger.exception("Dispecerat: eroare neașteptată în bucla de trimitere.")
            self._wake.clear()
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
