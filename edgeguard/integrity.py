"""Integritate și confidențialitate pentru datele casei.

Trei mecanisme, toate cu chei derivate din `EDGE_API_KEY` (câte o cheie separată pentru fiecare scop):

1. Telemetrie semnată: fiecare mesaj de la senzori / cameră poartă un HMAC-SHA256 peste conținut,
   plus un contor care doar crește în cadrul unei sesiuni deschise de hub. Un mesaj modificat pe drum
   sau unul vechi, retrimis („replay"), este respins.
2. Jurnal de evenimente înlănțuit: fiecare eveniment conține SHA-256 peste el însuși și peste
   amprenta evenimentului anterior. Orice modificare sau ștergere din mijloc rupe lanțul.
3. Clipuri criptate: AES-256-GCM, cu numele fișierului legat de conținut.

Modulul folosește doar biblioteca standard (în afară de criptarea clipurilor), ca să poată fi importat
și de `serial_bridge.py`, `vision.py` și `sim_node.py`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import urllib.error
import urllib.request
from typing import Any, Mapping
from urllib.parse import urlsplit

SESSION_PATH = "/api/telemetry/session"
HEADER_SENDER = "X-EG-Sender"
HEADER_SESSION = "X-EG-Session"
HEADER_COUNTER = "X-EG-Counter"
HEADER_SIGNATURE = "X-EG-Signature"
SENDER_PATTERN = re.compile(r"^[a-z0-9_-]{1,24}$")
MAX_SENDERS = 8
GENESIS_HASH = "0" * 64
CLIP_MAGIC = b"EGC1"


def derive_key(secret: str, purpose: str) -> bytes:
    """Cheie de 32 de octeți pentru un scop anume, derivată din secretul comun (HMAC-SHA256)."""
    return hmac.new(secret.encode("utf-8"), f"edgeguard/{purpose}/v1".encode(), hashlib.sha256).digest()


# ----------------------------------------------------------------------------
# 1. Telemetrie semnată
# ----------------------------------------------------------------------------


def sign_message(key: bytes, sender: str, session: str, counter: int, path: str, body: bytes) -> str:
    prefix = f"v1\n{sender}\n{session}\n{counter}\n{path}\n".encode("utf-8")
    return hmac.new(key, prefix + body, hashlib.sha256).hexdigest()


class SignatureError(Exception):
    """Mesaj respins. `status` 401 = semnătură/sesiune greșită, 409 = mesaj vechi retrimis."""

    def __init__(self, status: int, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.reason = reason
        self.detail = detail


class TelemetryAuth:
    """Partea de hub: deschide sesiuni și verifică semnătura și contorul fiecărui mesaj.

    Sesiunile stau doar în memorie și sunt alese de hub, deci după o repornire nimic din ce s-a
    trimis înainte nu mai poate fi acceptat: expeditorul trebuie să ceară o sesiune nouă."""

    def __init__(self, secret: str, required: bool = True) -> None:
        self.required = required
        self._key = derive_key(secret, "telemetry") if secret else b""
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.accepted = 0
        self.rejected = 0

    def open_session(self, sender: str) -> str:
        if not SENDER_PATTERN.fullmatch(sender or ""):
            raise SignatureError(422, "sender", "Nume de expeditor invalid.")
        with self._lock:
            if sender not in self._sessions and len(self._sessions) >= MAX_SENDERS:
                raise SignatureError(429, "senders", "Prea mulți expeditori.")
            session = secrets.token_hex(8)
            self._sessions[sender] = {"id": session, "last": 0}
            return session

    def verify(
        self, headers: Mapping[str, str], path: str, body: bytes, required: bool | None = None
    ) -> str | None:
        """Întoarce expeditorul verificat (None = mesaj nesemnat, acceptat doar când nu e obligatoriu)."""
        signature = headers.get(HEADER_SIGNATURE)
        if not signature:
            if self.required if required is None else required:
                self.rejected += 1
                raise SignatureError(401, "unsigned", "Mesaj nesemnat: lipsește X-EG-Signature.")
            return None
        sender = headers.get(HEADER_SENDER, "")
        session = headers.get(HEADER_SESSION, "")
        counter_raw = headers.get(HEADER_COUNTER, "")
        try:
            if not self._key or not counter_raw.isdigit() or len(counter_raw) > 15:
                raise SignatureError(401, "signature", "Semnătură invalidă.")
            counter = int(counter_raw)
            expected = sign_message(self._key, sender, session, counter, path, body)
            if not hmac.compare_digest(expected, signature.strip().lower()):
                raise SignatureError(401, "signature", "Semnătură invalidă.")
            with self._lock:
                current = self._sessions.get(sender)
                if current is None or not hmac.compare_digest(current["id"], session):
                    raise SignatureError(401, "session", "Sesiune necunoscută; cere una nouă.")
                if counter <= current["last"]:
                    raise SignatureError(409, "replay", "Mesaj vechi retrimis (contor deja folosit).")
                current["last"] = counter
        except SignatureError:
            self.rejected += 1
            raise
        self.accepted += 1
        return sender

    def stats(self) -> dict[str, Any]:
        return {"required": self.required, "accepted": self.accepted, "rejected": self.rejected,
                "senders": sorted(self._sessions)}


class TelemetrySigner:
    """Partea de expeditor: cere o sesiune de la hub și semnează fiecare mesaj cu un contor crescător."""

    def __init__(self, endpoint_url: str, api_key: str, sender: str, timeout_sec: float = 2.0) -> None:
        parts = urlsplit(endpoint_url)
        self._session_url = f"{parts.scheme}://{parts.netloc}{SESSION_PATH}"
        self._path = parts.path or "/"
        self._api_key = api_key
        self._key = derive_key(api_key, "telemetry") if api_key else b""
        self.sender = sender
        self._timeout = timeout_sec
        self._session: str | None = None
        self._counter = 0
        self._lock = threading.Lock()

    def reset(self) -> None:
        """După un 401: sesiunea nu mai e valabilă (hub repornit); următorul mesaj cere alta."""
        with self._lock:
            self._session = None

    def _open_session(self) -> str:
        request = urllib.request.Request(
            self._session_url,
            data=json.dumps({"sender": self.sender}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": self._api_key},
        )
        with urllib.request.urlopen(request, timeout=self._timeout) as response:
            session = json.loads(response.read().decode("utf-8")).get("session")
        if not isinstance(session, str) or not session:
            raise ValueError("hub-ul nu a întors o sesiune")
        return session

    def headers(self, body: bytes) -> dict[str, str]:
        """Antetele de semnătură pentru `body`. Fără cheie sau fără hub întoarce {} (mesajul pleacă nesemnat
        și hub-ul îl respinge dacă semnătura e obligatorie)."""
        if not self._key:
            return {}
        with self._lock:
            if self._session is None:
                try:
                    self._session = self._open_session()
                    self._counter = 0
                except (OSError, ValueError, urllib.error.URLError):
                    return {}
            self._counter += 1
            session, counter = self._session, self._counter
        return {
            HEADER_SENDER: self.sender,
            HEADER_SESSION: session,
            HEADER_COUNTER: str(counter),
            HEADER_SIGNATURE: sign_message(self._key, self.sender, session, counter, self._path, body),
        }


# ----------------------------------------------------------------------------
# 2. Jurnal de evenimente înlănțuit
# ----------------------------------------------------------------------------


def event_hash(
    prev_hash: str, event_id: int, timestamp: str, rule: str, severity: str, message: str, details_json: str | None
) -> str:
    """Amprenta unui eveniment. Câmpul „confirmat" nu intră: se schimbă legitim după scriere."""
    record = json.dumps(
        [prev_hash, int(event_id), timestamp, rule, severity, message, details_json or ""],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(record.encode("utf-8")).hexdigest()


# ----------------------------------------------------------------------------
# 3. Clipuri criptate
# ----------------------------------------------------------------------------


def clip_key(secret: str | None = None) -> bytes | None:
    """Cheia AES-256 a clipurilor: `EDGE_CLIP_KEY` (64 de cifre hex) sau derivată din `EDGE_API_KEY`."""
    explicit = os.environ.get("EDGE_CLIP_KEY", "").strip()
    if explicit:
        try:
            raw = bytes.fromhex(explicit)
        except ValueError:
            raw = b""
        if len(raw) == 32:
            return raw
    secret = os.environ.get("EDGE_API_KEY", "").strip() if secret is None else secret
    return derive_key(secret, "clips") if secret else None


def encrypt_clip(key: bytes, name: str, plaintext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    return CLIP_MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, name.encode("utf-8"))


def decrypt_clip(key: bytes, name: str, blob: bytes) -> bytes:
    """Ridică ValueError dacă fișierul a fost modificat, redenumit sau e criptat cu altă cheie."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(blob) < len(CLIP_MAGIC) + 12 + 16 or not blob.startswith(CLIP_MAGIC):
        raise ValueError("format de clip necunoscut")
    nonce, ciphertext = blob[4:16], blob[16:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, name.encode("utf-8"))
    except InvalidTag as exc:
        raise ValueError("clip modificat sau cheie greșită") from exc
