"""Notificări pe telefon prin Web Push, fără niciun serviciu terț al nostru.

Hub-ul trimite mesajul direct serviciului de push al browserului (Google, Apple, Mozilla), care îl
livrează telefonului oriunde s-ar afla, chiar cu aplicația închisă și VPN-ul oprit.

- RFC 8291 (Message Encryption for Web Push): conținutul e criptat cap la cap pentru telefon
  (ECDH P-256 + HKDF-SHA256 + AES-128-GCM, codare `aes128gcm` din RFC 8188). Serviciul de push
  transportă mesajul, dar nu îl poate citi.
- RFC 8292 (VAPID): hub-ul se identifică față de serviciul de push cu un JWT semnat ES256; cheia
  privată e generată local la prima pornire și nu părăsește Pi-ul.

Modulul este canalul de livrare al cozii `alert_outbox` (`hub.outbox_sender`): reîncercările,
prioritățile și așteptarea internetului vin de acolo.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import struct
import time
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from edgeguard.config import logger, utc_now_iso

if TYPE_CHECKING:
    from edgeguard.rules import EdgeGuardHub

VAPID_KV_KEY = "push_vapid_key"
RECORD_SIZE = 4096
# Abonamentul vine de la telefon; acceptăm doar serviciile de push ale browserelor, prin HTTPS,
# ca hub-ul să nu poată fi pus să facă cereri către adrese alese de altcineva.
ALLOWED_PUSH_HOSTS: tuple[str, ...] = (
    "fcm.googleapis.com",
    ".push.apple.com",
    ".push.services.mozilla.com",
    ".notify.windows.com",
)
VAPID_TTL_SEC = 12 * 3600
PUSH_TTL_SEC = 600  # o alertă livrată după 10 minute nu mai ajută pe nimeni

SendResult = tuple[Literal["sent", "pending", "failed"], str | None]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def is_allowed_endpoint(endpoint: str) -> bool:
    try:
        parts = urlsplit(endpoint)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or parts.username or parts.password:
        return False
    if parts.port not in (None, 443):
        return False
    return any(host == h or (h.startswith(".") and host.endswith(h)) for h in ALLOWED_PUSH_HOSTS)


def _hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def _raw_public(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def encrypt_payload(
    plaintext: bytes,
    p256dh: bytes,
    auth: bytes,
    *,
    salt: bytes | None = None,
    sender_key: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    """Criptează un mesaj pentru un abonament (RFC 8291, un singur record `aes128gcm`).

    `p256dh` este cheia publică a telefonului (65 de octeți, punct necomprimat), `auth` secretul lui
    de autentificare (16 octeți). `salt` și `sender_key` se pot fixa doar pentru teste."""
    if len(p256dh) != 65 or p256dh[0] != 0x04 or len(auth) != 16:
        raise ValueError("Chei de abonament invalide.")
    if len(plaintext) > RECORD_SIZE - 17 - 86:
        raise ValueError("Mesaj prea lung pentru o notificare.")

    salt = os.urandom(16) if salt is None else salt
    sender_key = ec.generate_private_key(ec.SECP256R1()) if sender_key is None else sender_key
    ua_public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), p256dh)
    as_public = _raw_public(sender_key.public_key())

    ecdh_secret = sender_key.exchange(ec.ECDH(), ua_public)
    ikm = _hkdf(auth, ecdh_secret, b"WebPush: info\x00" + p256dh + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)

    # 0x02 = delimitatorul ultimului record, fără umplutură
    ciphertext = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    header = salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public
    return header + ciphertext


class PushService:
    def __init__(self, hub: "EdgeGuardHub") -> None:
        self.hub = hub
        self._private_key: ec.EllipticCurvePrivateKey | None = None
        self.public_key_b64: str = ""
        self.contact: str = os.environ.get("EDGE_PUSH_CONTACT", "").strip() or "mailto:edgeguard@example.com"
        try:
            self.min_priority = int(os.environ.get("EDGE_PUSH_MIN_PRIORITY", "3").strip() or 3)
        except ValueError:
            self.min_priority = 3
        # Alertele mai vechi de atât nu se mai trimit (implicit 15 minute)
        try:
            self.max_age_sec = float(os.environ.get("EDGE_PUSH_MAX_AGE_SEC", "900").strip() or 900)
        except ValueError:
            self.max_age_sec = 900.0
        self.subscription_count = 0

    # ------------------------------------------------------------------ chei

    async def load(self) -> None:
        """Încarcă perechea de chei VAPID sau o generează la prima pornire; leagă canalul de coadă."""
        raw = await self.hub.store.kv_get(VAPID_KV_KEY)
        key: ec.EllipticCurvePrivateKey | None = None
        if isinstance(raw, dict) and isinstance(raw.get("private_pem"), str):
            try:
                loaded = serialization.load_pem_private_key(raw["private_pem"].encode("ascii"), password=None)
                if isinstance(loaded, ec.EllipticCurvePrivateKey):
                    key = loaded
            except ValueError:
                logger.warning("Cheia VAPID salvată nu poate fi citită; generez una nouă.")
        if key is None:
            key = ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode("ascii")
            await self.hub.store.kv_set(VAPID_KV_KEY, {"private_pem": pem, "created_at": utc_now_iso()})
            # O cheie nouă invalidează abonamentele făcute cu cea veche
            await self.hub.store.clear_push_subscriptions()
        self._private_key = key
        self.public_key_b64 = b64url(_raw_public(key.public_key()))
        await self.refresh_channel()

    async def refresh_channel(self) -> None:
        """Coada de alerte are canal doar cât există cel puțin un telefon abonat."""
        self.subscription_count = await self.hub.store.count_push_subscriptions()
        self.hub.outbox_sender = self.send_outbox_row if self.subscription_count else None

    def vapid_authorization(self, endpoint: str, now: float | None = None) -> str:
        if self._private_key is None:
            raise RuntimeError("Cheia VAPID nu este încărcată.")
        parts = urlsplit(endpoint)
        claims = {
            "aud": f"{parts.scheme}://{parts.netloc}",
            "exp": int((time.time() if now is None else now) + VAPID_TTL_SEC),
            "sub": self.contact,
        }
        signing_input = (
            b64url(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
            + "."
            + b64url(json.dumps(claims, separators=(",", ":")).encode())
        )
        der = self._private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return f"vapid t={signing_input}.{b64url(signature)}, k={self.public_key_b64}"

    # ------------------------------------------------------------- abonamente

    async def subscribe(self, device_id: int, endpoint: str, p256dh: str, auth: str) -> None:
        if not is_allowed_endpoint(endpoint):
            raise ValueError("Serviciu de notificări necunoscut.")
        try:
            key_ok = len(b64url_decode(p256dh)) == 65 and len(b64url_decode(auth)) == 16
        except ValueError:
            key_ok = False
        if not key_ok:
            raise ValueError("Chei de abonament invalide.")
        await self.hub.store.upsert_push_subscription(device_id, endpoint, p256dh, auth)
        await self.refresh_channel()

    async def unsubscribe(self, device_id: int, endpoint: str | None = None) -> int:
        removed = await self.hub.store.delete_push_subscriptions(device_id=device_id, endpoint=endpoint)
        await self.refresh_channel()
        return removed

    # ----------------------------------------------------------------- trimitere

    async def send_one(
        self, client: httpx.AsyncClient, sub: dict[str, Any], payload: dict[str, Any], urgency: str = "high"
    ) -> SendResult | Literal["gone"]:
        endpoint = str(sub["endpoint"])
        if not is_allowed_endpoint(endpoint):
            return "gone"
        body = encrypt_payload(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
            b64url_decode(str(sub["p256dh"])),
            b64url_decode(str(sub["auth"])),
        )
        resp = await client.post(
            endpoint,
            content=body,
            headers={
                "Authorization": self.vapid_authorization(endpoint),
                "Content-Encoding": "aes128gcm",
                "Content-Type": "application/octet-stream",
                "TTL": str(PUSH_TTL_SEC),
                "Urgency": urgency,
            },
        )
        if 200 <= resp.status_code < 300:
            return "sent", None
        if resp.status_code in (404, 410):
            # Telefonul a dezinstalat aplicația sau a retras permisiunea
            return "gone"
        err = f"Push HTTP {resp.status_code}"
        if resp.status_code == 429 or resp.status_code >= 500:
            return "pending", err
        return "failed", err

    async def broadcast(self, client: httpx.AsyncClient, payload: dict[str, Any]) -> SendResult:
        """Trimite aceeași notificare tuturor telefoanelor abonate. Reușită = a ajuns la cel puțin unul."""
        subs = await self.hub.store.list_push_subscriptions()
        if not subs:
            return "failed", "Niciun telefon abonat"
        delivered = 0
        retry_err: str | None = None
        last_err: str | None = None
        for sub in subs:
            try:
                result = await self.send_one(client, sub, payload)
            except httpx.HTTPError as exc:
                retry_err = f"Network error: {type(exc).__name__}"
                continue
            except ValueError as exc:
                last_err = str(exc)
                continue
            if result == "gone":
                await self.hub.store.delete_push_subscriptions(endpoint=str(sub["endpoint"]))
                last_err = "Abonament expirat"
                continue
            status, err = result
            if status == "sent":
                delivered += 1
            elif status == "pending":
                retry_err = err
            else:
                last_err = err
        if delivered < len(subs):
            await self.refresh_channel()
        if delivered:
            return "sent", None
        if retry_err is not None:
            return "pending", retry_err
        return "failed", last_err or "Trimitere eșuată"

    async def send_outbox_row(self, client: httpx.AsyncClient, row: dict[str, Any]) -> SendResult:
        """Canalul cozii `alert_outbox`. Doar alertele destul de importante ajung pe telefon;
        restul sunt marcate ca rezolvate, ca să nu rămână în coadă."""
        if int(row.get("priority", 1)) < self.min_priority:
            return "sent", None
        # O alertă veche (rămasă în coadă cât nu exista niciun telefon abonat sau internet) nu mai e
        # o alertă: trimisă cu întârziere ar speria degeaba. Se închide fără notificare.
        age = _age_seconds(row.get("created_at"))
        if age is not None and age > self.max_age_sec:
            return "failed", "expirată înainte de a putea fi trimisă"
        return await self.broadcast(client, alert_payload(str(row["message"]), row_id=int(row["id"])))


def _age_seconds(created_at: Any) -> float | None:
    try:
        created = dt.datetime.fromisoformat(str(created_at).replace("Z", "+00:00"))
    except ValueError:
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - created).total_seconds()


def alert_payload(message: str, row_id: int | None = None) -> dict[str, Any]:
    """Din mesajul cozii (`[EdgeGuard · PROFIL · SEVERITATE] regulă: text`) în conținutul notificării."""
    rule = ""
    text = message
    if message.startswith("[") and "] " in message:
        text = message.split("] ", 1)[1]
        if ": " in text:
            rule, text = text.split(": ", 1)
    security = rule.startswith("security_")
    if security:
        title = "Alarmă acasă"
    elif rule == "sos":
        title = "SOS — cineva cere ajutor"
    else:
        title = "EdgeGuard — alertă"
    return {
        "title": title,
        "body": text[:240],
        "tag": rule or "edgeguard",
        "url": "/app/#/securitate" if security else "/app/#/alerte",
        "id": row_id,
    }
