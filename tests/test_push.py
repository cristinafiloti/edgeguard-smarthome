"""Web Push: criptarea RFC 8291, antetul VAPID (RFC 8292), abonamentele telefoanelor și legătura cu coada."""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PHONE_IP = "192.168.0.50"
FCM = "https://fcm.googleapis.com/fcm/send/abc123"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class FakePhone:
    """Partea de browser: perechea de chei a abonamentului și decriptarea, scrisă separat după RFC 8291."""

    def __init__(self, endpoint: str = FCM) -> None:
        self.endpoint = endpoint
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        self.auth = b"0123456789abcdef"

    @property
    def subscription(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "expirationTime": None,
            "keys": {"p256dh": _b64url(self.public), "auth": _b64url(self.auth)},
        }

    def decrypt(self, body: bytes) -> bytes:
        salt, (record_size, key_len) = body[:16], struct.unpack("!IB", body[16:21])
        assert record_size == 4096 and key_len == 65
        sender_public = body[21:86]
        shared = self.private.exchange(
            ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sender_public)
        )

        def hkdf(salt_: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
            return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt_, info=info).derive(ikm)

        ikm = hkdf(self.auth, shared, b"WebPush: info\x00" + self.public + sender_public, 32)
        cek = hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
        nonce = hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
        padded = AESGCM(cek).decrypt(nonce, body[86:], None)
        assert padded.endswith(b"\x02")
        return padded[:-1]


def test_encryption_round_trip_and_tamper_detection() -> None:
    from edgeguard.push import encrypt_payload

    phone = FakePhone()
    message = "Mișcare confirmată în casa armată".encode("utf-8")
    body = encrypt_payload(message, phone.public, phone.auth)
    assert phone.decrypt(body) == message
    assert message not in body  # nimic în clar pe drum

    # Sare și cheie efemeră noi la fiecare mesaj: același text nu dă același rezultat
    assert encrypt_payload(message, phone.public, phone.auth) != body

    # Orice modificare pe drum e detectată; alt telefon nu poate citi mesajul
    tampered = body[:-1] + bytes([body[-1] ^ 1])
    with pytest.raises(Exception):
        phone.decrypt(tampered)
    with pytest.raises(Exception):
        FakePhone().decrypt(body)

    with pytest.raises(ValueError):
        encrypt_payload(message, phone.public[:-1], phone.auth)
    with pytest.raises(ValueError):
        encrypt_payload(b"x" * 5000, phone.public, phone.auth)


def test_endpoint_allowlist() -> None:
    from edgeguard.push import is_allowed_endpoint

    for good in (
        FCM,
        "https://web.push.apple.com/QGx",
        "https://updates.push.services.mozilla.com/wpush/v2/gAAA",
        "https://db5p.notify.windows.com/w/?token=x",
    ):
        assert is_allowed_endpoint(good), good
    for bad in (
        "http://fcm.googleapis.com/fcm/send/x",  # fără HTTPS
        "https://127.0.0.1/x",
        "https://192.168.4.1:8000/api/relay",
        "https://evil.example/fcm.googleapis.com",
        "https://fcm.googleapis.com.evil.example/x",
        "https://user:pw@fcm.googleapis.com/x",
        "https://fcm.googleapis.com:8443/x",
        "not a url",
    ):
        assert not is_allowed_endpoint(bad), bad


async def test_vapid_header_is_a_valid_es256_jwt(hub_module: Any) -> None:
    push = hub_module.hub.push
    await push.load()
    header = push.vapid_authorization(FCM, now=1_800_000_000)
    assert header.startswith("vapid t=") and f", k={push.public_key_b64}" in header
    token = header[len("vapid t=") :].split(",", 1)[0]
    head_b64, claims_b64, sig_b64 = token.split(".")
    assert json.loads(_unb64url(head_b64)) == {"typ": "JWT", "alg": "ES256"}
    claims = json.loads(_unb64url(claims_b64))
    assert claims["aud"] == "https://fcm.googleapis.com"
    assert claims["exp"] == 1_800_000_000 + 12 * 3600 and claims["sub"].startswith("mailto:")

    signature = _unb64url(sig_b64)
    assert len(signature) == 64
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _unb64url(push.public_key_b64))
    public.verify(
        encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")),
        f"{head_b64}.{claims_b64}".encode(),
        ec.ECDSA(hashes.SHA256()),
    )

    # Cheia e păstrată: după repornire rămâne aceeași, altfel abonamentele ar deveni inutile
    key_before = push.public_key_b64
    reloaded = hub_module.EdgeGuardHub(hub_module.store)
    await reloaded.push.load()
    assert reloaded.push.public_key_b64 == key_before


@pytest.fixture
def mobile_hub(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("EDGE_MOBILE_ENABLED", "true")
    return request.getfixturevalue("hub_module")


def _client(hub_module: Any, host: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=hub_module.app, client=(host, 40000))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


async def _pair(kiosk: httpx.AsyncClient, phone: httpx.AsyncClient, name: str = "Telefon Ana") -> int:
    info = (await kiosk.post("/api/devices/pair-code")).json()
    resp = await phone.post(
        "/api/pair", json={"code": info["url"].split("#", 1)[1], "name": name, "mode": "normal"}
    )
    assert resp.status_code == 200, resp.text
    return int(resp.json()["device"]["id"])


class FakePushService:
    """Serviciul de push al browserului: reține ce primește și răspunde cu statusul cerut."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.status: dict[str, int] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status.get(str(request.url), 201))

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


async def test_subscribe_send_and_cleanup(mobile_hub: Any) -> None:
    h = mobile_hub.hub
    await h.push.load()
    assert h.outbox_sender is None  # niciun telefon abonat: alertele rămân locale

    ana, bogdan = FakePhone(FCM), FakePhone("https://web.push.apple.com/QGx")
    service = FakePushService()

    async with _client(mobile_hub, "127.0.0.1") as kiosk, _client(mobile_hub, PHONE_IP) as phone, _client(
        mobile_hub, "192.168.0.51"
    ) as phone2:
        # Panoul din casă nu se poate abona; un telefon neasociat nici nu ajunge la rută
        assert (await kiosk.post("/api/push/subscribe", json=ana.subscription)).status_code == 409
        assert (await phone.post("/api/push/subscribe", json=ana.subscription)).status_code == 401

        ana_id = await _pair(kiosk, phone)
        await _pair(kiosk, phone2, "Telefon Bogdan")

        status = (await phone.get("/api/push/status")).json()
        assert status["public_key"] == h.push.public_key_b64 and status["subscribed"] is False

        bad = {**ana.subscription, "endpoint": "https://192.168.4.1:8000/api/relay"}
        assert (await phone.post("/api/push/subscribe", json=bad)).status_code == 422
        assert (await phone.post("/api/push/test")).status_code == 409

        assert (await phone.post("/api/push/subscribe", json=ana.subscription)).status_code == 200
        assert (await phone.post("/api/push/subscribe", json=ana.subscription)).status_code == 200  # idempotent
        assert (await phone2.post("/api/push/subscribe", json=bogdan.subscription)).status_code == 200
        assert h.push.subscription_count == 2 and h.outbox_sender is not None
        status = (await phone.get("/api/push/status")).json()
        assert status["subscribed"] is True and status["endpoints"] == [ana.endpoint]

        # O alertă critică din coadă ajunge criptată la ambele telefoane
        row = {"id": 7, "priority": 3, "message": "[EdgeGuard · SENIOR · CRITICAL] security_intrusion: Mișcare confirmată în casa armată (pir, vision)."}
        async with service.client() as client:
            assert await h.push.send_outbox_row(client, row) == ("sent", None)
        assert sorted(str(r.url) for r in service.requests) == sorted([ana.endpoint, bogdan.endpoint])
        req = next(r for r in service.requests if str(r.url) == ana.endpoint)
        assert req.headers["content-encoding"] == "aes128gcm" and req.headers["urgency"] == "high"
        assert req.headers["ttl"] == "600" and req.headers["authorization"].startswith("vapid t=")
        payload = json.loads(ana.decrypt(req.content))
        assert payload["title"] == "Alarmă acasă" and payload["url"] == "/app/#/securitate"
        assert payload["body"].startswith("Mișcare confirmată") and payload["tag"] == "security_intrusion"
        assert b"confirmat" not in req.content

        # O alertă veche, rămasă în coadă, nu mai pleacă: ar speria degeaba cu ore întârziere
        service.requests.clear()
        stale = {**row, "id": 9, "created_at": "2026-01-01T00:00:00.000Z"}
        async with service.client() as client:
            status, err = await h.push.send_outbox_row(client, stale)
        assert status == "failed" and "expirat" in err and service.requests == []
        from edgeguard.config import utc_now_iso

        async with service.client() as client:
            assert (await h.push.send_outbox_row(client, {**row, "created_at": utc_now_iso()}))[0] == "sent"
        assert len(service.requests) == 2

        # Alertele mărunte nu sună telefonul, dar nici nu rămân în coadă
        service.requests.clear()
        async with service.client() as client:
            assert await h.push.send_outbox_row(client, {"id": 8, "priority": 1, "message": "info"}) == ("sent", None)
        assert service.requests == []

        # Serviciul căzut pentru toți -> se reîncearcă; căzut doar pentru unul -> livrat
        service.status = {ana.endpoint: 503, bogdan.endpoint: 503}
        async with service.client() as client:
            assert await h.push.send_outbox_row(client, row) == ("pending", "Push HTTP 503")
        service.status = {ana.endpoint: 503}
        async with service.client() as client:
            assert (await h.push.send_outbox_row(client, row))[0] == "sent"

        # 410 Gone: telefonul a retras permisiunea -> abonamentul e șters
        service.status = {bogdan.endpoint: 410}
        async with service.client() as client:
            assert (await h.push.send_outbox_row(client, row))[0] == "sent"
        assert h.push.subscription_count == 1

        # Dezasocierea telefonului îi oprește și notificările; fără abonați, coada nu mai are canal
        assert (await kiosk.delete(f"/api/devices/{ana_id}")).status_code == 200
        assert h.push.subscription_count == 0 and h.outbox_sender is None


async def test_intrusion_reaches_the_phone_through_the_outbox(
    mobile_hub: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cap la cap: casă armată -> mișcare confirmată -> rând în alert_outbox -> notificare criptată."""
    from tests.conftest import FakeMonotonicClock

    h = mobile_hub.hub
    clock = FakeMonotonicClock(1000.0)
    monkeypatch.setattr(mobile_hub.time, "monotonic", clock)
    await h.push.load()
    phone_keys = FakePhone()
    device = await mobile_hub.store.create_device("Telefon Ana", "hash-ana", "normal")
    await h.push.subscribe(device["id"], phone_keys.endpoint, _b64url(phone_keys.public), _b64url(phone_keys.auth))

    telemetry = lambda pir: mobile_hub.TelemetryIn(gas_raw=100, mq_warming_up=False, pir=pir, rfid_uid=None, temp_c=22.0)
    vision = lambda motion: mobile_hub.VisionIn(
        person_present=motion, motion_in_roi=motion, roi_id="main_zone", confidence=0.9, timestamp="2026-12-10T12:00:00Z"
    )
    h.security.update_settings({"entry_delay_sec": 0, "exit_delay_sec": 0})
    await h.process_telemetry(telemetry(False))
    await h.security.arm(by="test")
    await h.process_vision(vision(True))
    await h.process_telemetry(telemetry(True))
    assert h.security.state == "owner_alert"
    for task in list(h._background_tasks):
        await task

    rows = await mobile_hub.store.fetch_pending_outbox(limit=10)
    intrusion = next(r for r in rows if "security_intrusion" in r["message"])
    assert intrusion["priority"] == 3

    service = FakePushService()
    async with service.client() as client:
        assert await h._send_outbox_row(client, intrusion) == ("sent", None)
    payload = json.loads(phone_keys.decrypt(service.requests[0].content))
    assert payload["url"] == "/app/#/securitate" and "casa armată" in payload["body"]
