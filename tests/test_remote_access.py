"""Acces de la distanță prin VPN: tot ce intră pe portul dedicat proxy-ului e tratat ca venind din
afară (niciodată ca panoul din casă), prin HTTPS, cu aceleași reguli ca un telefon din rețea."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import httpx
import pytest

PROXY_PORT = 8443
REMOTE_URL = "https://edgeguard.tail1234.ts.net"
TAILNET_PHONE = "100.101.102.103"


@pytest.fixture
def remote_hub(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Hub cu aplicația mobilă și accesul de la distanță pornite (setate înainte de importul hub.py)."""
    monkeypatch.setenv("EDGE_MOBILE_ENABLED", "true")
    monkeypatch.setenv("EDGE_REMOTE_PROXY_PORT", str(PROXY_PORT))
    monkeypatch.setenv("EDGE_REMOTE_URL", REMOTE_URL + "/")
    return request.getfixturevalue("hub_module")


def _kiosk(hub_module: Any) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=hub_module.app, client=("127.0.0.1", 40000))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver:8000")


def _via_proxy(hub_module: Any, forwarded_for: str | None = TAILNET_PHONE) -> httpx.AsyncClient:
    """Așa arată o cerere adusă de `tailscale serve`: vine de la 127.0.0.1, pe portul dedicat."""
    transport = httpx.ASGITransport(app=hub_module.app, client=("127.0.0.1", 40001))
    headers = {"X-Forwarded-For": forwarded_for} if forwarded_for else {}
    return httpx.AsyncClient(transport=transport, base_url=f"http://testserver:{PROXY_PORT}", headers=headers)


async def test_proxy_port_is_never_trusted_as_kiosk(remote_hub: Any) -> None:
    async with _kiosk(remote_hub) as kiosk:
        # Panoul din casă, pe portul obișnuit: acces direct, ca înainte
        assert (await kiosk.get("/api/access")).status_code == 200

    for forwarded in (TAILNET_PHONE, None, "127.0.0.1", "192.168.4.20", "nu-e-adresa", "1.2.3.4, 127.0.0.1"):
        async with _via_proxy(remote_hub, forwarded) as remote:
            # Același 127.0.0.1, dar pe portul proxy-ului: fără cookie de telefon nu primește nimic
            resp = await remote.get("/api/access")
            assert resp.status_code == 401 and resp.json()["pair_required"] is True, forwarded
            assert (await remote.post("/api/security/disarm")).status_code == 401
            assert (await remote.post("/api/acknowledge")).status_code == 401
            # Nici rutele senzorilor nu se deschid, chiar dacă antetul pretinde o adresă de încredere
            assert (await remote.post("/api/telemetry", json={})).status_code == 403
            assert (await remote.post("/api/vision", json={})).status_code == 403
            # Paginile statice ale aplicației sunt servite (pagina de asociere trebuie să se încarce)
            assert (await remote.get("/app/m/pair.html")).status_code == 200


async def test_pairing_over_vpn_gives_secure_cookie_and_separate_session(remote_hub: Any) -> None:
    async with _kiosk(remote_hub) as kiosk, _via_proxy(remote_hub) as remote:
        info = (await kiosk.post("/api/devices/pair-code")).json()
        assert info["via"] == "remote" and info["remote_available"] is True
        assert info["url"].startswith(REMOTE_URL + "/app/m/pair.html#")

        code = info["url"].split("#", 1)[1]
        resp = await remote.post("/api/pair", json={"code": code, "name": "Telefon afară", "mode": "normal"})
        assert resp.status_code == 200, resp.text
        cookie = resp.headers["set-cookie"]
        assert "Secure" in cookie and "HttpOnly" in cookie

        # httpx nu retrimite un cookie Secure pe http://testserver; îl punem explicit, ca browserul prin HTTPS
        token = cookie.split(";", 1)[0].split("=", 1)[1]
        remote.cookies.clear()
        authed = {"Cookie": f"eg_device={token}"}
        resp = await remote.get("/api/access", headers=authed)
        assert resp.status_code == 200
        # Telefonul are sesiunea lui, nu pe cea a panoului
        assert resp.json() != {} and (await remote.get("/api/security", headers=authed)).status_code == 200

        # Asocierea pe adresa de acasă rămâne disponibilă la cerere
        local = (await kiosk.post("/api/devices/pair-code", params={"via": "local"})).json()
        assert local["via"] == "local" and local["url"].startswith("http://")
        assert ":8000/app/m/pair.html#" in local["url"]


async def test_pair_code_without_remote_config(hub_module: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    api = __import__("edgeguard.api", fromlist=["MOBILE_ENABLED"])
    monkeypatch.setattr(api, "MOBILE_ENABLED", True)
    async with _kiosk(hub_module) as kiosk:
        info = (await kiosk.post("/api/devices/pair-code")).json()
        assert info["via"] == "local" and info["remote_available"] is False
        assert (await kiosk.post("/api/devices/pair-code", params={"via": "remote"})).status_code == 409

    # Fără EDGE_REMOTE_PROXY_PORT, portul 8443 nu are nicio semnificație specială
    async with _via_proxy(hub_module) as not_proxy:
        assert (await not_proxy.get("/api/access")).status_code == 200


def test_remote_client_ip_never_yields_trusted_address() -> None:
    from edgeguard.remote import UNKNOWN_REMOTE_IP, remote_client_ip

    def ip(value: str | None) -> str:
        return remote_client_ip([(b"x-forwarded-for", value.encode())] if value is not None else [])

    assert ip("100.101.102.103") == "100.101.102.103"
    assert ip("9.9.9.9, 100.64.0.7") == "100.64.0.7"  # contează ultimul, pus de proxy
    assert ip("fd7a:115c:a1e0::1") == "fd7a:115c:a1e0::1"
    for untrusted in (None, "", "127.0.0.1", "::1", "::ffff:127.0.0.1", "192.168.4.1", "0.0.0.0", "abc", "100.64.0.7, 127.0.0.1"):
        assert ip(untrusted) == UNKNOWN_REMOTE_IP, untrusted


def test_launcher_listens_on_both_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cu EDGE_REMOTE_PROXY_PORT setat, lansatorul dă serverului două socket-uri; al doilea doar pe loopback."""
    import uvicorn

    from edgeguard import launch

    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    captured: dict[str, Any] = {}

    def _fake_run(self: Any, sockets: Any = None) -> None:
        captured["sockets"] = [s.getsockname() for s in sockets] if sockets else None
        for s in sockets or []:
            s.close()

    monkeypatch.setattr(uvicorn.Server, "run", _fake_run)
    main_port, proxy_port = _free_port(), _free_port()
    monkeypatch.setenv("EDGE_HOST", "127.0.0.1")
    monkeypatch.setenv("EDGE_PORT", str(main_port))

    monkeypatch.setenv("EDGE_REMOTE_PROXY_PORT", "")
    launch.main()
    assert captured["sockets"] is None  # la fel ca `uvicorn hub:app`

    monkeypatch.setenv("EDGE_REMOTE_PROXY_PORT", str(proxy_port))
    launch.main()
    assert captured["sockets"] == [("127.0.0.1", main_port), ("127.0.0.1", proxy_port)]
