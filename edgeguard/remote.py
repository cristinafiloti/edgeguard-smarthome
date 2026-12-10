"""Acces de la distanță prin VPN (Tailscale), fără porturi deschise spre internet.

`tailscale serve` termină HTTPS-ul cu un certificat valid și trimite cererile mai departe, local,
către hub. O astfel de cerere sosește deci de la 127.0.0.1 — exact adresa de la care hub-ul are
încredere deplină în panoul din casă. Ca un telefon aflat la distanță să nu poată fi luat
niciodată drept panou, proxy-ul nu vorbește cu portul obișnuit (8000), ci cu un al doilea port,
dedicat (`EDGE_REMOTE_PROXY_PORT`, ascultat doar pe 127.0.0.1).

Decizia „e de la distanță" se ia după portul pe care a intrat conexiunea, nu după antete (care
pot lipsi sau pot fi falsificate): tot ce intră pe portul dedicat primește o adresă de client care
nu e de încredere, deci trece prin aceleași verificări ca un telefon din rețeaua de acasă
(cookie-ul primit la asocierea prin QR).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from edgeguard.config import AP_NETWORK

# Adresa folosită când proxy-ul nu spune de unde vine cererea (interval rezervat pentru teste, RFC 5737)
UNKNOWN_REMOTE_IP = "203.0.113.1"


def remote_client_ip(headers: list[tuple[bytes, bytes]]) -> str:
    """Adresa clientului de la distanță, din ultimul element X-Forwarded-For (cel pus de proxy).
    Folosită doar ca informație; nu poate ieși niciodată o adresă de încredere (loopback sau AP)."""
    forwarded = b""
    for name, value in headers:
        if name.lower() == b"x-forwarded-for":
            forwarded = value
    candidate = forwarded.decode("latin-1").split(",")[-1].strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return UNKNOWN_REMOTE_IP
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_loopback or addr.is_unspecified or (addr.version == 4 and addr in AP_NETWORK):
        return UNKNOWN_REMOTE_IP
    return str(addr)


class RemoteProxyMiddleware:
    """Middleware ASGI (cel mai din exterior): marchează conexiunile intrate pe portul dedicat
    proxy-ului ca venind de la distanță, prin HTTPS."""

    def __init__(self, app: Any, proxy_port: int) -> None:
        self.app = app
        self.proxy_port = proxy_port

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if self.proxy_port and scope.get("type") in ("http", "websocket"):
            server = scope.get("server")
            if server and server[1] == self.proxy_port:
                scope = dict(scope)
                scope["client"] = (remote_client_ip(scope.get("headers") or []), 0)
                scope["scheme"] = "wss" if scope["type"] == "websocket" else "https"
        await self.app(scope, receive, send)
