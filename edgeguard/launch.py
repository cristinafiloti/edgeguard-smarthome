"""Pornirea hub-ului: `python -m edgeguard.launch` (folosit de edge-core.service).

Fără acces de la distanță se comportă exact ca `uvicorn hub:app --host ... --port ...`.
Cu `EDGE_REMOTE_PROXY_PORT` setat, același proces ascultă și pe 127.0.0.1:<port>, portul prin care
`tailscale serve` aduce cererile de la distanță (vezi `edgeguard/remote.py`).
"""

from __future__ import annotations

import os
import socket

import uvicorn


def _int_env(name: str, default: int) -> int:
    try:
        return int((os.environ.get(name) or "").strip() or default)
    except ValueError:
        return default


def main() -> None:
    host = (os.environ.get("EDGE_HOST") or "0.0.0.0").strip()
    port = _int_env("EDGE_PORT", 8000)
    proxy_port = _int_env("EDGE_REMOTE_PROXY_PORT", 0)

    config = uvicorn.Config("hub:app", host=host, port=port)
    server = uvicorn.Server(config)
    if proxy_port <= 0 or proxy_port == port:
        server.run()
        return

    main_sock = config.bind_socket()
    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Doar loopback: portul e pentru proxy-ul local, nu pentru rețea
    proxy_sock.bind(("127.0.0.1", proxy_port))
    proxy_sock.set_inheritable(True)
    server.run(sockets=[main_sock, proxy_sock])


if __name__ == "__main__":
    main()
