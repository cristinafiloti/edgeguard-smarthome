#!/usr/bin/env python3
"""Dispecerat simulat pentru probe: primește cadre SIA DC-09 de la EdgeGuard și le confirmă.

    python3 tools/dc09_receiver.py --port 5090 --key 00112233445566778899AABBCCDDEEFF

Afișează fiecare eveniment în clar, răspunde cu ACK (sau NAK dacă ceasul expeditorului e decalat,
DUH dacă nu înțelege cadrul) și anunță când un cont nu a mai trimis nimic de prea mult timp —
adică exact ce ar vedea un operator dacă sistemul ar fi oprit sau i s-ar tăia legătura.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from edgeguard import dc09  # noqa: E402


class Receiver:
    def __init__(self, key: bytes | None, supervision_sec: float, out=print) -> None:
        self.key = key
        self.supervision_sec = supervision_sec
        self.out = out
        self.last_seen: dict[str, float] = {}
        self.lost: set[str] = set()
        self.frames: list[dc09.Frame] = []

    def _log(self, text: str) -> None:
        self.out(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {text}")

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    raw = await asyncio.wait_for(reader.readuntil(b"\r"), timeout=30.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ConnectionError):
                    return
                reply, frame, verdict = dc09.build_reply(raw, self.key)
                writer.write(reply)
                await writer.drain()
                self._report(frame, verdict, raw)
        finally:
            writer.close()

    def _report(self, frame: dc09.Frame | None, verdict: str, raw: bytes) -> None:
        if frame is None:
            self._log(f"??? cadru neînțeles (CRC, format sau cheie greșită) -> DUH: {raw[:60]!r}")
            return
        if verdict == "nak":
            self._log(f"#{frame.account} marcaj de timp în afara ferestrei ({frame.timestamp}) -> NAK")
            return
        self.frames.append(frame)
        if frame.account in self.lost:
            self.lost.discard(frame.account)
            self._log(f"#{frame.account} legătura a revenit")
        self.last_seen[frame.account] = time.monotonic()
        lock = "criptat" if frame.encrypted else "necriptat"
        event = frame.event
        if frame.token == "NULL":
            self._log(f"#{frame.account} supraveghere (seq {frame.seq:04d}, {lock}) -> ACK")
        elif event:
            self._log(
                f"#{frame.account} >>> {event['label']} <<< cod {event['qualifier']}{event['code']:03d}, "
                f"partiția {event['partition']:02d}, zona {event['zone']:03d} (seq {frame.seq:04d}, {lock}) -> ACK"
            )
        else:
            self._log(f"#{frame.account} {frame.token}: {frame.data!r} (seq {frame.seq:04d}, {lock}) -> ACK")

    async def watch_supervision(self) -> None:
        while True:
            await asyncio.sleep(1.0)
            now = time.monotonic()
            for account, seen in self.last_seen.items():
                if account not in self.lost and now - seen > self.supervision_sec:
                    self.lost.add(account)
                    self._log(
                        f"#{account} !!! FĂRĂ SEMNAL de {int(now - seen)} s — legătură căzută sau sistem oprit !!!"
                    )


async def main() -> None:
    parser = argparse.ArgumentParser(description="Dispecerat SIA DC-09 simulat pentru EdgeGuard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5090)
    parser.add_argument("--key", default="", help="cheia AES în hex (aceeași ca EDGE_DC09_KEY); goală = necriptat")
    parser.add_argument("--supervision", type=float, default=200.0, help="secunde fără semnal până la avertizare")
    args = parser.parse_args()
    receiver = Receiver(dc09.parse_key(args.key), args.supervision)
    server = await asyncio.start_server(receiver.handle, args.host, args.port)
    print(f"Dispecerat simulat pe {args.host}:{args.port} ({'criptat' if receiver.key else 'NECRIPTAT'}). Ctrl+C pentru oprire.")
    async with server:
        await asyncio.gather(server.serve_forever(), receiver.watch_supervision())


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
