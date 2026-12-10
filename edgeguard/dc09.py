"""SIA DC-09: protocolul prin care centralele de alarmă vorbesc cu dispeceratele, peste IP.

Un cadru arată așa (LF la început, CR la sfârșit):

    <LF> CRC 0LLL "ID" SEQ [Rrcv] Lpref #cont [date] _HH:MM:SS,LL-ZZ-AAAA <CR>

- CRC: CRC-16 (ARC) peste tot ce urmează după lungime, ca 4 cifre hex;
- 0LLL: lungimea aceleiași porțiuni, 3 cifre hex;
- ID: "ADM-CID" (eveniment Contact ID), "NULL" (semnal de supraveghere), "ACK" / "NAK" / "DUH" (răspunsuri);
  cu steluță ("*ADM-CID") conținutul este criptat;
- date Contact ID: `#cont|QEEE GG ZZZ` — Q = 1 eveniment nou / 3 revenire, EEE = codul evenimentului,
  GG = partiția, ZZZ = zona sau utilizatorul.

Criptarea: AES în mod CBC cu IV zero, peste `umplutură|date]marcaj-de-timp`, scrisă ca hex. Umplutura
aduce lungimea la multiplu de 16 (dacă e deja multiplu, se adaugă 16 octeți). Dispeceratul refuză cu NAK
mesajele al căror marcaj de timp e mai vechi de 20 s sau cu peste 40 s în viitor.

Implementat după descrierea publică a standardului; nu a fost verificat cu un receptor comercial.
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
from dataclasses import dataclass
from typing import Any

# Coduri Contact ID folosite de EdgeGuard
CID_BURGLARY = 130
CID_DURESS = 121
CID_TAMPER = 383
CID_OPEN_CLOSE = 401
CID_CANCEL = 406
CID_LABELS = {
    (1, CID_BURGLARY): "ALARMĂ EFRACȚIE",
    (3, CID_BURGLARY): "efracție — revenire",
    (1, CID_DURESS): "CONSTRÂNGERE (alarmă silențioasă)",
    (1, CID_TAMPER): "SABOTAJ senzori",
    (3, CID_TAMPER): "sabotaj — revenire",
    (1, CID_OPEN_CLOSE): "dezarmare",
    (3, CID_OPEN_CLOSE): "armare",
    (1, CID_CANCEL): "alarmă anulată de utilizator",
}

_PAD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_FRAME_RE = re.compile(
    r'^"(?P<enc>\*?)(?P<token>[A-Z-]+)"(?P<seq>\d{4})(?:R(?P<receiver>[0-9A-F]{1,6}))?'
    r"L(?P<line>[0-9A-F]{1,6})#(?P<account>[0-9A-F]{3,16})\[(?P<rest>.*)$",
    re.DOTALL,
)
_TS_RE = re.compile(r"^_(\d\d):(\d\d):(\d\d),(\d\d)-(\d\d)-(\d{4})$")
_CID_RE = re.compile(r"^#(?P<account>[0-9A-F]{3,16})\|(?P<q>[136])(?P<code>\d{3}) (?P<part>\d\d) (?P<zone>\d{3})$")


class Dc09Error(ValueError):
    """Cadru care nu respectă formatul, are CRC greșit sau nu poate fi decriptat."""


def crc16(data: bytes) -> int:
    """CRC-16/ARC (polinom 0xA001 reflectat, valoare inițială 0)."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def parse_key(raw: str | None) -> bytes | None:
    """Cheia AES ca hex: 32 de cifre (AES-128), 48 sau 64. Goală = fără criptare."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise Dc09Error("cheia DC-09 trebuie scrisă în hex") from exc
    if len(key) not in (16, 24, 32):
        raise Dc09Error("cheia DC-09 trebuie să aibă 32, 48 sau 64 de cifre hex")
    return key


def format_timestamp(now: dt.datetime | None = None) -> str:
    now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    return now.strftime("_%H:%M:%S,%m-%d-%Y")


def _parse_timestamp(text: str) -> dt.datetime:
    m = _TS_RE.match(text)
    if not m:
        raise Dc09Error("marcaj de timp invalid")
    hh, mm, ss, month, day, year = (int(x) for x in m.groups())
    try:
        return dt.datetime(year, month, day, hh, mm, ss, tzinfo=dt.timezone.utc)
    except ValueError as exc:
        raise Dc09Error("marcaj de timp invalid") from exc


def _aes_cbc(key: bytes, data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def contact_id(account: str, qualifier: int, code: int, partition: int = 1, zone: int = 0) -> str:
    """Datele unui eveniment Contact ID, de exemplu `#1234|1130 01 001`."""
    if qualifier not in (1, 3, 6) or not 0 <= code <= 999 or not 0 <= partition <= 99 or not 0 <= zone <= 999:
        raise Dc09Error("eveniment Contact ID invalid")
    return f"#{account.upper()}|{qualifier}{code:03d} {partition:02d} {zone:03d}"


def parse_contact_id(data: str) -> dict[str, Any] | None:
    m = _CID_RE.match(data)
    if not m:
        return None
    qualifier, code = int(m["q"]), int(m["code"])
    return {
        "account": m["account"],
        "qualifier": qualifier,
        "code": code,
        "partition": int(m["part"]),
        "zone": int(m["zone"]),
        "label": CID_LABELS.get((qualifier, code), f"eveniment {qualifier}{code:03d}"),
    }


def build_frame(
    token: str,
    seq: int,
    account: str,
    data: str = "",
    *,
    key: bytes | None = None,
    receiver: str | None = None,
    line: str = "0",
    now: dt.datetime | None = None,
) -> bytes:
    """Construiește un cadru DC-09. Cu `key`, datele și marcajul de timp pleacă criptate."""
    account = account.upper()
    if not re.fullmatch(r"[0-9A-F]{3,16}", account):
        raise Dc09Error("contul trebuie să aibă 3-16 cifre hex")
    if not 0 <= seq <= 9999 or any(c in data for c in "[]\r\n"):
        raise Dc09Error("secvență sau date invalide")
    head = f'"{"*" if key else ""}{token}"{seq:04d}'
    if receiver:
        head += f"R{receiver.upper()}"
    head += f"L{line.upper()}#{account}["
    stamp = format_timestamp(now)
    if key:
        tail = f"|{data}]{stamp}".encode("ascii")
        pad_len = 16 - len(tail) % 16
        pad = "".join(secrets.choice(_PAD_ALPHABET) for _ in range(pad_len)).encode("ascii")
        body = head + _aes_cbc(key, pad + tail, True).hex().upper()
    else:
        body = f"{head}{data}]{stamp}"
    raw = body.encode("ascii")
    return b"\n" + f"{crc16(raw):04X}0{len(raw):03X}".encode("ascii") + raw + b"\r"


@dataclass
class Frame:
    token: str
    encrypted: bool
    seq: int
    account: str
    receiver: str | None
    line: str
    data: str
    timestamp: dt.datetime | None

    @property
    def event(self) -> dict[str, Any] | None:
        return parse_contact_id(self.data) if self.token == "ADM-CID" else None


def parse_frame(raw: bytes, key: bytes | None = None) -> Frame:
    """Verifică lungimea și CRC-ul, decriptează dacă e cazul și desface cadrul."""
    raw = raw.strip(b"\r\n")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Dc09Error("cadru cu caractere non-ASCII") from exc
    if len(text) < 9 or not re.fullmatch(r"[0-9A-Fa-f]{4}0[0-9A-Fa-f]{3}", text[:8]):
        raise Dc09Error("antet CRC/lungime invalid")
    body = text[8:]
    if int(text[5:8], 16) != len(body):
        raise Dc09Error("lungime greșită")
    if int(text[:4], 16) != crc16(body.encode("ascii")):
        raise Dc09Error("CRC greșit")
    m = _FRAME_RE.match(body)
    if not m:
        raise Dc09Error("format necunoscut")
    encrypted = bool(m["enc"])
    rest = m["rest"]
    if encrypted:
        if key is None:
            raise Dc09Error("cadru criptat, dar nu există cheie")
        try:
            blob = bytes.fromhex(rest)
        except ValueError as exc:
            raise Dc09Error("bloc criptat invalid") from exc
        if not blob or len(blob) % 16:
            raise Dc09Error("bloc criptat invalid")
        try:
            plain = _aes_cbc(key, blob, False).decode("ascii")
        except UnicodeDecodeError as exc:
            raise Dc09Error("decriptare eșuată (cheie greșită?)") from exc
        if "|" not in plain or "]" not in plain:
            raise Dc09Error("decriptare eșuată (cheie greșită?)")
        rest = plain.split("|", 1)[1]
    data, sep, stamp = rest.rpartition("]")
    if not sep:
        raise Dc09Error("lipsește „]”")
    timestamp = _parse_timestamp(stamp) if stamp else None
    if encrypted and timestamp is None:
        raise Dc09Error("cadrele criptate trebuie să aibă marcaj de timp")
    return Frame(
        token=m["token"],
        encrypted=encrypted,
        seq=int(m["seq"]),
        account=m["account"],
        receiver=m["receiver"],
        line=m["line"],
        data=data,
        timestamp=timestamp,
    )


def timestamp_acceptable(stamp: dt.datetime | None, now: dt.datetime | None = None) -> bool:
    """Fereastra din standard: cel mult 20 s în urmă și 40 s înainte față de ceasul dispeceratului."""
    if stamp is None:
        return True
    now = now or dt.datetime.now(dt.timezone.utc)
    return -20.0 <= (stamp - now).total_seconds() <= 40.0


def build_reply(raw: bytes, key: bytes | None = None, now: dt.datetime | None = None) -> tuple[bytes, Frame | None, str]:
    """Partea de dispecerat: răspunsul la un cadru primit. Întoarce (răspuns, cadru sau None, verdict).

    Verdict: "ack" (primit corect), "nak" (ceas desincronizat), "duh" (cadru neînțeles)."""
    try:
        frame = parse_frame(raw, key)
    except Dc09Error:
        return build_frame("DUH", 0, "000", now=now), None, "duh"
    if not timestamp_acceptable(frame.timestamp, now):
        return build_frame("NAK", 0, "000", receiver="0", now=now), frame, "nak"
    reply = build_frame(
        "ACK", frame.seq, frame.account, key=key if frame.encrypted else None,
        receiver=frame.receiver, line=frame.line, now=now,
    )
    return reply, frame, "ack"
