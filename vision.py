#!/usr/bin/env python3
"""EdgeGuard Phase 3 — Standalone Vision & Snapshot Micro-Service (vision.py).

Rulează ca proces separat de hub.py (prin edge-vision.service):
- Captură 640x360 cu picamera2 (RGB888) pentru Raspberry Pi Camera v2 (CSI): imagine live
  până la ~10 FPS, detecția de mișcare rulează separat la 3-5 FPS.
- Detecție de mișcare în ROI prin frame differencing în RAM (fundal adaptiv,
  prag de arie minimă și debounce 2-3 frame-uri). Zero video salvat pe disc.
- LIMITARE CUNOSCUTĂ (`person_present`): câmpul `person_present` din payload-ul
  trimis către `POST /api/vision` NU provine dintr-un clasificator ML de persoane;
  este derivat exclusiv din detecția de mișcare în ROI (`person_present == motion_in_roi`),
  astfel încât obiecte în mișcare, animale de companie sau variații bruște de lumină
  pot declanșa `person_present=true`, iar o persoană complet nemișcată poate dispărea
  după adaptarea fundalului. Contractul JSON (`contracts/api_contract.json`) păstrează
  ambele câmpuri separat pentru compatibilitate viitoare cu un detector real de persoane.
- Ultimul frame păstrat exclusiv în RAM, protejat de threading.Lock.
- Trimite POST http://127.0.0.1:8000/api/vision doar la schimbare de stare +
  keepalive la 10s, dintr-un thread dedicat cu timeout 1.5s (nu blochează captura).
- Micro-server HTTP pe 127.0.0.1:8001 cu POST /snapshot: os.makedirs(..., exist_ok=True),
  salvare JPG în /mnt/ssd/snapshots/ (fallback automat /var/lib/edge_guard/snapshots/),
  verificare booleană cv2.imwrite(), rotație strictă la ultimele 200 de fișiere și
  răspuns {"ok": true, "path": "..."}.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import queue
import secrets
import signal
import subprocess
import io
import threading
import zipfile
from collections import deque
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import cv2
import numpy as np

try:
    from edgeguard.integrity import TelemetrySigner, clip_key, encrypt_clip
except ImportError:  # fără pachetul hub-ului: rapoarte nesemnate și clipuri necriptate
    TelemetrySigner = None  # type: ignore[assignment,misc]
    clip_key = encrypt_clip = None  # type: ignore[assignment]

try:
    from edgeguard.gesture import GESTURE_NAME, GestureWatcher, gesture_enabled
except ImportError:  # fără pachetul hub-ului: camera merge, dar fără gestul de urgență
    GestureWatcher = None  # type: ignore[assignment,misc]

try:
    from picamera2 import Picamera2
except ImportError:
    Picamera2 = None  # type: ignore[assignment]


# =============================================================================
# Logging & Configuration
# =============================================================================

logging.basicConfig(
    level=os.environ.get("EDGE_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("edgeguard.vision")

BASE_DIR = Path(__file__).resolve().parent


def load_env_file() -> None:
    """Încarcă .env dacă variabilele nu sunt deja injectate de systemd EnvironmentFile."""
    for candidate in (Path("/opt/edge_guard/.env"), BASE_DIR / ".env"):
        if not candidate.is_file():
            continue
        for raw_line in candidate.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
        break


load_env_file()

# Capture & ROI settings (640x360 @ 3-5 FPS)
FRAME_WIDTH = 640
FRAME_HEIGHT = 360
TARGET_FPS = max(3.0, min(5.0, float(os.environ.get("EDGE_VISION_FPS", "4.0"))))
FRAME_INTERVAL_SEC = 1.0 / TARGET_FPS
# Imaginea live se capturează mai des decât rulează detecția (care rămâne la TARGET_FPS).
LIVE_FPS = max(TARGET_FPS, min(15.0, float(os.environ.get("EDGE_VISION_LIVE_FPS", "10.0"))))
LIVE_JPEG_QUALITY = 70
# Cât așteaptă GET /latest.jpg?after=N un cadru nou (long-poll), ca să nu se trimită de două ori același cadru.
MAX_FRAME_WAIT_SEC = 1.0

ROI_ID = os.environ.get("EDGE_ROI_ID", "main_zone")
ROI_X = max(0, min(FRAME_WIDTH - 32, int(os.environ.get("EDGE_ROI_X", "80"))))
ROI_Y = max(0, min(FRAME_HEIGHT - 32, int(os.environ.get("EDGE_ROI_Y", "45"))))
ROI_W = max(32, min(FRAME_WIDTH - ROI_X, int(os.environ.get("EDGE_ROI_W", "480"))))
ROI_H = max(32, min(FRAME_HEIGHT - ROI_Y, int(os.environ.get("EDGE_ROI_H", "270"))))

# Frame differencing & debounce parameters
DIFF_PIXEL_THRESHOLD = int(os.environ.get("EDGE_VISION_PIXEL_THRESH", "25"))
MIN_CONTOUR_AREA = int(os.environ.get("EDGE_VISION_MIN_AREA", "1200"))
DEBOUNCE_ON_FRAMES = max(2, min(3, int(os.environ.get("EDGE_VISION_DEBOUNCE_ON", "2"))))
DEBOUNCE_OFF_FRAMES = max(2, min(3, int(os.environ.get("EDGE_VISION_DEBOUNCE_OFF", "3"))))
BG_ALPHA = 0.12

# Hub reporting (state change + 10s keepalive, timeout 1.5s)
HUB_VISION_URL = os.environ.get("EDGE_HUB_VISION_URL", "http://127.0.0.1:8000/api/vision")
HUB_POST_TIMEOUT_SEC = 1.5
KEEPALIVE_INTERVAL_SEC = 10.0
EDGE_API_KEY = os.environ.get("EDGE_API_KEY", "").strip()

# Snapshot micro-server (strictly loopback 127.0.0.1:8001)
SNAPSHOT_BIND_HOST = "127.0.0.1"
SNAPSHOT_BIND_PORT = int(os.environ.get("EDGE_SNAPSHOT_PORT", "8001"))
SSD_MOUNT_POINT = Path(os.environ.get("EDGE_SSD_MOUNT", "/mnt/ssd"))
SSD_SNAPSHOT_DIR = SSD_MOUNT_POINT / "snapshots"
FALLBACK_SNAPSHOT_DIR = Path(
    os.environ.get("EDGE_FALLBACK_SNAPSHOT_DIR", "/var/lib/edge_guard/snapshots")
)
MAX_SNAPSHOT_FILES = 200

# Clipul incidentului: ultimele secunde stau doar în RAM; pe disc ajung numai când hub-ul cere un clip.
CLIP_PRE_SEC = max(0.0, min(30.0, float(os.environ.get("EDGE_CLIP_PRE_SEC", "10"))))
CLIP_POST_SEC = max(1.0, min(60.0, float(os.environ.get("EDGE_CLIP_POST_SEC", "20"))))
CLIP_FPS = max(1.0, min(10.0, float(os.environ.get("EDGE_CLIP_FPS", "5"))))
CLIP_JPEG_QUALITY = 60
MAX_CLIP_FILES = 20
SSD_CLIP_DIR = SSD_MOUNT_POINT / "clips"
FALLBACK_CLIP_DIR = Path(os.environ.get("EDGE_FALLBACK_CLIP_DIR", "/var/lib/edge_guard/clips"))
JPEG_QUALITY = 85
MAX_HTTP_BODY_BYTES = 8192
# Gestul de urgență se caută doar cât e cineva prin fața camerei (mișcare în ultimele secunde).
GESTURE_ACTIVE_SEC = 10.0
# Un gest netrimis (hub oprit o clipă) se mai încearcă atât; după aceea nu mai e de actualitate.
GESTURE_MAX_DELAY_SEC = 30.0
# Starea recunoașterii gestului, pentru /health: „disabled”, „unavailable”, „starting”, „running”, „off: …”
GESTURE_STATE: dict[str, Any] = {"watcher": None, "state": "disabled"}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# =============================================================================
# RPi4 Thermal & Undervoltage Auto-Throttling (Mecanică #30, fără IPC)
# =============================================================================

THERMAL_ZONE_PATH = Path("/sys/class/thermal/thermal_zone0/temp")


def read_cpu_temp_c() -> float | None:
    """Citește temperatura CPU din sysfs (/1000.0); degradează silențios la None pe sisteme fără sysfs."""
    try:
        raw = THERMAL_ZONE_PATH.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        return float(raw) / 1000.0
    except (OSError, ValueError):
        return None


def read_throttled_flags() -> int | None:
    """Citește flag-urile vcgencmd get_throttled (timeout 1.0s); degradează silențios la None dacă lipsește."""
    try:
        proc = subprocess.run(
            ["vcgencmd", "get_throttled"],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        if proc.returncode != 0 or "=" not in proc.stdout:
            return None
        hex_part = proc.stdout.split("=", 1)[1].strip()
        return int(hex_part, 16)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


class ThermalGuard:
    """Controlează FPS-ul de captură exclusiv prin sleep interval, cu histerezis termic (75°C / 68°C)."""

    def __init__(
        self,
        normal_fps: float = TARGET_FPS,
        degraded_fps: float = 1.5,
        check_interval_sec: float = 15.0,
    ) -> None:
        self.normal_fps = float(normal_fps)
        self.degraded_fps = float(degraded_fps)
        self.check_interval_sec = float(check_interval_sec)
        self.degraded: bool = False
        self.effective_fps: float = self.normal_fps
        self.cpu_temp_c: float | None = None
        self.throttled_flags: int | None = None
        self._last_check_mono: float | None = None

    def poll(self, now_mono: float | None = None) -> float:
        now = time.monotonic() if now_mono is None else float(now_mono)
        if (
            self._last_check_mono is not None
            and (now - self._last_check_mono) < self.check_interval_sec
        ):
            return self.effective_fps

        self._last_check_mono = now
        temp_c = read_cpu_temp_c()
        flags = read_throttled_flags()
        self.cpu_temp_c = round(temp_c, 1) if temp_c is not None else None
        self.throttled_flags = flags

        active_throttle = flags is not None and (flags & 0x7) != 0
        should_degrade = (temp_c is not None and temp_c >= 75.0) or active_throttle
        can_recover = (temp_c is None or temp_c <= 68.0) and (
            flags is None or (flags & 0x7) == 0
        )

        if not self.degraded and should_degrade:
            self.degraded = True
            self.effective_fps = self.degraded_fps
            logger.warning(
                "ThermalGuard DEGRADED -> %.1f FPS (cpu_temp_c=%s, throttled=%s).",
                self.effective_fps,
                self.cpu_temp_c,
                hex(flags) if flags is not None else None,
            )
        elif self.degraded and can_recover:
            self.degraded = False
            self.effective_fps = self.normal_fps
            logger.info(
                "ThermalGuard RECOVERED -> %.1f FPS (cpu_temp_c=%s, throttled=%s).",
                self.effective_fps,
                self.cpu_temp_c,
                hex(flags) if flags is not None else None,
            )

        return self.effective_fps


# =============================================================================
# Shared RAM Frame Buffer & Snapshot Writer (Lock-Protected)
# =============================================================================


class FrameBuffer:
    """Păstrează exclusiv ultimul frame în RAM protejat de threading.Lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._new_frame = threading.Condition(self._lock)
        self._encode_lock = threading.Lock()
        self._frame: np.ndarray | None = None
        self._captured_at: str | None = None
        self._seq = 0
        self._jpeg: bytes | None = None
        self._jpeg_seq = -1

    def update(self, frame: np.ndarray, timestamp_iso: str) -> None:
        copied = frame.copy()
        with self._new_frame:
            self._frame = copied
            self._captured_at = timestamp_iso
            self._seq += 1
            self._new_frame.notify_all()

    def get_jpeg(self, after: int | None = None, wait_sec: float = 0.0) -> tuple[bytes | None, int]:
        """JPEG-ul ultimului cadru, codat o singură dată per cadru oricâți clienți îl cer.

        Cu ``after`` așteaptă (cel mult ``wait_sec``) un cadru mai nou decât ``after``.
        """
        with self._new_frame:
            if after is not None and wait_sec > 0:
                self._new_frame.wait_for(lambda: self._seq > after, timeout=wait_sec)
            if self._frame is None:
                return None, 0
            frame, seq = self._frame, self._seq
        with self._encode_lock:
            if self._jpeg_seq == seq and self._jpeg is not None:
                return self._jpeg, seq
            # Cadrul stocat nu se mai modifică după update(), deci se poate coda fără lacăt.
            ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), LIVE_JPEG_QUALITY])
            if not ok:
                return None, seq
            self._jpeg, self._jpeg_seq = encoded.tobytes(), seq
            return self._jpeg, seq

    def latest(self) -> np.ndarray | None:
        """Ultimul cadru, fără copie: doar pentru citire (cadrul publicat nu se mai modifică)."""
        with self._lock:
            return self._frame

    def get_copy(self) -> tuple[np.ndarray | None, str | None]:
        with self._lock:
            if self._frame is None:
                return None, None
            return self._frame.copy(), self._captured_at


snapshot_io_lock = threading.Lock()


def resolve_snapshot_dir() -> Path:
    """Selectează /mnt/ssd/snapshots/ dacă /mnt/ssd e montat, altfel /var/lib/edge_guard/snapshots/."""
    if os.path.ismount(str(SSD_MOUNT_POINT)):
        try:
            os.makedirs(SSD_SNAPSHOT_DIR, exist_ok=True)
            return SSD_SNAPSHOT_DIR
        except OSError as exc:
            logger.warning("Nu s-a putut pregăti %s (%s); fallback pe SD.", SSD_SNAPSHOT_DIR, exc)

    os.makedirs(FALLBACK_SNAPSHOT_DIR, exist_ok=True)
    return FALLBACK_SNAPSHOT_DIR


def rotate_snapshots(directory: Path, max_files: int = MAX_SNAPSHOT_FILES, suffix: str = ".jpg") -> None:
    """Păstrează strict ultimele `max_files` fișiere cu extensia dată (șterge cele mai vechi)."""
    try:
        entries = [p for p in directory.iterdir() if p.is_file() and p.suffix.lower() == suffix]
    except OSError as exc:
        logger.warning("Eroare la listarea directorului snapshot %s: %s", directory, exc)
        return

    if len(entries) <= max_files:
        return

    entries.sort(key=lambda p: p.stat().st_mtime)
    excess = len(entries) - max_files
    for old_file in entries[:excess]:
        try:
            old_file.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Nu s-a putut șterge snapshot-ul vechi %s: %s", old_file, exc)


def save_latest_snapshot(buffer: FrameBuffer) -> tuple[bool, str]:
    """Salvează ultimul frame din RAM ca JPG, verifică cv2.imwrite() și aplică rotația de 200 fișiere."""
    frame, _captured_at = buffer.get_copy()
    if frame is None:
        return False, "Niciun frame disponibil încă în RAM."

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S_%f")[:-3]
    filename = f"snap_{stamp}_{secrets.token_hex(2)}.jpg"

    with snapshot_io_lock:
        candidate_dirs: list[Path] = []
        primary_dir = resolve_snapshot_dir()
        candidate_dirs.append(primary_dir)
        if primary_dir != FALLBACK_SNAPSHOT_DIR:
            candidate_dirs.append(FALLBACK_SNAPSHOT_DIR)

        last_err = "cv2.imwrite() a returnat False"
        for target_dir in candidate_dirs:
            try:
                os.makedirs(target_dir, exist_ok=True)
            except OSError as exc:
                last_err = f"os.makedirs eșuat pentru {target_dir}: {exc}"
                continue

            out_path = target_dir / filename
            try:
                written = bool(
                    cv2.imwrite(
                        str(out_path),
                        frame,
                        [int(cv2.IMWRITE_JPEG_QUALITY), JPEG_QUALITY],
                    )
                )
            except cv2.error as exc:
                written = False
                last_err = f"Eroare OpenCV imwrite: {exc}"

            if written and out_path.is_file() and out_path.stat().st_size > 0:
                rotate_snapshots(target_dir, MAX_SNAPSHOT_FILES)
                logger.info("Snapshot salvat: %s", out_path)
                return True, str(out_path)

            # Curăță eventualul fișier incomplet
            try:
                out_path.unlink(missing_ok=True)
            except OSError:
                pass
            logger.warning("cv2.imwrite() a eșuat pe %s; se încearcă fallback dacă există.", out_path)

        return False, last_err


# =============================================================================
# Clipul incidentului (pre-roll în RAM + câteva secunde după declanșare)
# =============================================================================


def resolve_clip_dir() -> Path:
    """/mnt/ssd/clips dacă SSD-ul e montat, altfel directorul de rezervă de pe card."""
    if os.path.ismount(str(SSD_MOUNT_POINT)):
        try:
            os.makedirs(SSD_CLIP_DIR, exist_ok=True)
            return SSD_CLIP_DIR
        except OSError as exc:
            logger.warning("Nu s-a putut pregăti %s (%s); fallback pe SD.", SSD_CLIP_DIR, exc)
    os.makedirs(FALLBACK_CLIP_DIR, exist_ok=True)
    return FALLBACK_CLIP_DIR


class ClipRecorder:
    """Ține în RAM ultimele `pre_sec` secunde (cadre JPEG, la `fps`) și, la cerere, salvează un clip:
    ce era în memorie + încă `post_sec` secunde. Clipul e o arhivă ZIP cu cadre `f_<index>_<ms>.jpg`
    (ms = timpul de la primul cadru) și un `clip.json` cu momentul declanșării."""

    def __init__(
        self,
        pre_sec: float = CLIP_PRE_SEC,
        post_sec: float = CLIP_POST_SEC,
        fps: float = CLIP_FPS,
        max_files: int = MAX_CLIP_FILES,
        key: bytes | None = None,
    ) -> None:
        # Cu o cheie, clipul ajunge pe disc doar criptat (AES-256-GCM, fișier .egc)
        self._key = key
        self.pre_sec = pre_sec
        self.post_sec = post_sec
        self.max_files = max_files
        self._min_gap = 0.9 / fps
        self._lock = threading.Lock()
        self._ring: deque[tuple[float, bytes]] = deque()
        self._last_add = float("-inf")
        self._active: dict[str, Any] | None = None

    def add(self, frame: np.ndarray, now_mono: float | None = None) -> None:
        """Apelat din bucla de captură la fiecare cadru; reține doar cât cere `fps`."""
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            if now - self._last_add < self._min_gap:
                return
            self._last_add = now
        ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), CLIP_JPEG_QUALITY])
        if not ok:
            return
        item = (now, encoded.tobytes())
        finished: dict[str, Any] | None = None
        with self._lock:
            self._ring.append(item)
            while self._ring and now - self._ring[0][0] > self.pre_sec:
                self._ring.popleft()
            if self._active is not None:
                self._active["frames"].append(item)
                if now >= self._active["until"]:
                    finished, self._active = self._active, None
        if finished is not None:
            threading.Thread(target=self._write, args=(finished,), name="clip-writer", daemon=True).start()

    def start(self, now_mono: float | None = None) -> tuple[str, float]:
        """Pornește un clip (sau întoarce clipul deja în curs). Întoarce (nume, secunde până e gata)."""
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self._active is None:
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
                self._active = {
                    "name": f"clip_{stamp}_{secrets.token_hex(3)}.{'egc' if self._key else 'zip'}",
                    "frames": list(self._ring),
                    "trigger": now,
                    "until": now + self.post_sec,
                    "started_at": utc_now_iso(),
                }
            return self._active["name"], max(0.0, self._active["until"] - now)

    def flush(self) -> None:
        """La oprirea serviciului: salvează ce s-a strâns pentru clipul în curs."""
        with self._lock:
            finished, self._active = self._active, None
        if finished is not None:
            self._write(finished)

    def _write(self, clip: dict[str, Any]) -> Path | None:
        frames: list[tuple[float, bytes]] = clip["frames"]
        if not frames:
            logger.warning("Clip %s fără cadre; nu se salvează.", clip["name"])
            return None
        first = frames[0][0]
        meta = {
            "triggered_at": clip["started_at"],
            "trigger_ms": int(round((clip["trigger"] - first) * 1000)),
            "duration_ms": int(round((frames[-1][0] - first) * 1000)),
            "frames": len(frames),
        }
        try:
            # Arhiva se construiește în RAM; JPEG-urile sunt deja comprimate, deci doar le împachetăm
            packed = io.BytesIO()
            with zipfile.ZipFile(packed, "w", zipfile.ZIP_STORED) as archive:
                archive.writestr("clip.json", json.dumps(meta))
                for index, (stamp, jpeg) in enumerate(frames):
                    archive.writestr(f"f_{index:05d}_{int(round((stamp - first) * 1000)):07d}.jpg", jpeg)
            data = packed.getvalue()
            if clip["name"].endswith(".egc"):
                data = encrypt_clip(self._key, clip["name"], data)
            with snapshot_io_lock:
                target_dir = resolve_clip_dir()
                out_path = target_dir / clip["name"]
                tmp_path = out_path.with_suffix(".part")
                tmp_path.write_bytes(data)
                os.replace(tmp_path, out_path)
                rotate_snapshots(target_dir, self.max_files, suffix=out_path.suffix)
        except OSError as exc:
            logger.warning("Clipul %s nu a putut fi salvat: %s", clip["name"], exc)
            return None
        logger.info("Clip salvat: %s (%d cadre, %.1f s)", out_path, len(frames), meta["duration_ms"] / 1000)
        return out_path


# =============================================================================
# Non-Blocking Hub Poster Thread (Timeout 1.5s, Never Blocks Capture Loop)
# =============================================================================


class VisionPoster:
    def __init__(self, url: str, api_key: str, stop_event: threading.Event) -> None:
        self.url = url
        self.api_key = api_key
        self.stop_event = stop_event
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
        self._gesture_lock = threading.Lock()
        self._pending_gesture: dict[str, Any] | None = None
        self._last_payload: dict[str, Any] | None = None
        self._signer = TelemetrySigner(url, api_key, "vision") if TelemetrySigner is not None and api_key else None
        self._thread = threading.Thread(target=self._worker, name="vision-hub-poster", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def flag_gesture(self, name: str, confidence: float) -> None:
        """Gest de urgență recunoscut: pleacă la hub cu primul raport, fără să poată fi înlocuit
        de un raport mai nou, și se reîncearcă dacă trimiterea eșuează."""
        with self._gesture_lock:
            self._pending_gesture = {
                "name": name,
                "confidence": max(0.0, min(1.0, float(confidence))),
                "at": time.monotonic(),
            }

    def _take_gesture(self) -> dict[str, Any] | None:
        with self._gesture_lock:
            gesture, self._pending_gesture = self._pending_gesture, None
        if gesture is not None and (time.monotonic() - gesture["at"]) > GESTURE_MAX_DELAY_SEC:
            logger.warning("Gestul de urgență nu a putut fi trimis la hub la timp; renunț.")
            return None
        return gesture

    def _restore_gesture(self, gesture: dict[str, Any]) -> None:
        with self._gesture_lock:
            if self._pending_gesture is None:
                self._pending_gesture = gesture

    def submit_latest(self, payload: dict[str, Any]) -> None:
        """Înlocuiește payload-ul neexpediat cu cel mai nou pentru a evita backpressure."""
        self._last_payload = payload
        try:
            self._queue.get_nowait()
        except queue.Empty:
            pass
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            pass

    def _worker(self) -> None:
        while not self.stop_event.is_set():
            payload: dict[str, Any] | None
            try:
                payload = self._queue.get(timeout=0.5)
            except queue.Empty:
                payload = None
            gesture = self._take_gesture()
            if payload is None:
                if gesture is None:
                    continue
                # Niciun raport în așteptare: gestul pleacă pe ultima stare cunoscută a camerei.
                payload = dict(
                    self._last_payload
                    or {"person_present": False, "motion_in_roi": False, "roi_id": ROI_ID, "confidence": 0.0}
                )
                payload["timestamp"] = utc_now_iso()
            if gesture is not None:
                payload = {
                    **payload,
                    "gesture": gesture["name"],
                    "gesture_confidence": gesture["confidence"],
                }

            body = json.dumps(payload).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            if self.api_key:
                headers["X-API-Key"] = self.api_key
            if self._signer is not None:
                headers.update(self._signer.headers(body))

            req = urllib.request.Request(
                url=self.url,
                data=body,
                method="POST",
                headers=headers,
            )
            try:
                with urllib.request.urlopen(req, timeout=HUB_POST_TIMEOUT_SEC) as resp:
                    _ = resp.read(256)
                if gesture is not None:
                    logger.warning("Gest de urgență trimis la hub (SOS).")
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and self._signer is not None:
                    self._signer.reset()  # hub repornit: următorul raport cere o sesiune nouă
                logger.warning("POST %s -> HTTP %d", self.url, exc.code)
                # 422 = hub mai vechi, care nu cunoaște câmpul de gest: reîncercarea nu ajută.
                if gesture is not None and exc.code != 422:
                    self._restore_gesture(gesture)
                    self.stop_event.wait(0.5)
            except Exception as exc:
                logger.warning("POST %s eșuat (timeout %.1fs): %s", self.url, HUB_POST_TIMEOUT_SEC, exc)
                if gesture is not None:
                    self._restore_gesture(gesture)
                    self.stop_event.wait(0.5)


# =============================================================================
# ROI Frame Differencing Detector (Pure RAM, 2-3 Frame Debounce)
# =============================================================================


class RoiMotionDetector:
    """Detector de mișcare în ROI bazat exclusiv pe frame differencing adaptiv.

    Notă / limitare:
    Metoda ``process()`` setează ``person_present = motion_in_roi = self.state_active``
    fără inferență ML de clasificare a persoanelor. Ambele câmpuri sunt menținute
    pentru a respecta contractul JSON din ``contracts/api_contract.json``.
    """

    def __init__(self) -> None:
        self._bg_float: np.ndarray | None = None
        self._on_streak: int = 0
        self._off_streak: int = 0
        self.state_active: bool = False
        self.raw_motion: bool = False  # mișcare în ultimul cadru analizat, înainte de debounce

    def process(self, frame: np.ndarray) -> tuple[bool, bool, float]:
        """Evaluează mișcarea în ROI; ``person_present`` este derivat doar din mișcare."""
        roi = frame[ROI_Y : ROI_Y + ROI_H, ROI_X : ROI_X + ROI_W]
        gray = cv2.cvtColor(roi, cv2.COLOR_BGR2GRAY)
        blurred = cv2.GaussianBlur(gray, (21, 21), 0)

        if self._bg_float is None:
            self._bg_float = blurred.astype("float32")
            return False, False, 0.0

        bg_uint8 = cv2.convertScaleAbs(self._bg_float)
        delta = cv2.absdiff(bg_uint8, blurred)
        _, thresh = cv2.threshold(delta, DIFF_PIXEL_THRESHOLD, 255, cv2.THRESH_BINARY)
        thresh = cv2.dilate(thresh, None, iterations=2)

        contours, _ = cv2.findContours(thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        total_area = sum(cv2.contourArea(c) for c in contours if cv2.contourArea(c) >= 150.0)

        # Adaptează fundalul mai lent când există mișcare, mai rapid în repaus
        alpha = 0.03 if total_area >= MIN_CONTOUR_AREA else BG_ALPHA
        cv2.accumulateWeighted(blurred, self._bg_float, alpha)

        raw_hit = total_area >= MIN_CONTOUR_AREA
        self.raw_motion = raw_hit
        if raw_hit:
            self._on_streak += 1
            self._off_streak = 0
            if not self.state_active and self._on_streak >= DEBOUNCE_ON_FRAMES:
                self.state_active = True
        else:
            self._off_streak += 1
            self._on_streak = 0
            if self.state_active and self._off_streak >= DEBOUNCE_OFF_FRAMES:
                self.state_active = False

        confidence = min(1.0, round(total_area / max(1.0, float(MIN_CONTOUR_AREA * 4)), 2))
        if self.state_active and confidence < 0.5:
            confidence = 0.5

        # Limitare documentată: fără clasificator ML, person_present reflectă doar mișcarea în ROI.
        person_present = self.state_active
        motion_in_roi = self.state_active
        return person_present, motion_in_roi, confidence


# =============================================================================
# Loopback Micro-HTTP Server (127.0.0.1:8001 -> POST /snapshot)
# =============================================================================


def create_snapshot_handler(
    buffer: FrameBuffer,
    thermal_guard: ThermalGuard | None = None,
    recorder: ClipRecorder | None = None,
) -> type[BaseHTTPRequestHandler]:
    class SnapshotHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            logger.debug("snapshot-http %s - " + fmt, self.address_string(), *args)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            route = self.path.split("?", 1)[0]
            if route == "/health":
                frame, captured_at = buffer.get_copy()
                health_payload: dict[str, Any] = {
                    "ok": True,
                    "has_frame": frame is not None,
                    "last_frame_at": captured_at,
                }
                if thermal_guard is not None:
                    health_payload["thermal_degraded"] = thermal_guard.degraded
                    health_payload["effective_fps"] = thermal_guard.effective_fps
                    health_payload["cpu_temp_c"] = thermal_guard.cpu_temp_c
                watcher = GESTURE_STATE.get("watcher")
                health_payload["gesture"] = watcher.status if watcher is not None else GESTURE_STATE["state"]
                self._send_json(200, health_payload)
                return
            if route == "/latest.jpg":
                after: int | None = None
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                for part in query.split("&"):
                    key, _, value = part.partition("=")
                    if key == "after" and value.isdigit():
                        after = int(value)
                try:
                    jpg_bytes, seq = buffer.get_jpeg(after, MAX_FRAME_WAIT_SEC)
                except cv2.error as exc:
                    self._send_json(500, {"ok": False, "error": f"Eroare codare JPEG: {exc}"})
                    return
                if jpg_bytes is None:
                    if seq == 0:
                        self._send_json(503, {"ok": False, "error": "Niciun frame disponibil încă în RAM."})
                    else:
                        self._send_json(500, {"ok": False, "error": "Codarea JPEG a eșuat."})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(jpg_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Seq", str(seq))
                self.end_headers()
                self.wfile.write(jpg_bytes)
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/snapshot", "/clip"):
                self._send_json(404, {"ok": False, "error": "Not found"})
                return

            # Citește corpul opțional cu limită strictă (nu folosim input-ul ca path!)
            try:
                content_len = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Header Content-Length invalid"})
                return
            if content_len < 0 or content_len > MAX_HTTP_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "Payload prea mare sau invalid"})
                return
            if content_len > 0:
                _ = self.rfile.read(content_len)

            if self.path == "/clip":
                if recorder is None:
                    self._send_json(503, {"ok": False, "error": "Înregistrarea de clipuri nu este pornită."})
                    return
                name, ready_in = recorder.start()
                self._send_json(200, {"ok": True, "name": name, "ready_in_sec": round(ready_in, 1)})
                return

            ok, result = save_latest_snapshot(buffer)
            if ok:
                self._send_json(200, {"ok": True, "path": result})
            else:
                self._send_json(503, {"ok": False, "error": result})

    return SnapshotHandler


# =============================================================================
# Main Capture Loop (picamera2 RGB888, 640x360 @ 3-5 FPS)
# =============================================================================


def main() -> int:
    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Semnal %d primit; oprire curată edge-vision...", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    frame_buffer = FrameBuffer()
    thermal_guard = ThermalGuard()
    detector = RoiMotionDetector()
    recorder_key: bytes | None = None
    if clip_key is not None:
        try:
            import cryptography  # noqa: F401

            recorder_key = clip_key(EDGE_API_KEY)
        except ImportError:
            logger.warning("Pachetul cryptography lipsește: clipurile se salvează necriptate.")
    recorder = ClipRecorder(key=recorder_key)
    poster = VisionPoster(HUB_VISION_URL, EDGE_API_KEY, stop_event)
    poster.start()

    # Gest de urgență (palmă ridicată spre cameră): analizat în fir separat, doar cât e mișcare în cadru.
    motion_seen_mono = [float("-inf")]
    gesture_watcher: Any = None
    if GestureWatcher is None:
        GESTURE_STATE["state"] = "unavailable"
        logger.warning("Recunoașterea gestului de urgență lipsește (edgeguard/gesture.py nu a putut fi încărcat).")
    elif not gesture_enabled():
        logger.info("Recunoașterea gestului de urgență este oprită din configurare (EDGE_GESTURE_SOS=0).")
    else:
        gesture_watcher = GestureWatcher(
            get_frame=frame_buffer.latest,
            on_gesture=lambda confidence: poster.flag_gesture(GESTURE_NAME, confidence),
            stop_event=stop_event,
            active=lambda: (time.monotonic() - motion_seen_mono[0]) < GESTURE_ACTIVE_SEC,
            logger=logger,
        )
        GESTURE_STATE["watcher"] = gesture_watcher
        gesture_watcher.start()

    # Pornește micro-serverul HTTP pe 127.0.0.1:8001 într-un thread dedicat
    http_server = ThreadingHTTPServer(
        (SNAPSHOT_BIND_HOST, SNAPSHOT_BIND_PORT),
        create_snapshot_handler(frame_buffer, thermal_guard=thermal_guard, recorder=recorder),
    )
    http_thread = threading.Thread(
        target=http_server.serve_forever,
        kwargs={"poll_interval": 0.5},
        name="snapshot-http-server",
        daemon=True,
    )
    http_thread.start()
    logger.info(
        "Micro-server snapshot activ pe http://%s:%d/snapshot (rotație max %d JPG).",
        SNAPSHOT_BIND_HOST,
        SNAPSHOT_BIND_PORT,
        MAX_SNAPSHOT_FILES,
    )

    picam2: Any = None
    try:
        if Picamera2 is None:
            raise RuntimeError(
                "Pachetul de sistem python3-picamera2 lipsește. Instalează-l prin apt pe Raspberry Pi 4."
            )
        picam2 = Picamera2()
        # În picamera2, RGB888 produce ordinea de octeți compatibilă direct cu OpenCV BGR
        video_cfg = picam2.create_video_configuration(
            main={"size": (FRAME_WIDTH, FRAME_HEIGHT), "format": "RGB888"},
            # Live până la LIVE_FPS; în lumină slabă senzorul poate coborî până la 3 FPS.
            controls={"FrameDurationLimits": (int(1_000_000 / LIVE_FPS), 333333)},
        )
        picam2.configure(video_cfg)
        picam2.start()
        logger.info(
            "Picamera2 pornită (%dx%d RGB888, live %.1f FPS, detecție %.1f FPS, ROI=%s [%d,%d %dx%d], debounce=%d/%d).",
            FRAME_WIDTH,
            FRAME_HEIGHT,
            LIVE_FPS,
            TARGET_FPS,
            ROI_ID,
            ROI_X,
            ROI_Y,
            ROI_W,
            ROI_H,
            DEBOUNCE_ON_FRAMES,
            DEBOUNCE_OFF_FRAMES,
        )

        last_sent_state: tuple[bool, bool] | None = None
        last_post_mono = 0.0
        next_detect_mono = 0.0

        while not stop_event.is_set():
            loop_start = time.monotonic()
            detect_fps = max(0.1, thermal_guard.poll())
            # Când e prea cald, și imaginea live coboară la ritmul redus al detecției.
            live_fps = detect_fps if thermal_guard.degraded else LIVE_FPS

            frame = picam2.capture_array("main")
            now_iso = utc_now_iso()
            frame_buffer.update(frame, now_iso)
            recorder.add(frame, loop_start)

            # Detecția de mișcare rulează doar la TARGET_FPS, nu la fiecare cadru live.
            if loop_start < next_detect_mono:
                sleep_for = 1.0 / live_fps - (time.monotonic() - loop_start)
                if sleep_for > 0:
                    stop_event.wait(sleep_for)
                continue
            next_detect_mono = max(next_detect_mono + 1.0 / detect_fps, loop_start)

            person_present, motion_in_roi, confidence = detector.process(frame)
            current_state = (person_present, motion_in_roi)
            now_mono = time.monotonic()
            if motion_in_roi or detector.raw_motion:
                motion_seen_mono[0] = now_mono

            state_changed = last_sent_state is None or current_state != last_sent_state
            keepalive_due = (now_mono - last_post_mono) >= KEEPALIVE_INTERVAL_SEC

            if state_changed or keepalive_due:
                payload = {
                    "person_present": person_present,
                    "motion_in_roi": motion_in_roi,
                    "roi_id": ROI_ID,
                    "confidence": confidence,
                    "timestamp": now_iso,
                }
                poster.submit_latest(payload)
                last_sent_state = current_state
                last_post_mono = now_mono

            frame_interval = 1.0 / live_fps
            elapsed = time.monotonic() - loop_start
            sleep_for = frame_interval - elapsed
            if sleep_for > 0:
                stop_event.wait(sleep_for)

    finally:
        stop_event.set()
        if gesture_watcher is not None:
            gesture_watcher.join(3.0)
        http_server.shutdown()
        http_server.server_close()
        recorder.flush()
        if picam2 is not None:
            try:
                picam2.stop()
                picam2.close()
            except Exception as exc:
                logger.warning("Eroare la închiderea picamera2: %s", exc)
        logger.info("edge-vision oprit curat.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
