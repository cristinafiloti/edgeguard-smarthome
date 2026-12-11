"""Gest de urgență în fața camerei: palmă deschisă, ridicată, cu privirea spre cameră → SOS.

Totul rulează local, pe Pi, cu OpenCV (`cv2.dnn`) — fără bibliotecă nouă și fără internet:

1. `cv2.FaceDetectorYN` (YuNet) caută o față întoarsă spre cameră („se uită la cameră”).
2. Lângă față se caută o mână (detector de palmă MediaPipe, 192x192).
3. Pentru mâna găsită se calculează cele 21 de puncte ale degetelor (MediaPipe Hand Landmark, 224x224).
4. Geometria punctelor decide: palma e deschisă, cu degetele în sus, ridicată la nivelul umerilor sau
   mai sus și întoarsă cu fața (nu cu dosul) spre cameră.
5. Gestul trebuie ținut ~2 secunde (`GestureHold`), ca un salut scurt să nu pornească alarma.

Modelele (.onnx) vin din OpenCV Zoo (licență Apache-2.0); pre- și post-procesarea sunt rescrise după
exemplele de acolo (`mp_palmdet.py`, `mp_handpose.py`). Imaginea nu părăsește procesul camerei.
"""

from __future__ import annotations

import math
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import cv2
import numpy as np

PALM_MODEL = "palm_detection_mediapipe_2023feb.onnx"
HAND_MODEL = "handpose_estimation_mediapipe_2023feb.onnx"
FACE_MODEL = "face_detection_yunet_2023mar.onnx"
MODEL_FILES = (PALM_MODEL, HAND_MODEL, FACE_MODEL)

GESTURE_NAME = "sos_palm"

PALM_INPUT = 192
HAND_INPUT = 224
FACE_INPUT_W = 480  # fața se caută pe cadrul micșorat la această lățime

# Indicii punctelor MediaPipe Hands
WRIST = 0
THUMB = (1, 2, 3, 4)
FINGERS = ((5, 6, 7, 8), (9, 10, 11, 12), (13, 14, 15, 16), (17, 18, 19, 20))  # arătător..degetul mic
INDEX_MCP, MIDDLE_MCP, PINKY_MCP = 5, 9, 17


def _env_float(name: str, default: float, low: float, high: float) -> float:
    try:
        value = float(os.environ.get(name, "").strip() or default)
    except ValueError:
        value = default
    if not math.isfinite(value):
        value = default
    return max(low, min(high, value))


def gesture_enabled() -> bool:
    return os.environ.get("EDGE_GESTURE_SOS", "1").strip().lower() not in ("0", "false", "no", "off")


def default_model_dir() -> Path:
    override = os.environ.get("EDGE_GESTURE_MODEL_DIR", "").strip()
    if override:
        return Path(override)
    return Path(__file__).resolve().parent.parent / "models" / "gesture"


def missing_models(model_dir: Path) -> list[str]:
    return [name for name in MODEL_FILES if not (model_dir / name).is_file()]


# =============================================================================
# Praguri (o singură sursă; testele le folosesc pe aceleași)
# =============================================================================

FACE_SCORE_MIN = 0.6
FACE_MIN_PX = 18.0  # sub atât fața e prea departe ca mâna să mai fie lizibilă
FACE_NOSE_RATIO = (0.12, 0.88)  # nasul între ochi (0,5 = drept în față; peste 1 = profil)
FACE_EYE_SPAN_MIN = 0.22  # distanța dintre ochi / lățimea feței
MAX_FACES = 2

PALM_SCORE_MIN = 0.5
PALM_NMS_IOU = 0.3
MAX_PALMS = 3
HAND_CONF_MIN = 0.6

# Unghiul din articulația de mijloc: arătătorul și mijlociul trebuie întinse; inelarul și degetul
# mic pot rămâne ușor îndoite (mână relaxată, artrită), iar unul dintre ele poate lipsi de tot.
FINGER_STRAIGHT_DEG = (150.0, 150.0, 130.0, 130.0)
FINGER_REACH = 1.15  # vârful e mai departe de încheietură decât articulația de mijloc
MIN_FINGERS = 3
# Degetul mare nu trebuie desfăcut, doar să nu fie strâns peste palmă: distanța vârfului față de baza
# degetului mic, raportată la cea a articulației lui (strâns peste palmă ≈ 0,5–0,7; lipit de arătător ≈ 1).
THUMB_FOLDED_RATIO = 0.85
HANDEDNESS_SURE = 0.3  # |etichetă − 0,5| de la care eticheta stânga/dreapta a modelului e de încredere
UP_MAX_DEG = 40.0  # înclinarea mâinii față de verticală
PALM_WIDTH_MIN = 0.5  # lățimea palmei / lungimea ei: sub atât mâna e văzută pe muchie
HAND_TO_FACE = (0.22, 2.4)  # mărimea mâinii față de a feței (aceeași persoană)
RAISED_BELOW_CHIN = 1.0  # încheietura cel mult atât (în înălțimi de față) sub bărbie
SIDE_CLEAR = 0.45  # sub atât (în lățimi de față) mâna e în dreptul feței: partea nu mai spune care mână e


@dataclass
class Face:
    x: float
    y: float
    w: float
    h: float
    score: float
    frontal: bool

    @property
    def cx(self) -> float:
        return self.x + self.w / 2.0

    @property
    def cy(self) -> float:
        return self.y + self.h / 2.0

    @property
    def bottom(self) -> float:
        return self.y + self.h


@dataclass
class HandVerdict:
    ok: bool
    reason: str  # „ok” sau primul criteriu picat (pentru jurnal și reglaj)
    fingers_extended: int = 0
    thumb_extended: bool = False
    tilt_deg: float = 180.0
    palm_width_ratio: float = 0.0
    palm_side: str = "unknown"  # „palm”, „back” sau „unknown”
    size_ratio: float = 0.0
    confidence: float = 0.0


@dataclass
class GestureFrame:
    """Rezultatul unui cadru analizat."""

    positive: bool = False
    confidence: float = 0.0
    faces: int = 0
    frontal_faces: int = 0
    palms: int = 0
    reason: str = "no_face"
    elapsed_ms: float = 0.0
    rotation: int = 0  # 0 = cadrul normal; 1 sau 3 = găsit pe cadrul rotit (persoană întinsă)
    # Mâinile care fac gestul: (x, y) al încheieturii, mărimea mâinii și încrederea, pentru urmărire
    hands: list[tuple[float, float, float, float]] = field(default_factory=list)
    details: list[dict[str, Any]] = field(default_factory=list)


# =============================================================================
# Geometrie (fără model; testabilă cu puncte sintetice)
# =============================================================================


def _angle_deg(a: np.ndarray, b: np.ndarray, c: np.ndarray) -> float:
    """Unghiul din b format de segmentele b→a și b→c."""
    v1 = a - b
    v2 = c - b
    n1 = float(np.linalg.norm(v1))
    n2 = float(np.linalg.norm(v2))
    if n1 < 1e-6 or n2 < 1e-6:
        return 0.0
    cos = float(np.dot(v1, v2)) / (n1 * n2)
    return math.degrees(math.acos(max(-1.0, min(1.0, cos))))


def is_frontal_face(row: np.ndarray) -> bool:
    """Rând YuNet: x, y, w, h, ochi drept (x, y), ochi stâng, nas, colțurile gurii, scor.

    Fața e socotită întoarsă spre cameră dacă nasul cade între ochi, măsurat de-a lungul liniei
    ochilor (ca un cap înclinat pe umăr să nu pară întors într-o parte)."""
    w = float(row[2])
    if w <= 1.0:
        return False
    eye_a = np.array([float(row[4]), float(row[5])])
    eye_b = np.array([float(row[6]), float(row[7])])
    nose = np.array([float(row[8]), float(row[9])])
    axis = eye_b - eye_a
    span = float(np.linalg.norm(axis))
    if span / w < FACE_EYE_SPAN_MIN:
        return False
    ratio = float(np.dot(nose - eye_a, axis)) / (span * span)
    low, high = FACE_NOSE_RATIO
    return low <= ratio <= high


def classify_hand(
    points: np.ndarray,
    face: Face,
    handedness: float | None = None,
    hand_conf: float = 1.0,
) -> HandVerdict:
    """Decide dacă cele 21 de puncte (coordonate de cadru, y în jos) descriu gestul de urgență."""
    pts = np.asarray(points, dtype=np.float64).reshape(21, -1)[:, :2]
    wrist = pts[WRIST]
    hand_len = float(np.linalg.norm(pts[MIDDLE_MCP] - wrist))
    if hand_len < 3.0:
        return HandVerdict(False, "hand_too_small")

    open_fingers: list[bool] = []
    for (mcp, pip, _dip, tip), min_deg in zip(FINGERS, FINGER_STRAIGHT_DEG):
        straight = _angle_deg(pts[mcp], pts[pip], pts[tip]) >= min_deg
        reach = np.linalg.norm(pts[tip] - wrist) >= FINGER_REACH * np.linalg.norm(pts[pip] - wrist)
        open_fingers.append(bool(straight and reach))
    extended = sum(open_fingers)
    hand_open = extended >= MIN_FINGERS and open_fingers[0] and open_fingers[1]
    _cmc, t_mcp, _t_ip, t_tip = THUMB
    thumb_extended = float(np.linalg.norm(pts[t_tip] - pts[PINKY_MCP])) >= THUMB_FOLDED_RATIO * float(
        np.linalg.norm(pts[t_mcp] - pts[PINKY_MCP])
    )

    up = pts[MIDDLE_MCP] - wrist
    tilt = math.degrees(math.atan2(abs(float(up[0])), -float(up[1])))  # 0 = drept în sus, 180 = în jos
    palm_w = float(np.linalg.norm(pts[INDEX_MCP] - pts[PINKY_MCP])) / hand_len
    size_ratio = hand_len / max(1.0, face.h)

    # Palmă sau dosul mâinii: sensul în care se înșiră degetele (arătător → degetul mic), comparat cu
    # care mână este. Care mână: eticheta modelului când e sigură (o dă după aspect, deci merge și cu
    # mâna dusă peste corp); altfel, partea feței pe care e ridicată (dreapta persoanei = stânga imaginii).
    cross = float(
        (pts[INDEX_MCP][0] - wrist[0]) * (pts[PINKY_MCP][1] - wrist[1])
        - (pts[INDEX_MCP][1] - wrist[1]) * (pts[PINKY_MCP][0] - wrist[0])
    )
    hand_cx = float(np.mean(pts[[WRIST, INDEX_MCP, MIDDLE_MCP, PINKY_MCP], 0]))
    side = (hand_cx - face.cx) / max(1.0, face.w)
    palm_side = "unknown"
    if abs(cross) > 1e-6:
        if handedness is not None and abs(handedness - 0.5) >= HANDEDNESS_SURE:
            palm_side = "palm" if (cross > 0) == (handedness < 0.5) else "back"
        elif abs(side) >= SIDE_CLEAR:
            palm_side = "palm" if (cross > 0) == (side > 0) else "back"

    verdict = HandVerdict(
        ok=False,
        reason="ok",
        fingers_extended=extended,
        thumb_extended=bool(thumb_extended),
        tilt_deg=round(tilt, 1),
        palm_width_ratio=round(palm_w, 2),
        palm_side=palm_side,
        size_ratio=round(size_ratio, 2),
    )
    low, high = HAND_TO_FACE
    if not hand_open:
        verdict.reason = "fingers_not_open"
    elif not thumb_extended:
        verdict.reason = "thumb_folded"
    elif tilt > UP_MAX_DEG:
        verdict.reason = "not_pointing_up"
    elif palm_w < PALM_WIDTH_MIN:
        verdict.reason = "edge_on"
    elif not (low <= size_ratio <= high):
        verdict.reason = "size_mismatch"
    elif float(wrist[1]) > face.bottom + RAISED_BELOW_CHIN * face.h:
        verdict.reason = "not_raised"
    elif palm_side == "back":
        verdict.reason = "back_of_hand"
    else:
        verdict.ok = True
        tilt_score = 1.0 - tilt / (2.0 * UP_MAX_DEG)
        verdict.confidence = round(max(0.0, min(1.0, 0.5 * float(hand_conf) + 0.5 * tilt_score)), 2)
    return verdict


class GestureHold:
    """Filtru în timp: gestul contează doar dacă e ținut, și pornește o singură dată pe ridicare."""

    def __init__(self, hold_sec: float = 2.0, gap_sec: float = 0.9, rearm_sec: float = 4.0, min_hits: int = 4) -> None:
        self.hold_sec = hold_sec
        self.gap_sec = gap_sec
        self.rearm_sec = rearm_sec
        self.min_hits = min_hits
        self._first: float | None = None
        self._last: float | None = None
        self._hits = 0
        self._fired = False

    @property
    def fired(self) -> bool:
        """Gestul a declanșat și mâna nu a fost încă lăsată jos."""
        return self._fired

    @property
    def progress(self) -> float:
        """0..1: cât din timpul de ținere s-a scurs (pentru afișaj)."""
        if self._fired:
            return 1.0
        if self._first is None or self._last is None:
            return 0.0
        return max(0.0, min(1.0, (self._last - self._first) / max(0.1, self.hold_sec)))

    def update(self, positive: bool, now: float) -> bool:
        """Întoarce True o singură dată, în clipa în care gestul a fost ținut destul."""
        if self._last is not None and now < self._last:  # ceas dat înapoi: o ia de la capăt
            self.reset()
        if positive:
            if self._first is None or self._last is None or (now - self._last) > self.gap_sec:
                if self._fired and self._last is not None and (now - self._last) <= self.rearm_sec:
                    self._last = now  # aceeași ridicare, cu o pauză scurtă: nu repornește alarma
                    return False
                self._first = now
                self._hits = 0
                self._fired = False
            self._last = now
            self._hits += 1
            if not self._fired and self._hits >= self.min_hits and (now - self._first) >= self.hold_sec:
                self._fired = True
                return True
            return False
        if self._last is not None:
            idle = now - self._last
            if self._fired:
                if idle > self.rearm_sec:
                    self.reset()
            elif idle > self.gap_sec:
                self.reset()
        return False

    def reset(self) -> None:
        self._first = None
        self._last = None
        self._hits = 0
        self._fired = False


# =============================================================================
# Modelele
# =============================================================================


def palm_anchors() -> np.ndarray:
    """Ancorele detectorului de palmă (192x192): grilă 24x24 cu 2 ancore, apoi 12x12 cu 6."""
    out: list[tuple[float, float]] = []
    for grid, per_cell in ((24, 2), (12, 6)):
        for y in range(grid):
            for x in range(grid):
                out.extend([((x + 0.5) / grid, (y + 0.5) / grid)] * per_cell)
    return np.asarray(out, dtype=np.float32)


class SosGestureDetector:
    """Analizează un cadru BGR și spune dacă cineva face gestul de urgență."""

    def __init__(self, model_dir: Path | None = None, threads: int | None = None) -> None:
        self.model_dir = Path(model_dir) if model_dir is not None else default_model_dir()
        missing = missing_models(self.model_dir)
        if missing:
            raise FileNotFoundError(f"Lipsesc modelele de gest din {self.model_dir}: {', '.join(missing)}")
        if threads is not None:
            cv2.setNumThreads(max(1, int(threads)))
        self._palm = cv2.dnn.readNet(str(self.model_dir / PALM_MODEL))
        self._hand = cv2.dnn.readNet(str(self.model_dir / HAND_MODEL))
        self._palm_out = self._palm.getUnconnectedOutLayersNames()
        self._hand_out = self._hand.getUnconnectedOutLayersNames()
        self._anchors = palm_anchors()
        self._face_nets: dict[tuple[int, int], Any] = {}
        self._rot_hint: int | None = None
        self._rot_next = 1

    # ------------------------------------------------------------------ fața
    def detect_faces(self, frame: np.ndarray) -> list[Face]:
        h, w = frame.shape[:2]
        scale = min(1.0, FACE_INPUT_W / float(max(w, h)))
        size = (max(32, int(round(w * scale))), max(32, int(round(h * scale))))
        small = frame if scale == 1.0 else cv2.resize(frame, size, interpolation=cv2.INTER_AREA)
        net = self._face_nets.get(size)
        if net is None:
            if len(self._face_nets) >= 4:  # cadre de mărimi neașteptate: nu ține detectoare la nesfârșit
                self._face_nets.clear()
            net = cv2.FaceDetectorYN.create(str(self.model_dir / FACE_MODEL), "", size, FACE_SCORE_MIN, 0.3, 20)
            self._face_nets[size] = net
        _, rows = net.detect(small)
        faces: list[Face] = []
        if rows is None:
            return faces
        for row in rows:
            row = np.asarray(row, dtype=np.float64)
            fw, fh = row[2] / scale, row[3] / scale
            if min(fw, fh) < FACE_MIN_PX:
                continue
            faces.append(
                Face(
                    x=float(row[0] / scale),
                    y=float(row[1] / scale),
                    w=float(fw),
                    h=float(fh),
                    score=float(row[14]),
                    frontal=is_frontal_face(row),
                )
            )
        faces.sort(key=lambda f: f.w * f.h, reverse=True)
        return faces

    # ----------------------------------------------------------------- palma
    @staticmethod
    def search_region(face: Face, frame_w: int, frame_h: int) -> tuple[int, int, int, int]:
        """Pătratul din jurul feței în care poate fi o mână ridicată (x1, y1, x2, y2, tăiat la cadru)."""
        side = max(96.0, 7.0 * face.h)
        cx = face.cx
        cy = face.cy - 0.3 * face.h
        x1 = int(max(0, math.floor(cx - side / 2)))
        y1 = int(max(0, math.floor(cy - side / 2)))
        x2 = int(min(frame_w, math.ceil(cx + side / 2)))
        y2 = int(min(frame_h, math.ceil(cy + side / 2)))
        return x1, y1, x2, y2

    def detect_palms(self, region: np.ndarray) -> np.ndarray:
        """Palmele din regiune: rânduri [x1, y1, x2, y2, 7 puncte (x, y), scor], în coordonatele regiunii."""
        h, w = region.shape[:2]
        if h < 8 or w < 8:
            return np.empty((0, 19), dtype=np.float32)
        ratio = PALM_INPUT / float(max(h, w))
        new_w, new_h = max(1, int(w * ratio)), max(1, int(h * ratio))
        resized = cv2.resize(region, (new_w, new_h), interpolation=cv2.INTER_AREA if ratio < 1 else cv2.INTER_LINEAR)
        left = (PALM_INPUT - new_w) // 2
        top = (PALM_INPUT - new_h) // 2
        canvas = np.zeros((PALM_INPUT, PALM_INPUT, 3), dtype=np.uint8)
        canvas[top : top + new_h, left : left + new_w] = resized
        blob = cv2.cvtColor(canvas, cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
        self._palm.setInput(blob[np.newaxis])
        outputs = self._palm.forward(self._palm_out)
        raw = next(o for o in outputs if o.shape[-1] == 18)[0]
        logits = next(o for o in outputs if o.shape[-1] == 1)[0, :, 0].astype(np.float64)
        scores = 1.0 / (1.0 + np.exp(-np.clip(logits, -50.0, 50.0)))
        keep = np.flatnonzero(scores >= PALM_SCORE_MIN)
        if keep.size == 0:
            return np.empty((0, 19), dtype=np.float32)
        raw = raw[keep].astype(np.float32)
        scores = scores[keep]
        anchors = self._anchors[keep]
        centers = raw[:, 0:2] / PALM_INPUT + anchors
        sizes = raw[:, 2:4] / PALM_INPUT
        boxes = np.concatenate([centers - sizes / 2, centers + sizes / 2], axis=1) * PALM_INPUT
        marks = (raw[:, 4:18].reshape(-1, 7, 2) / PALM_INPUT + anchors[:, None, :]) * PALM_INPUT
        xywh = np.concatenate([boxes[:, 0:2], boxes[:, 2:4] - boxes[:, 0:2]], axis=1)
        picked = cv2.dnn.NMSBoxes(xywh.tolist(), scores.tolist(), PALM_SCORE_MIN, PALM_NMS_IOU)
        picked = np.asarray(picked, dtype=np.int64).reshape(-1)[:MAX_PALMS]
        if picked.size == 0:
            return np.empty((0, 19), dtype=np.float32)
        offset = np.array([left, top], dtype=np.float32)
        boxes = (boxes[picked].reshape(-1, 2, 2) - offset) / ratio
        marks = (marks[picked] - offset) / ratio
        return np.concatenate(
            [boxes.reshape(-1, 4), marks.reshape(-1, 14), scores[picked].reshape(-1, 1)], axis=1
        ).astype(np.float32)

    # --------------------------------------------------------------- degetele
    def hand_landmarks(self, image: np.ndarray, palm: np.ndarray) -> tuple[np.ndarray, float, float] | None:
        """Cele 21 de puncte ale mâinii (coordonatele imaginii), scorul și eticheta stânga/dreapta."""
        marks = np.asarray(palm[4:18], dtype=np.float64).reshape(7, 2)
        base, middle = marks[0], marks[2]
        # Rotește mâna cu degetele în sus, cum a fost antrenat modelul de puncte.
        radians = math.pi / 2 - math.atan2(-(middle[1] - base[1]), middle[0] - base[0])
        radians -= 2 * math.pi * math.floor((radians + math.pi) / (2 * math.pi))
        angle = math.degrees(radians)
        pivot = marks.mean(axis=0)
        rot = cv2.getRotationMatrix2D((float(pivot[0]), float(pivot[1])), angle, 1.0)
        turned = marks @ rot[:, :2].T + rot[:, 2]
        lo, hi = turned.min(axis=0), turned.max(axis=0)
        wh = hi - lo
        side = float(3.0 * max(wh[0], wh[1]))
        if side < 8.0:
            return None
        center = (lo + hi) / 2 + np.array([0.0, -0.4 * wh[1]])
        scale = HAND_INPUT / side
        crop = np.array(
            [[scale, 0.0, -scale * (center[0] - side / 2)], [0.0, scale, -scale * (center[1] - side / 2)]]
        )
        full = crop[:, :2] @ rot  # imagine → decupajul rotit de 224x224
        full[:, 2] += crop[:, 2]
        patch = cv2.warpAffine(image, full, (HAND_INPUT, HAND_INPUT), flags=cv2.INTER_LINEAR)
        blob = cv2.cvtColor(patch, cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
        self._hand.setInput(blob[np.newaxis])
        outputs = dict(zip(self._hand_out, self._hand.forward(self._hand_out)))
        if "Identity" in outputs and "Identity_1" in outputs and "Identity_2" in outputs:
            lm, conf, handed = outputs["Identity"], outputs["Identity_1"], outputs["Identity_2"]
        else:  # ordinea din exemplul OpenCV Zoo
            lm, conf, handed = list(outputs.values())[:3]
        conf_value = float(np.asarray(conf).reshape(-1)[0])
        if conf_value < HAND_CONF_MIN:
            return None
        pts = np.asarray(lm, dtype=np.float64).reshape(21, 3)[:, :2]
        back = cv2.invertAffineTransform(full)
        pts = pts @ back[:, :2].T + back[:, 2]
        return pts, conf_value, float(np.asarray(handed).reshape(-1)[0])

    # ------------------------------------------------------------------ cadrul
    @staticmethod
    def owner_face(points: np.ndarray, faces: list[Face]) -> Face | None:
        """A cui e mâna: fața cu pieptul cel mai aproape de încheietură, dintre cele de mărime potrivită."""
        if not faces:
            return None
        wrist = points[WRIST]
        hand_len = float(np.linalg.norm(points[MIDDLE_MCP] - wrist))
        low, high = HAND_TO_FACE

        def chest_distance(face: Face) -> float:
            return float(np.hypot(wrist[0] - face.cx, wrist[1] - (face.bottom + 0.5 * face.h)))

        fitting = [f for f in faces if low <= hand_len / max(1.0, f.h) <= high]
        return min(fitting or faces, key=chest_distance)

    def _analyse(self, frame: np.ndarray) -> GestureFrame:
        out = GestureFrame()
        frame_h, frame_w = frame.shape[:2]
        faces = self.detect_faces(frame)
        out.faces = len(faces)
        frontal = [f for f in faces if f.frontal][:MAX_FACES]
        out.frontal_faces = len(frontal)
        if not faces:
            out.reason = "no_face"
            return out
        if not frontal:
            out.reason = "face_turned_away"
            return out

        # 1. Toate mâinile din jurul fețelor întoarse spre cameră, fiecare o singură dată
        best_reason = "no_hand"
        hands: list[tuple[np.ndarray, float, float]] = []
        for face in frontal:
            x1, y1, x2, y2 = self.search_region(face, frame_w, frame_h)
            region = frame[y1:y2, x1:x2]
            palms = self.detect_palms(region)
            out.palms += len(palms)
            for palm in palms:
                found = self.hand_landmarks(region, palm)
                if found is None:
                    best_reason = "hand_unclear"
                    continue
                pts, conf, handed = found
                pts = pts + np.array([x1, y1], dtype=np.float64)
                size = float(np.linalg.norm(pts[MIDDLE_MCP] - pts[WRIST]))
                same = next(
                    (i for i, (other, _c, _h) in enumerate(hands) if np.linalg.norm(other[WRIST] - pts[WRIST]) < 0.6 * size),
                    None,
                )
                if same is None:
                    hands.append((pts, conf, handed))
                elif conf > hands[same][1]:
                    hands[same] = (pts, conf, handed)

        # 2. Fiecare mână e judecată o singură dată, față de persoana căreia îi aparține
        for pts, conf, handed in hands:
            owner = self.owner_face(pts, faces)
            assert owner is not None
            if owner.frontal:
                verdict = classify_hand(pts, owner, handedness=handed, hand_conf=conf)
            else:
                verdict = HandVerdict(False, "owner_not_looking")
            out.details.append(
                {
                    "reason": verdict.reason,
                    "fingers": verdict.fingers_extended,
                    "thumb": verdict.thumb_extended,
                    "tilt": verdict.tilt_deg,
                    "palm_w": verdict.palm_width_ratio,
                    "side": verdict.palm_side,
                    "size": verdict.size_ratio,
                    "hand_conf": round(conf, 2),
                    "handedness": round(handed, 2),
                    "points": pts,
                    "face": owner,
                }
            )
            if verdict.ok:
                out.positive = True
                out.confidence = max(out.confidence, verdict.confidence)
                out.hands.append(
                    (
                        float(pts[WRIST][0]),
                        float(pts[WRIST][1]),
                        float(np.linalg.norm(pts[MIDDLE_MCP] - pts[WRIST])),
                        verdict.confidence,
                    )
                )
            else:
                best_reason = verdict.reason
        out.reason = "ok" if out.positive else best_reason
        return out

    def process(self, frame: np.ndarray) -> GestureFrame:
        started = time.perf_counter()
        if frame is None or frame.ndim != 3 or frame.shape[2] != 3:
            return GestureFrame(reason="bad_frame")
        out = self._analyse(frame)
        if out.frontal_faces == 0:
            # Nicio față „în picioare” întoarsă spre cameră: poate persoana e întinsă (pe jos, în pat).
            # Se încearcă și cadrul rotit cu 90°, câte o parte pe rând; odată găsită, se rămâne pe ea.
            turn = self._rot_hint if self._rot_hint is not None else self._rot_next
            if self._rot_hint is None:
                self._rot_next = 3 if self._rot_next == 1 else 1
            turned = self._analyse(np.ascontiguousarray(np.rot90(frame, turn)))
            if turned.frontal_faces:
                turned.rotation = turn
                self._rot_hint = turn
                out = turned
            else:
                self._rot_hint = None
        else:
            self._rot_hint = None
        out.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return out


class GestureTracker:
    """Ține socoteala gestului pentru fiecare mână în parte (după locul ei în cadru).

    - Fiecare mână are propriul `GestureHold`: două persoane nu își amestecă timpii, iar o mână care
      a declanșat deja nu o blochează pe alta.
    - O „mână” care rămâne ridicată fără întrerupere peste `STATIC_AFTER_SEC` după ce a declanșat e
      socotită imagine (tablou, afiș, televizor pe pauză): nu mai declanșează, nici dacă detecția ei
      pâlpâie, până nu dispare de tot pentru `STATIC_FORGET_SEC`.
    """

    STATIC_AFTER_SEC = 45.0
    STATIC_FORGET_SEC = 20.0

    def __init__(self, hold_sec: float = 2.0, gap_sec: float = 0.9, rearm_sec: float = 4.0, min_hits: int = 4) -> None:
        self.hold_sec = hold_sec
        self.gap_sec = gap_sec
        self.rearm_sec = rearm_sec
        self.min_hits = min_hits
        self.tracks: list[dict[str, Any]] = []

    def update(self, hands: list[tuple[float, float, float, float]], now: float) -> float | None:
        """Primește mâinile care fac gestul în cadrul curent; întoarce încrederea dacă una tocmai a
        fost ținută destul (o singură dată pe ridicare), altfel None."""
        fired: float | None = None
        seen: set[int] = set()
        for x, y, size, conf in hands:
            track = None
            best = float("inf")
            for cand in self.tracks:
                if id(cand) in seen:
                    continue
                dist = float(np.hypot(x - cand["x"], y - cand["y"]))
                if dist < 1.5 * max(size, cand["size"]) and dist < best:
                    track, best = cand, dist
            if track is None:
                track = {
                    "hold": GestureHold(self.hold_sec, self.gap_sec, self.rearm_sec, self.min_hits),
                    "fired_at": None,
                    "static": False,
                }
                self.tracks.append(track)
            seen.add(id(track))
            track.update(x=x, y=y, size=size, last=now)
            hold: GestureHold = track["hold"]
            hold.gap_sec = self.gap_sec
            if hold.update(True, now) and not track["static"]:
                track["fired_at"] = now
                fired = conf if fired is None else max(fired, conf)
            elif hold.fired and track["fired_at"] is not None and (now - track["fired_at"]) > self.STATIC_AFTER_SEC:
                track["static"] = True
        kept: list[dict[str, Any]] = []
        for track in self.tracks:
            if id(track) not in seen:
                track["hold"].gap_sec = self.gap_sec
                track["hold"].update(False, now)
            idle = now - track["last"]
            limit = self.STATIC_FORGET_SEC if track["static"] else max(self.rearm_sec, self.gap_sec) + 1.0
            if 0 <= idle <= limit:
                kept.append(track)
        self.tracks = kept
        return fired


# =============================================================================
# Firul care urmărește camera
# =============================================================================


class GestureWatcher:
    """Analizează periodic ultimul cadru al camerei și anunță o singură dată gestul ținut.

    Rulează în propriul fir, ca detecția (zeci de milisecunde) să nu încetinească imaginea live.
    `get_frame()` întoarce ultimul cadru BGR (sau None); `on_gesture(confidence)` e chemat la gest.
    `active()` spune dacă e cineva prin cadru (mișcare în ultimele secunde): atunci, sau cât timp se
    vede o față întoarsă spre cameră, analiza merge la ritmul întreg; altfel doar o verificare rară.
    """

    WATCH_INTERVAL_SEC = 1.0  # o față în cadru, dar nicio mișcare: o analiză pe secundă ajunge
    IDLE_INTERVAL_SEC = 2.0  # nimeni în cadru
    FACE_SUSTAIN_SEC = 8.0
    MAX_GAP_SEC = 3.0

    def __init__(
        self,
        get_frame: Callable[[], np.ndarray | None],
        on_gesture: Callable[[float], None],
        stop_event: threading.Event,
        active: Callable[[], bool] | None = None,
        detector: SosGestureDetector | None = None,
        logger: Any = None,
    ) -> None:
        self.get_frame = get_frame
        self.on_gesture = on_gesture
        self.stop_event = stop_event
        self.active = active or (lambda: True)
        self.logger = logger
        self.fps = _env_float("EDGE_GESTURE_FPS", 3.0, 1.0, 6.0)
        self.hold = GestureTracker(hold_sec=_env_float("EDGE_GESTURE_HOLD_SEC", 2.0, 0.5, 10.0))
        self.detector = detector
        self.last: GestureFrame | None = None
        self.status = "starting"  # „running” sau „off: motiv” (apare în /health al camerei)
        self._base_gap = self.hold.gap_sec
        self._face_seen = float("-inf")
        self._last_frame: np.ndarray | None = None
        self._last_step: float | None = None
        self._thread = threading.Thread(target=self._run, name="gesture-watcher", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def join(self, timeout: float = 2.0) -> None:
        """La oprire: așteaptă ieșirea firului din OpenCV, ca procesul să se închidă curat."""
        if self._thread.is_alive():
            self._thread.join(timeout)

    def _log(self, level: str, msg: str, *args: Any) -> None:
        if self.logger is not None:
            getattr(self.logger, level)(msg, *args)

    def step(self, now: float | None = None) -> bool:
        """O analiză. Întoarce True dacă tocmai s-a declanșat gestul (folosit și în teste)."""
        now = time.monotonic() if now is None else now
        frame = self.get_frame()
        if frame is None or self.detector is None:
            return False
        if frame is self._last_frame:
            return False  # camera nu a dat cadru nou: același cadru nu se numără de două ori
        self._last_frame = frame
        # Toleranța la un cadru ratat ține pasul cu ritmul real al analizelor (cameră încetinită de
        # căldură, Pi ocupat): altfel, la ritm mic, orice pauză ar reporni numărătoarea.
        if self._last_step is not None:
            spacing = max(0.0, now - self._last_step)
            self.hold.gap_sec = min(self.MAX_GAP_SEC, max(self._base_gap, 2.2 * spacing))
        self._last_step = now
        result = self.detector.process(frame)
        self.last = result
        if result.frontal_faces:
            self._face_seen = now
        hands = result.hands
        if result.positive and not hands:  # detector fără poziții (teste): o singură mână, pe loc
            hands = [(0.0, 0.0, 1.0, result.confidence)]
        confidence = self.hold.update(hands if result.positive else [], now)
        if confidence is None:
            return False
        self._log("warning", "Gest de urgență recunoscut (încredere %.2f): se anunță hub-ul.", confidence)
        try:
            self.on_gesture(confidence)
        except Exception as exc:  # noqa: BLE001 — firul camerei nu are voie să cadă din cauza anunțului
            self._log("warning", "Anunțarea gestului a eșuat: %s", exc)
        return True

    def busy(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        return bool(self.active()) or (now - self._face_seen) < self.FACE_SUSTAIN_SEC

    def interval(self, now: float | None = None) -> float:
        """Cât se așteaptă până la analiza următoare: ritmul întreg doar cât e mișcare în cadru sau
        un gest în curs; cu cineva care stă liniștit în fața camerei, o analiză pe secundă."""
        now = time.monotonic() if now is None else now
        full = 1.0 / self.fps
        if self.active() or (self.last is not None and self.last.positive):
            return full
        if (now - self._face_seen) < self.FACE_SUSTAIN_SEC:
            return max(full, self.WATCH_INTERVAL_SEC)
        return max(full, self.IDLE_INTERVAL_SEC)

    def _run(self) -> None:
        if self.detector is None:
            try:
                self.detector = SosGestureDetector(threads=2)
            except Exception as exc:  # noqa: BLE001 — fără modele, camera merge mai departe fără gest
                self.status = f"off: {exc}"
                self._log("warning", "Recunoașterea gestului de urgență este oprită: %s", exc)
                return
        self.status = "running"
        self._log(
            "info",
            "Recunoașterea gestului de urgență este pornită (%.1f analize/s, ținut %.1f s).",
            self.fps,
            self.hold.hold_sec,
        )
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self.step(started)
            except Exception as exc:  # noqa: BLE001
                self._log("warning", "Analiza gestului a eșuat: %s", exc)
                self.stop_event.wait(2.0)
            # Pauza e cel puțin cât a durat analiza: detecția nu ocupă niciodată mai mult de
            # jumătate din timp, oricât de încărcat ar fi cadrul (mai multe fețe, mai multe mâini).
            elapsed = time.monotonic() - started
            self.stop_event.wait(max(0.05, self.interval() - elapsed, min(elapsed, 1.0)))
        self.status = "stopped"
