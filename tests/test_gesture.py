"""Gestul de urgență la cameră (palmă deschisă ridicată → SOS): geometrie, filtrul în timp,
firul care urmărește camera, trimiterea către hub și alarma SOS din hub."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("cv2")

from edgeguard import gesture as g  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent

# Mâna dreaptă, palma spre cameră, degetele în sus (imagine neoglindită): degetul mare spre dreapta.
# Unitatea = distanța încheietură → baza degetului mijlociu.
_BASES = {5: (0.30, -0.95), 9: (0.0, -1.0), 13: (-0.25, -0.93), 17: (-0.45, -0.80)}
_THUMB = {1: (0.30, -0.25), 2: (0.55, -0.50), 3: (0.75, -0.72), 4: (0.92, -0.92)}


def make_hand(
    wrist: tuple[float, float],
    size: float = 40.0,
    *,
    flip: bool = False,
    rotate_deg: float = 0.0,
    curled: tuple[int, ...] = (),
    thumb_folded: bool = False,
    squeeze_x: float = 1.0,
) -> Any:
    pts = np.zeros((21, 2), dtype=np.float64)
    for idx, pos in _THUMB.items():
        pts[idx] = pos
    if thumb_folded:
        pts[3] = (0.35, -0.62)
        pts[4] = (0.05, -0.60)
    for finger, (mcp, base) in enumerate(_BASES.items()):
        pts[mcp] = base
        fan = base[0] * 0.25
        if finger in curled:  # deget strâns: vârful se întoarce spre palmă
            pts[mcp + 1] = (base[0] + fan * 0.3, base[1] - 0.35)
            pts[mcp + 2] = (base[0] + fan * 0.3, base[1] - 0.15)
            pts[mcp + 3] = (base[0], base[1] + 0.10)
        else:
            for joint, reach in enumerate((0.40, 0.65, 0.90), start=1):
                pts[mcp + joint] = (base[0] + fan * reach, base[1] - reach)
    pts[:, 0] *= squeeze_x
    if flip:
        pts[:, 0] *= -1.0
    if rotate_deg:
        a = np.deg2rad(rotate_deg)
        rot = np.array([[np.cos(a), -np.sin(a)], [np.sin(a), np.cos(a)]])
        pts = pts @ rot.T
    return pts * size + np.array(wrist, dtype=np.float64)


FACE = g.Face(x=300.0, y=100.0, w=60.0, h=80.0, score=0.95, frontal=True)
RIGHT_WRIST = (FACE.cx - 110.0, FACE.bottom + 10.0)  # mâna dreaptă a persoanei apare în stânga feței


def test_open_raised_palm_is_the_gesture() -> None:
    verdict = g.classify_hand(make_hand(RIGHT_WRIST), FACE)
    assert verdict.ok and verdict.reason == "ok"
    assert verdict.fingers_extended == 4 and verdict.thumb_extended
    assert verdict.palm_side == "palm" and verdict.tilt_deg < 5
    assert 0.5 <= verdict.confidence <= 1.0


def test_mirrored_scene_gives_the_same_answer() -> None:
    """Cealaltă mână (sau o cameră oglindită): și partea, și sensul degetelor se inversează."""
    left_wrist = (FACE.cx + 110.0, FACE.bottom + 10.0)
    verdict = g.classify_hand(make_hand(left_wrist, flip=True), FACE)
    assert verdict.ok and verdict.palm_side == "palm"


def test_back_of_the_hand_is_rejected() -> None:
    verdict = g.classify_hand(make_hand(RIGHT_WRIST, flip=True), FACE)
    assert not verdict.ok and verdict.reason == "back_of_hand"


def test_relaxed_or_elderly_hand_still_counts() -> None:
    """Degetul mic (sau inelarul) rămas îndoit și degetul mare lipit de arătător nu strică gestul."""
    assert g.classify_hand(make_hand(RIGHT_WRIST, curled=(3,)), FACE).ok
    assert g.classify_hand(make_hand(RIGHT_WRIST, curled=(2,)), FACE).ok
    beside_index = make_hand(RIGHT_WRIST)
    beside_index[4] = beside_index[5] + (beside_index[6] - beside_index[5]) * 0.4 + np.array([6.0, 0.0])
    beside_index[3] = (beside_index[2] + beside_index[4]) / 2
    verdict = g.classify_hand(beside_index, FACE)
    assert verdict.ok and verdict.thumb_extended
    # ...dar fără arătător sau mijlociu nu mai e o palmă deschisă
    assert g.classify_hand(make_hand(RIGHT_WRIST, curled=(0,)), FACE).reason == "fingers_not_open"
    assert g.classify_hand(make_hand(RIGHT_WRIST, curled=(1,)), FACE).reason == "fingers_not_open"


def test_confident_model_label_beats_the_side_of_the_face() -> None:
    """Mâna dreaptă dusă peste corp (apare în dreapta feței): eticheta sigură a modelului decide."""
    across = (FACE.cx + 90.0, FACE.bottom + 10.0)
    palm = make_hand(across)
    assert g.classify_hand(palm, FACE).reason == "back_of_hand"  # fără etichetă rămâne doar partea
    assert g.classify_hand(palm, FACE, handedness=0.95).ok
    back = make_hand(RIGHT_WRIST, flip=True)
    assert g.classify_hand(back, FACE, handedness=0.95).reason == "back_of_hand"
    assert g.classify_hand(back, FACE, handedness=0.55).reason == "back_of_hand"  # etichetă nesigură


def test_hand_in_front_of_the_face_uses_the_model_label() -> None:
    centred = (FACE.cx, FACE.bottom + 10.0)
    hand = make_hand(centred)
    assert g.classify_hand(hand, FACE).ok  # fără etichetă: nu se poate ști, gestul e acceptat
    assert g.classify_hand(hand, FACE, handedness=0.95).palm_side == "palm"
    assert g.classify_hand(hand, FACE, handedness=0.05).reason == "back_of_hand"
    assert g.classify_hand(hand, FACE, handedness=0.6).ok  # etichetă nesigură: nu respinge


@pytest.mark.parametrize(
    ("kwargs", "wrist", "reason"),
    [
        ({"curled": (0, 1, 2, 3)}, RIGHT_WRIST, "fingers_not_open"),  # pumn
        ({"curled": (2, 3)}, RIGHT_WRIST, "fingers_not_open"),  # semnul păcii
        ({"curled": (0, 1, 2, 3), "thumb_folded": False}, RIGHT_WRIST, "fingers_not_open"),  # „like”
        ({"thumb_folded": True}, RIGHT_WRIST, "thumb_folded"),
        ({"rotate_deg": 70.0}, RIGHT_WRIST, "not_pointing_up"),
        ({"rotate_deg": 180.0}, (RIGHT_WRIST[0], FACE.y), "not_pointing_up"),
        ({"squeeze_x": 0.35}, RIGHT_WRIST, "edge_on"),
        ({"size": 260.0}, RIGHT_WRIST, "size_mismatch"),
        ({"size": 10.0}, RIGHT_WRIST, "size_mismatch"),
        ({}, (RIGHT_WRIST[0], FACE.bottom + 1.6 * FACE.h), "not_raised"),
    ],
)
def test_other_hand_shapes_are_not_the_gesture(kwargs: dict[str, Any], wrist: tuple[float, float], reason: str) -> None:
    verdict = g.classify_hand(make_hand(wrist, **kwargs), FACE)
    assert not verdict.ok and verdict.reason == reason


def test_frontal_face_needs_the_nose_between_the_eyes() -> None:
    def row(nose_x: float, eye_gap: float = 30.0) -> Any:
        return np.array([100, 100, 60, 80, 115, 130, 115 + eye_gap, 130, nose_x, 150, 120, 165, 140, 165, 0.9])

    assert g.is_frontal_face(row(130.0))
    assert not g.is_frontal_face(row(117.0))  # nasul lângă un ochi: cap întors
    assert not g.is_frontal_face(row(150.0))
    assert not g.is_frontal_face(row(119.0, eye_gap=8.0))  # ochii aproape suprapuși: profil


def test_each_hand_belongs_to_the_nearest_matching_person() -> None:
    """Mâna dintre două persoane e judecată doar față de cea căreia îi aparține."""
    neighbour = g.Face(x=70.0, y=100.0, w=60.0, h=80.0, score=0.9, frontal=True)
    hand = make_hand(RIGHT_WRIST, flip=True)  # dosul mâinii, lângă FACE
    assert g.SosGestureDetector.owner_face(hand, [neighbour, FACE]) is FACE
    assert g.classify_hand(hand, FACE).reason == "back_of_hand"
    # O față mult prea mică (cineva departe, în spate) nu „fură” mâna, chiar dacă e mai aproape în imagine
    tiny = g.Face(x=RIGHT_WRIST[0] - 5, y=RIGHT_WRIST[1] - 30, w=9.0, h=12.0, score=0.9, frontal=True)
    assert g.SosGestureDetector.owner_face(hand, [tiny, FACE]) is FACE
    assert g.SosGestureDetector.owner_face(hand, []) is None


def test_palm_anchor_grid() -> None:
    anchors = g.palm_anchors()
    assert anchors.shape == (2016, 2)
    assert anchors[0] == pytest.approx((1 / 48, 1 / 48)) and anchors[1] == pytest.approx(anchors[0])
    assert anchors[1152] == pytest.approx((1 / 24, 1 / 24)) and anchors[-1] == pytest.approx((23 / 24, 23 / 24))


# ---------------------------------------------------------------- filtrul în timp


def test_hold_fires_once_after_the_gesture_is_held() -> None:
    hold = g.GestureHold(hold_sec=2.0)
    fired = [hold.update(True, t / 3) for t in range(0, 12)]  # 3 analize pe secundă, 4 secunde
    assert fired.count(True) == 1
    assert fired.index(True) == 6  # prima analiză la cel puțin 2 s de la început
    assert hold.progress == 1.0


def test_short_wave_does_not_fire() -> None:
    hold = g.GestureHold(hold_sec=2.0)
    assert not any(hold.update(True, t) for t in (0.0, 0.33, 0.66, 1.0, 1.33))
    assert not hold.update(False, 1.66) and not hold.update(False, 2.4)
    assert hold.progress == 0.0
    # O ridicare nouă o ia de la zero: încă 2 secunde
    assert not any(hold.update(True, 3.0 + t) for t in (0.0, 0.5, 1.0, 1.5))
    assert hold.update(True, 5.0)


def test_one_missed_frame_does_not_restart_the_hold() -> None:
    hold = g.GestureHold(hold_sec=2.0)
    seq = [(0.0, True), (0.33, True), (0.66, False), (1.0, True), (1.33, True), (1.66, True), (2.0, True)]
    assert [hold.update(p, t) for t, p in seq][-1] is True


def test_two_far_apart_glimpses_are_not_a_hold() -> None:
    """Două cadre pozitive la 2,5 s distanță nu înseamnă „ținut 2 secunde”."""
    hold = g.GestureHold(hold_sec=2.0)
    assert not hold.update(True, 0.0)
    assert not hold.update(True, 2.5)
    assert not hold.update(True, 5.0)


def test_held_hand_does_not_fire_again_until_lowered() -> None:
    hold = g.GestureHold(hold_sec=1.0, rearm_sec=4.0)
    times = [t * 0.3 for t in range(0, 40)]  # 12 secunde cu mâna sus
    assert [hold.update(True, t) for t in times].count(True) == 1
    # O pauză scurtă (sub timpul de rearmare) e tot aceeași ridicare
    assert not hold.update(False, 12.5) and not hold.update(True, 13.5) and not hold.update(True, 14.5)
    # După ce mâna a stat jos destul, un gest nou pornește iar
    assert not hold.update(False, 19.0)
    assert [hold.update(True, 20.0 + t * 0.3) for t in range(0, 6)].count(True) == 1


def test_tracker_keeps_separate_time_for_each_hand() -> None:
    tracker = g.GestureTracker(hold_sec=2.0)
    left, right = (100.0, 200.0, 40.0, 0.8), (500.0, 200.0, 40.0, 0.9)
    fired = []
    for i in range(12):
        now = i / 3
        hands = [left] if i < 4 else [left, right]  # a doua mână apare la 1,33 s
        fired.append(tracker.update(hands, now))
    hits = [(i, f) for i, f in enumerate(fired) if f is not None]
    assert [i for i, _ in hits] == [6, 10] and [f for _, f in hits] == [0.8, 0.9]
    # Două mâini care apar pe rând, în locuri diferite, nu se adună într-un singur „ținut 2 secunde”
    tracker = g.GestureTracker(hold_sec=2.0)
    assert all(tracker.update([left if i % 2 else right], i * 0.3) is None for i in range(8))


def test_tracker_ignores_a_picture_but_not_a_person_who_asks_again() -> None:
    tracker = g.GestureTracker(hold_sec=2.0)
    poster = (300.0, 150.0, 40.0, 0.9)
    fired = [tracker.update([poster], i / 3) for i in range(3 * 60)]  # un minut nemișcat
    assert sum(f is not None for f in fired) == 1
    # Detecția „afișului” pâlpâie 6 secunde, apoi revine: nu mai declanșează a doua oară
    assert all(tracker.update([], 60.0 + i / 3) is None for i in range(18))
    assert all(tracker.update([poster], 66.0 + i / 3) is None for i in range(30))
    # O persoană reală: ridică, lasă jos 10 secunde, ridică din nou în același loc -> a doua alarmă
    tracker = g.GestureTracker(hold_sec=2.0)
    first = [tracker.update([poster], i / 3) for i in range(12)]
    assert sum(f is not None for f in first) == 1
    assert all(tracker.update([], 4.0 + i / 3) is None for i in range(30))
    second = [tracker.update([poster], 14.0 + i / 3) for i in range(12)]
    assert sum(f is not None for f in second) == 1


# -------------------------------------------------------------------- firul camerei


def _wait_for(cond: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("condiția nu s-a îndeplinit la timp")


class _FakeDetector:
    def __init__(self, positive: bool = True, frontal: int = 1) -> None:
        self.positive = positive
        self.frontal = frontal
        self.calls = 0

    def process(self, _frame: Any) -> g.GestureFrame:
        self.calls += 1
        return g.GestureFrame(positive=self.positive, confidence=0.9, faces=self.frontal, frontal_faces=self.frontal)


def test_watcher_announces_a_held_gesture_once() -> None:
    hits: list[float] = []
    frames = iter(np.zeros((40, 4, 4, 3), dtype=np.uint8))
    watcher = g.GestureWatcher(
        get_frame=lambda: next(frames),
        on_gesture=hits.append,
        stop_event=threading.Event(),
        detector=_FakeDetector(),
    )
    fired = [watcher.step(now=100.0 + i / 3) for i in range(20)]
    assert fired.count(True) == 1 and hits == [0.9]
    assert watcher.busy(now=106.5)  # s-a văzut o față: analiza rămâne la ritmul întreg


def test_watcher_does_not_count_a_frozen_frame_twice() -> None:
    """Dacă se blochează camera, același cadru pozitiv nu are voie să „țină” gestul."""
    hits: list[float] = []
    frozen = np.zeros((4, 4, 3), dtype=np.uint8)
    detector = _FakeDetector()
    watcher = g.GestureWatcher(
        get_frame=lambda: frozen, on_gesture=hits.append, stop_event=threading.Event(), detector=detector
    )
    assert not any(watcher.step(now=10.0 + i / 3) for i in range(30))
    assert detector.calls == 1 and hits == []


def test_watcher_survives_a_failing_callback_and_idles_without_people() -> None:
    def boom(_confidence: float) -> None:
        raise RuntimeError("hub oprit")

    frames = iter(np.zeros((40, 4, 4, 3), dtype=np.uint8))
    watcher = g.GestureWatcher(
        get_frame=lambda: next(frames),
        on_gesture=boom,
        stop_event=threading.Event(),
        active=lambda: False,
        detector=_FakeDetector(),
    )
    assert not watcher.busy(now=0.0)
    assert [watcher.step(now=i / 3) for i in range(12)].count(True) == 1  # excepția nu oprește firul


class _ScriptedDetector:
    """Detector fals care răspunde după un scenariu (True = gest văzut în cadrul respectiv)."""

    def __init__(self, script: list[bool]) -> None:
        self.script = list(script)

    def process(self, _frame: Any) -> g.GestureFrame:
        positive = self.script.pop(0) if self.script else False
        return g.GestureFrame(positive=positive, confidence=0.8, faces=1, frontal_faces=1)


@pytest.mark.parametrize("spacing", [0.67, 1.0])
def test_slow_camera_with_one_missed_frame_still_fires(spacing: float) -> None:
    """Cameră încetinită (căldură, Pi ocupat): la 1–1,5 analize pe secundă, un cadru ratat nu are
    voie să repornească numărătoarea, altfel gestul nu ar mai porni niciodată."""
    hits: list[float] = []
    frames = iter(np.zeros((40, 4, 4, 3), dtype=np.uint8))
    watcher = g.GestureWatcher(
        get_frame=lambda: next(frames),
        on_gesture=hits.append,
        stop_event=threading.Event(),
        detector=_ScriptedDetector([True, True, False, True, True, True, True, True]),
    )
    fired = [watcher.step(now=50.0 + i * spacing) for i in range(8)]
    assert fired.count(True) == 1 and len(hits) == 1
    assert watcher.hold.gap_sec <= watcher.MAX_GAP_SEC


def test_watcher_slows_down_when_nothing_moves() -> None:
    moving = [True]
    frames = iter(np.zeros((40, 4, 4, 3), dtype=np.uint8))
    detector = _FakeDetector(positive=False, frontal=0)
    watcher = g.GestureWatcher(
        get_frame=lambda: next(frames),
        on_gesture=lambda _c: None,
        stop_event=threading.Event(),
        active=lambda: moving[0],
        detector=detector,
    )
    full = 1.0 / watcher.fps
    assert watcher.interval(now=0.0) == pytest.approx(full)  # mișcare în cadru: ritmul întreg
    moving[0] = False
    assert watcher.interval(now=0.0) == watcher.IDLE_INTERVAL_SEC  # nimeni: verificare rară
    detector.frontal = 1
    watcher.step(now=10.0)
    assert watcher.interval(now=11.0) == watcher.WATCH_INTERVAL_SEC  # cineva stă liniștit în față
    detector.positive = True
    watcher.step(now=12.0)
    assert watcher.interval(now=12.1) == pytest.approx(full)  # gest în curs: ritmul întreg


def test_watcher_thread_stops_and_joins() -> None:
    stop = threading.Event()
    frames = iter(np.zeros((2000, 4, 4, 3), dtype=np.uint8))
    watcher = g.GestureWatcher(
        get_frame=lambda: next(frames), on_gesture=lambda _c: None, stop_event=stop, detector=_FakeDetector(positive=False)
    )
    watcher.start()
    _wait_for(lambda: watcher.status == "running")
    stop.set()
    watcher.join(3.0)
    assert not watcher._thread.is_alive() and watcher.status == "stopped"


def test_lying_person_is_looked_for_on_the_rotated_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fără față „în picioare”, cadrul e analizat și rotit (persoană întinsă); partea găsită se păstrează."""
    detector = g.SosGestureDetector.__new__(g.SosGestureDetector)
    detector._rot_hint, detector._rot_next = None, 1
    seen: list[tuple[int, int]] = []

    def fake_analyse(frame: Any) -> g.GestureFrame:
        seen.append(frame.shape[:2])
        lying = frame.shape[0] > frame.shape[1] and frame[0, 0, 0] == 7  # colțul marcat ajunge sus doar la k=3
        return g.GestureFrame(positive=lying, faces=int(lying), frontal_faces=int(lying), reason="ok" if lying else "no_face")

    monkeypatch.setattr(detector, "_analyse", fake_analyse)
    frame = np.zeros((360, 640, 3), dtype=np.uint8)
    frame[359, 0, 0] = 7
    first = detector.process(frame)
    second = detector.process(frame)
    third = detector.process(frame)
    assert (first.positive, first.rotation) == (False, 0)  # prima încercare: cealaltă parte
    assert (second.positive, second.rotation) == (True, 3) and (third.positive, third.rotation) == (True, 3)
    assert seen == [(360, 640), (640, 360)] * 3  # o singură rotire pe analiză, nu două


def test_missing_models_disable_the_gesture_cleanly(tmp_path: Path) -> None:
    assert sorted(g.missing_models(tmp_path)) == sorted(g.MODEL_FILES)
    with pytest.raises(FileNotFoundError):
        g.SosGestureDetector(model_dir=tmp_path)


def test_gesture_switch_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EDGE_GESTURE_SOS", raising=False)
    assert g.gesture_enabled()
    for off in ("0", "false", "off", "No"):
        monkeypatch.setenv("EDGE_GESTURE_SOS", off)
        assert not g.gesture_enabled()


def test_real_models_run_on_camera_sized_frames() -> None:
    """Modelele reale se încarcă și analizează un cadru gol fără erori (fără persoane → fără gest)."""
    model_dir = REPO_ROOT / "models" / "gesture"
    if g.missing_models(model_dir):
        pytest.skip("modelele de gest nu sunt descărcate")
    detector = g.SosGestureDetector(model_dir=model_dir)
    frame = np.full((360, 640, 3), 90, dtype=np.uint8)
    result = detector.process(frame)
    assert not result.positive and result.reason == "no_face" and result.faces == 0
    # Detectorul de palmă și cel de puncte merg pe orice decupaj, inclusiv unul foarte mic sau gol
    assert detector.detect_palms(frame[100:260, 200:360]).shape[1] == 19
    assert detector.detect_palms(frame[:4, :4]).shape == (0, 19)
    assert not detector.process(np.zeros((360, 640), dtype=np.uint8)).positive  # cadru greșit: ignorat


# ------------------------------------------------------------ camera → hub (vision.py)


class _FakeResponse:
    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None

    def read(self, _n: int = -1) -> bytes:
        return b"{}"


def _run_poster(monkeypatch: pytest.MonkeyPatch, outcomes: list[Any]) -> tuple[Any, list[dict[str, Any]], threading.Event]:
    import vision

    bodies: list[dict[str, Any]] = []

    def fake_urlopen(req: Any, timeout: float = 0) -> _FakeResponse:
        bodies.append(json.loads(req.data))
        outcome = outcomes.pop(0) if outcomes else None
        if outcome is not None:
            raise outcome
        return _FakeResponse()

    monkeypatch.setattr(vision.urllib.request, "urlopen", fake_urlopen)
    stop = threading.Event()
    poster = vision.VisionPoster("http://127.0.0.1:9/api/vision", "", stop)
    poster.start()
    return poster, bodies, stop


def test_poster_sends_the_gesture_even_without_a_queued_report(monkeypatch: pytest.MonkeyPatch) -> None:
    import vision

    poster, bodies, stop = _run_poster(monkeypatch, [])
    try:
        poster.flag_gesture(vision.GESTURE_NAME, 0.87)
        _wait_for(lambda: bodies)
        assert bodies[0]["gesture"] == "sos_palm" and bodies[0]["gesture_confidence"] == 0.87
        assert bodies[0]["roi_id"] == vision.ROI_ID and bodies[0]["person_present"] is False
        # Raportul următor nu mai poartă gestul
        poster.submit_latest({"person_present": True, "motion_in_roi": True, "roi_id": "main_zone", "confidence": 0.5, "timestamp": "2026-12-11T00:00:00Z"})
        _wait_for(lambda: len(bodies) == 2)
        assert "gesture" not in bodies[1]
    finally:
        stop.set()


def test_poster_retries_the_gesture_after_a_failed_post(monkeypatch: pytest.MonkeyPatch) -> None:
    import vision

    poster, bodies, stop = _run_poster(monkeypatch, [OSError("hub oprit"), OSError("hub oprit")])
    try:
        poster.submit_latest({"person_present": True, "motion_in_roi": True, "roi_id": "main_zone", "confidence": 0.5, "timestamp": "2026-12-11T00:00:00Z"})
        poster.flag_gesture(vision.GESTURE_NAME, 0.7)
        _wait_for(lambda: len(bodies) >= 3, timeout=8.0)
        assert all(b.get("gesture") == "sos_palm" for b in bodies[:3])
        time.sleep(0.8)
        assert len(bodies) == 3  # după reușită nu se mai trimite a doua oară
    finally:
        stop.set()


def test_poster_drops_a_gesture_the_hub_rejects_or_that_is_too_old(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    import vision

    rejected = urllib.error.HTTPError("http://x", 422, "Unprocessable", {}, None)  # type: ignore[arg-type]
    poster, bodies, stop = _run_poster(monkeypatch, [rejected])
    try:
        poster.flag_gesture(vision.GESTURE_NAME, 0.7)
        _wait_for(lambda: bodies)
        time.sleep(0.8)
        assert len(bodies) == 1  # hub vechi (422): nu se reîncearcă la nesfârșit
        with poster._gesture_lock:
            poster._pending_gesture = {"name": "sos_palm", "confidence": 0.7, "at": time.monotonic() - 120.0}
        time.sleep(0.8)
        assert len(bodies) == 1  # gest rămas netrimis prea mult: se renunță
    finally:
        stop.set()
