# Modele pentru gestul de urgență (palmă ridicată → SOS)

Folosite de `edgeguard/gesture.py`, prin `cv2.dnn` (OpenCV), local pe Raspberry Pi. Fără internet la rulare.

| Fișier | Rol | Sursă | Licență | SHA-256 |
| --- | --- | --- | --- | --- |
| `face_detection_yunet_2023mar.onnx` | fața întoarsă spre cameră | OpenCV Zoo, `models/face_detection_yunet` | MIT | `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4` |
| `palm_detection_mediapipe_2023feb.onnx` | găsește mâna | OpenCV Zoo, `models/palm_detection_mediapipe` | Apache-2.0 | `78ff51c38496b7fc8b8ebdb6cc8c1abb02fa6c38427c6848254cdaba57fcce7c` |
| `handpose_estimation_mediapipe_2023feb.onnx` | cele 21 de puncte ale degetelor | OpenCV Zoo, `models/handpose_estimation_mediapipe` | Apache-2.0 | `db0898ae717b76b075d9bf563af315b29562e11f8df5027a1ef07b02bef6d81c` |

Sursa: <https://github.com/opencv/opencv_zoo>. Dacă fișierele lipsesc, camera merge normal, doar fără gest
(în jurnalul `edge-vision` apare „Recunoașterea gestului de urgență este oprită”).

Reglaje (în `/opt/edge_guard/.env`): `EDGE_GESTURE_SOS=0` oprește gestul, `EDGE_GESTURE_HOLD_SEC` (implicit 2)
este timpul cât trebuie ținută palma, `EDGE_GESTURE_FPS` (implicit 3) numărul de analize pe secundă.

## Ce recunoaște și ce nu

- Persoana trebuie să fie cu fața spre cameră (capul poate fi înclinat sau ușor întors) și să țină palma
  deschisă, cu degetele în sus, la nivelul umerilor sau mai sus, aproximativ 2 secunde. Distanță utilă:
  până la circa 2,5–3 m de cameră.
- Un deget rămas îndoit (mână relaxată, artrită) nu strică gestul; pumnul, „like”-ul, semnul păcii, dosul
  mâinii și un salut scurt nu pornesc alarma. Un salut ținut cu palma spre cameră peste 2 secunde o pornește.
- Persoană întinsă (pe jos, în pat): cadrul e analizat și rotit cu 90°, deci gestul merge și culcat pe o
  parte; la înclinări intermediare (în jur de 45–60°) fața poate să nu fie găsită.
- O fotografie sau un televizor cu o persoană care ține palma ridicată poate porni o alarmă; o imagine care
  rămâne nemișcată e ignorată după prima declanșare. Camera nu ar trebui îndreptată spre televizor.
