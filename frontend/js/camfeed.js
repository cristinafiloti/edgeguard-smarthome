// Flux live de la camera din casă într-un <img>: fiecare cadru nou o singură dată.
// Mod complet (`boost`): hub-ul răspunde la `/api/vision/frame?after=N` abia când are un cadru mai
// nou decât N, iar camera trece la ritmul ei mare cât e privită. Mod econom (`boost: false`):
// cereri simple, la intervalul dat; camera rămâne la ritmul de repaus (potrivit pentru un card
// care stă mereu pe ecran).
import { canCamera } from './access.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const REQUEST_TIMEOUT_MS = 8000;
const STALE_MS = 3000;

/**
 * Pornește fluxul în `img`. Se oprește singur când imaginea e scoasă din pagină.
 *  - minGapMs: pauza minimă între cadre (număr sau funcție), ca plafon de ritm;
 *  - boost: false = nu cere camerei ritmul mare (vezi mai sus);
 *  - active(): cât întoarce false, fluxul stă pe loc (card ascuns, altă fereastră deschisă);
 *  - onState(stare, cadrePeSecunda): 'live' | 'blocked' | 'offline'; ritmul vine o dată la ~2 s.
 * Întoarce funcția de oprire.
 */
export function startCamFeed(img, { minGapMs = 100, boost = true, active = () => true, onState = () => {} } = {}) {
  let stopped = false;
  let lastUrl = null;
  let seq = null;
  let frames = 0;
  let since = performance.now();
  let ctl = null;
  let lastNewAt = performance.now();

  const gapNow = () => (typeof minGapMs === 'function' ? minGapMs() : minGapMs);

  (async () => {
    await null; // primul onState vine abia după ce apelantul a primit funcția de oprire
    while (!stopped && img.isConnected) {
      // Accesul se verifică înaintea pauzei: și un flux care stă pe loc își golește imaginea la blocare.
      if (!canCamera()) { onState('blocked', null); await sleep(1000); continue; }
      if (document.hidden || !active()) { frames = 0; since = lastNewAt = performance.now(); await sleep(400); continue; }
      const t0 = performance.now();
      let watchdog = 0;
      try {
        const req = new AbortController();
        ctl = req;
        // O cerere care nu se mai termină (rețea căzută fără eroare) nu are voie să țină eticheta „Live”.
        watchdog = setTimeout(() => req.abort(), REQUEST_TIMEOUT_MS);
        const sent = seq;
        const res = await fetch(`/api/vision/frame?${boost && sent !== null ? `after=${sent}&` : ''}t=${Date.now()}`, { cache: 'no-store', signal: req.signal });
        if (!res.ok) throw new Error(res.status === 401 || res.status === 403 ? 'blocked' : 'offline');
        const next = Number(res.headers.get('X-Frame-Seq'));
        seq = Number.isFinite(next) && next > 0 ? next : null;
        const blob = await res.blob();
        clearTimeout(watchdog);
        // Același cadru ca data trecută: nu se redesenează. Dacă nu mai vine niciunul nou câteva
        // secunde, camera e înghețată, deci nu e imagine live.
        if (sent !== null && seq === sent) {
          if (performance.now() - lastNewAt > STALE_MS) { onState('offline', null); frames = 0; since = performance.now(); }
          await sleep(boost ? 200 : Math.max(60, gapNow() - (performance.now() - t0)));
          continue;
        }
        lastNewAt = performance.now();
        const url = URL.createObjectURL(blob);
        if (stopped || !img.isConnected) { URL.revokeObjectURL(url); break; }
        await new Promise((ok) => { img.onload = ok; img.onerror = ok; img.src = url; });
        if (lastUrl) URL.revokeObjectURL(lastUrl);
        lastUrl = url;
        frames += 1;
        const elapsed = (performance.now() - since) / 1000;
        let fps = null;
        if (elapsed >= 2) { fps = frames / elapsed; frames = 0; since = performance.now(); }
        onState('live', fps);
        await sleep(Math.max(0, gapNow() - (performance.now() - t0)));
      } catch (e) {
        clearTimeout(watchdog);
        if (stopped) break;
        seq = null;
        lastNewAt = performance.now();
        const blocked = e.message === 'blocked';
        onState(blocked ? 'blocked' : 'offline', null);
        await sleep(blocked ? 1500 : 3000);
      }
    }
    if (lastUrl) URL.revokeObjectURL(lastUrl);
  })();

  return () => { stopped = true; ctl?.abort(); };
}
