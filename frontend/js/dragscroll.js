// Derulare prin tragere, pentru panoul din casă.
// Compozitorul (labwc, `mouseEmulation="yes"`) livrează atingerile ca mouse, așa că degetul nu
// derulează nativ, iar barele de derulare sunt ascunse. Aici, tragerea cu „mouse-ul" mișcă cel
// mai apropiat container derulabil. Pe telefon atingerile sunt reale (pointerType „touch") și
// derularea rămâne cea nativă.

const THRESHOLD_PX = 8;

function findScroller(el, root, axis) {
  for (let x = el; x && x !== root.parentElement; x = x.parentElement) {
    const cs = getComputedStyle(x);
    if (cs.touchAction === 'none') return null;   // cadranul termostatului, planul casei: au gesturile lor
    const over = axis === 'y' ? cs.overflowY : cs.overflowX;
    const room = axis === 'y' ? x.scrollHeight - x.clientHeight : x.scrollWidth - x.clientWidth;
    if ((over === 'auto' || over === 'scroll') && room > 1) return x;
    if (x === root) break;
  }
  return null;
}

export function initDragScroll(root) {
  let drag = null;
  let swallowClick = false;
  let frame = 0;
  let glide = 0;

  let settling = null;
  const stopGlide = () => {
    if (glide) { cancelAnimationFrame(glide); glide = 0; }
    if (settling) { settling.style.scrollSnapType = ''; settling.style.scrollBehavior = ''; settling = null; }
  };
  const setPos = (d, v) => { if (d.axis === 'y') d.y.scrollTop = v; else d.x.scrollLeft = v; };
  // O singură scriere pe cadru: mouse-ul trimite mult mai multe mișcări decât poate desena ecranul.
  const flush = () => {
    frame = 0;
    if (drag?.axis) setPos(drag, drag.want);
  };

  root.addEventListener('pointerdown', (e) => {
    if (e.pointerType !== 'mouse' || e.button !== 0) return;
    stopGlide();
    // Glisoarele și listele au propria tragere; câmpurile de text nu, deci pagina se poate trage și de pe ele.
    if (e.target.closest('input[type="range"], textarea, select')) return;
    const y = findScroller(e.target, root, 'y');
    const x = findScroller(e.target, root, 'x');
    if (!y && !x) return;
    // Scena e scalată cu `transform`; distanța de pe ecran se împarte la scară.
    const scale = root.getBoundingClientRect().width / root.offsetWidth || 1;
    drag = { x, y, sx: e.clientX, sy: e.clientY, left: x?.scrollLeft, top: y?.scrollTop, scale, axis: null, id: e.pointerId, want: 0, v: 0, lt: 0, lp: 0 };
  });

  window.addEventListener('pointermove', (e) => {
    if (!drag) return;
    if (!(e.buttons & 1)) { drag = null; return; }
    const dx = e.clientX - drag.sx;
    const dy = e.clientY - drag.sy;
    if (!drag.axis) {
      if (Math.abs(dx) < THRESHOLD_PX && Math.abs(dy) < THRESHOLD_PX) return;
      drag.axis = Math.abs(dy) >= Math.abs(dx) ? 'y' : 'x';
      if (!drag[drag.axis]) { drag = null; return; }
      // Cât ține tragerea, elementele de sub deget nu mai primesc „hover" (altfel fiecare card
      // peste care trece degetul își recalculează stilul și se redesenează).
      try { root.setPointerCapture(drag.id); } catch { /* pointer deja eliberat */ }
      // Paginile cu „snap" (ecranele paginii principale) se trag liber și se așază la loc la sfârșit.
      const el = drag[drag.axis];
      if (getComputedStyle(el).scrollSnapType !== 'none') {
        drag.snap = true;
        el.style.scrollSnapType = 'none';
        el.style.scrollBehavior = 'auto';
      }
    }
    const pos = drag.axis === 'y' ? drag.top - dy / drag.scale : drag.left - dx / drag.scale;
    // Viteza degetului (px/ms), netezită, pentru alunecarea de după ridicare
    const now = e.timeStamp;
    if (drag.lt && now > drag.lt) drag.v = 0.7 * ((pos - drag.lp) / (now - drag.lt)) + 0.3 * drag.v;
    drag.lt = now;
    drag.lp = pos;
    drag.want = pos;
    if (!frame) frame = requestAnimationFrame(flush);
  });

  // Ecrane cu „snap" (pagina principală): o tragere scurtă sau o mișcare rapidă trece la ecranul
  // vecin, fără să fie nevoie să tragi peste jumătate. Așezarea e o animație scurtă proprie;
  // regulile de snap ale paginii revin abia la capătul ei.
  const settle = (d, el, v) => {
    const first = el.children[0]?.offsetLeft || 0;
    const max = el.scrollWidth - el.clientWidth;
    const stops = [...el.children].map((c) => Math.min(max, c.offsetLeft - first));
    const nearest = (pos) => stops.reduce((best, s, i) => (Math.abs(s - pos) < Math.abs(stops[best] - pos) ? i : best), 0);
    let idx = nearest(d.left);
    const moved = d.want - d.left;
    if (Math.abs(moved) > el.clientWidth * 0.1 || Math.abs(v) > 0.25) {
      idx = Math.max(0, Math.min(stops.length - 1, idx + ((Math.abs(v) > 0.25 ? v : moved) > 0 ? 1 : -1)));
    }
    settling = el;
    const from = el.scrollLeft;
    const to = stops[idx];
    const t0 = performance.now();
    const ms = Math.max(120, Math.min(260, Math.abs(to - from) * 0.45));
    const step = (t) => {
      const k = Math.min(1, (t - t0) / ms);
      el.scrollLeft = from + (to - from) * (1 - Math.pow(1 - k, 3));
      if (k < 1) { glide = requestAnimationFrame(step); return; }
      glide = 0;
      settling = null;
      el.style.scrollSnapType = '';
      el.style.scrollBehavior = '';
    };
    glide = requestAnimationFrame(step);
  };

  const end = (e) => {
    const d = drag;
    drag = null;
    if (!d?.axis) return;
    if (frame) { cancelAnimationFrame(frame); frame = 0; }
    setPos(d, d.want);
    try { root.releasePointerCapture(d.id); } catch { /* deja eliberat */ }
    // Ridicarea degetului după o tragere nu trebuie să apese butonul de sub el.
    swallowClick = true;
    setTimeout(() => { swallowClick = false; }, 80);
    // Inerție: pagina mai alunecă puțin, ca pe telefon. Fără ea, o pagină lungă cere multe trageri.
    const el = d[d.axis];
    if (d.snap) { settle(d, el, e && e.timeStamp - d.lt < 80 ? d.v : 0); return; }
    let v = e && e.timeStamp - d.lt < 60 ? d.v : 0;
    if (Math.abs(v) < 0.15) return;
    v = Math.max(-3, Math.min(3, v));
    let pos = d.want;
    let last = performance.now();
    const step = (t) => {
      const dt = Math.min(40, t - last);
      last = t;
      pos += v * dt;
      v *= Math.pow(0.996, dt);
      const before = d.axis === 'y' ? el.scrollTop : el.scrollLeft;
      setPos(d, pos);
      const after = d.axis === 'y' ? el.scrollTop : el.scrollLeft;
      glide = Math.abs(v) > 0.03 && (after !== before || Math.abs(pos - after) < 2) ? requestAnimationFrame(step) : 0;
    };
    glide = requestAnimationFrame(step);
  };
  window.addEventListener('pointerup', end);
  window.addEventListener('pointercancel', end);

  root.addEventListener('click', (e) => {
    if (!swallowClick) return;
    swallowClick = false;
    e.stopPropagation();
    e.preventDefault();
  }, true);
  // Fără „fantoma" de tragere a imaginilor, care ar opri mișcarea.
  root.addEventListener('dragstart', (e) => e.preventDefault());
}
