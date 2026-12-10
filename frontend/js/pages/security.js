// Securitate casă: stare armat/dezarmat, incidentul în curs cu camera live, „E ok" / „Trimite la pază",
// și pornirea notificărilor pe telefon.
import { api } from '../api.js';
import { can, canCamera, isDevice, markArmingHere } from '../access.js';
import { icon } from '../icons.js';
import { disablePush, enablePush, PUSH_HELP, pushState, sendTestPush } from '../push.js';
import { $, confirmModal, esc, fmtTime, guard, openModal, switchHtml, toast } from '../ui.js';

const STATE_INFO = {
  disarmed: { title: 'Dezarmat', tone: 'ok', text: 'Casa nu este supravegheată.' },
  exit_delay: { title: 'Se armează', tone: 'warn', text: 'Ieși din casă. Mișcarea este ignorată până la sfârșitul numărătorii.' },
  armed: { title: 'Armat', tone: 'run', text: 'Casa este supravegheată. Mișcarea confirmată de senzor și de cameră pornește alerta.' },
  suspect: { title: 'Mișcare neconfirmată', tone: 'warn', text: 'O singură sursă a văzut mișcare. Se așteaptă confirmarea celei de-a doua.' },
  entry_delay: { title: 'Cineva a intrat', tone: 'warn', text: 'Introdu codul înainte de sfârșitul numărătorii, altfel pornește alerta.' },
  owner_alert: { title: 'ALERTĂ', tone: 'crit', text: 'Mișcare confirmată în casa armată. Fără răspuns, alerta pleacă singură la pază.' },
  escalated: { title: 'Escaladat', tone: 'crit', text: 'Timpul de răspuns a expirat sau alerta a fost trimisă la cerere.' },
};
const SOURCE_LABELS = { pir: 'senzor de mișcare', vision: 'cameră', card: 'card' };
const REASON_LABELS = {
  no_response: 'nimeni nu a răspuns la timp',
  owner_request: 'la cerere',
  tamper_node_offline: 'senzorii au tăcut cu sistemul armat (posibil sabotaj)',
};
// Ce s-a întâmplat de fapt cu alerta către dispecerat — nu spunem „trimis” până nu confirmă dispeceratul
const DISPATCH_INFO = {
  acked: ['ok', 'Dispeceratul a confirmat primirea alertei'],
  pending: ['warn', 'Se trimite la dispecerat… încă neconfirmat'],
  not_configured: ['warn', 'Nu este configurat niciun dispecerat: alerta a ajuns doar pe telefon'],
};
const LINK_INFO = {
  ok: 'Legătura cu dispeceratul: activă',
  down: 'Legătura cu dispeceratul: ÎNTRERUPTĂ — alertele nu ajung la pază',
  unknown: 'Legătura cu dispeceratul: se verifică…',
};
const HAS_INCIDENT = ['suspect', 'entry_delay', 'owner_alert', 'escalated'];
const COUNTDOWN_LABEL = { exit_delay: 'până la armare', suspect: 'pentru confirmare', entry_delay: 'pentru cod', owner_alert: 'până pleacă la pază' };

// Setările care se pot schimba din panou: [cheie, titlu, explicație, pas, minim, maxim]
const TIMINGS = [
  ['exit_delay_sec', 'Timp de ieșire', 'Cât ai la dispoziție să ieși după ce armezi', 5, 0, 300],
  ['entry_delay_sec', 'Timp de intrare', 'Cât are cine intră să introducă codul înainte de alertă', 5, 0, 120],
  ['confirm_window_sec', 'Fereastră de confirmare', 'Cât se așteaptă a doua sursă (senzor + cameră)', 5, 5, 120],
  ['response_timeout_sec', 'Timp de răspuns', 'După cât timp fără răspuns alerta pleacă la pază', 15, 15, 1800],
  ['cooldown_sec', 'Pauză după „E ok”', 'Cât e ignorată mișcarea după ce închizi un incident', 15, 0, 1800],
];
const SWITCHES = [
  ['require_dual_confirmation', 'Confirmare din două surse', 'Alerta pornește doar dacă mișcarea e văzută și de senzor, și de cameră'],
  ['card_required_for_disarm', 'Card pentru dezarmare de pe panou', 'Pe panoul din casă, codul e acceptat doar după apropierea unui card'],
];
const fmtSec = (v) => (v >= 60 && v % 60 === 0 ? `${v / 60} min` : v >= 60 ? `${Math.floor(v / 60)} min ${v % 60} s` : `${v} s`);

/** Fereastra de setări (doar administrator). `getSec` întoarce starea curentă de securitate. */
function openSettings(getSec) {
  openModal('<div id="sec-set"></div>', (m, close) => {
    m.classList.add('wide');
    const box = $('#sec-set', m);
    let settings = { ...(getSec()?.settings || {}) };
    let duressSet = !!getSec()?.duress_code_set;
    const render = () => {
      box.innerHTML = `
        <h3>Setări securitate</h3>
        ${TIMINGS.map(([k, t, d]) => `<div class="setting-row"><div class="label"><div class="t">${esc(t)}</div><div class="d">${esc(d)}</div></div>
          <span class="stepper"><button data-step="${k}" data-dir="-1">−</button><span class="val">${fmtSec(settings[k] ?? 0)}</span><button data-step="${k}" data-dir="1">+</button></span></div>`).join('')}
        ${SWITCHES.map(([k, t, d]) => `<div class="setting-row"><div class="label"><div class="t">${esc(t)}</div><div class="d">${esc(d)}</div></div>
          <button data-switch="${k}">${switchHtml(!!settings[k], 'dark')}</button></div>`).join('')}
        <div class="setting-row"><div class="label"><div class="t">Cod sub constrângere</div>
          <div class="d">${duressSet ? 'Setat.' : 'Nesetat.'} Dacă ești forțat să dezarmezi, acest cod pare că funcționează normal, dar trimite în tăcere o alarmă la pază.</div></div>
          <span class="row" style="gap:6px"><button class="btn sm" data-duress="set">${duressSet ? 'Schimbă' : 'Setează'}</button>${duressSet ? '<button class="btn sm ghost" data-duress="clear">Șterge</button>' : ''}</span></div>
        <div class="foot"><button class="btn primary" data-a="close">Gata</button></div>`;
    };
    const save = async (changes) => {
      try { settings = { ...(await api.put('/api/security/settings', changes)).settings }; } catch (e) { toast(e.message, 'error'); }
      render();
    };
    render();
    box.addEventListener('click', async (e) => {
      if (e.target.closest('[data-a="close"]')) { close(); return; }
      const step = e.target.closest('[data-step]');
      if (step) {
        const [, , , inc, min, max] = TIMINGS.find(([k]) => k === step.dataset.step);
        const next = Math.min(max, Math.max(min, (settings[step.dataset.step] ?? 0) + inc * Number(step.dataset.dir)));
        if (next !== settings[step.dataset.step]) await save({ [step.dataset.step]: next });
        return;
      }
      const sw = e.target.closest('[data-switch]')?.dataset.switch;
      if (sw) { await save({ [sw]: !settings[sw] }); return; }
      const duress = e.target.closest('[data-duress]')?.dataset.duress;
      if (!duress) return;
      close();
      let code = null;
      if (duress === 'set') {
        code = await askCode('Cod sub constrângere', 'Alege 4-8 cifre, diferite de codul de administrator.', 'codul nou');
        if (code === null) return;
      }
      try {
        await api.put('/api/security/duress-code', { code });
        toast(code ? 'Cod sub constrângere setat' : 'Cod sub constrângere șters', 'ok');
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}

/** Tastatură pentru cod; întoarce codul sau null dacă s-a renunțat. */
function askCode(title, hint, placeholder = 'codul de administrator') {
  return new Promise((resolve) => {
    let code = '';
    let done = false;
    const finish = (value, close) => { if (!done) { done = true; close(); resolve(value); } };
    openModal(`
      <h3>${esc(title)}</h3>
      <div class="small muted" style="line-height:1.5">${esc(hint)}</div>
      <div class="pin-box">
        <div class="pin-dots" id="sec-dots"></div>
        <div class="pin-pad">${['1', '2', '3', '4', '5', '6', '7', '8', '9', 'C', '0', 'OK'].map((k) => `<button data-pin="${k}" class="${k === 'OK' ? 'ok' : ''}">${k === 'C' ? icon('backspace') : k}</button>`).join('')}</div>
      </div>
      <div class="foot"><button class="btn ghost" data-a="close">Renunță</button></div>`, (m, close) => {
      const dots = () => { $('#sec-dots', m).innerHTML = code ? '•'.repeat(code.length) : `<span class="tiny muted">${esc(placeholder)}</span>`; };
      dots();
      m.addEventListener('click', (e) => {
        if (e.target.closest('[data-a="close"]')) { finish(null, close); return; }
        const k = e.target.closest('[data-pin]')?.dataset.pin;
        if (!k) return;
        if (k === 'C') code = code.slice(0, -1);
        else if (k === 'OK') { if (code.length >= 4) finish(code, close); else toast('Codul are cel puțin 4 cifre', 'info', 2000); return; }
        else if (code.length < 8) code += k;
        dots();
      });
    });
  });
}

/** Imagine live în `img`; întoarce funcția de oprire. */
function startFeed(img, label) {
  let stopped = false;
  let lastUrl = null;
  let seq = null;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  (async () => {
    while (!stopped) {
      if (document.hidden) { await sleep(500); continue; }
      try {
        const res = await fetch(`/api/vision/frame?${seq === null ? '' : `after=${seq}&`}t=${Date.now()}`, { cache: 'no-store' });
        if (!res.ok) throw new Error(res.status === 403 ? 'blocked' : 'offline');
        const next = Number(res.headers.get('X-Frame-Seq'));
        seq = Number.isFinite(next) && next > 0 ? next : null;
        const url = URL.createObjectURL(await res.blob());
        await new Promise((ok) => { img.onload = ok; img.onerror = ok; img.src = url; });
        if (lastUrl) URL.revokeObjectURL(lastUrl);
        lastUrl = url;
        label.textContent = 'LIVE';
        label.parentElement.classList.add('on');
        await sleep(50);
      } catch (e) {
        seq = null;
        label.textContent = e.message === 'blocked' ? 'Cameră blocată pentru acest profil' : 'Cameră offline';
        label.parentElement.classList.remove('on');
        await sleep(3000);
      }
    }
  })();
  return () => { stopped = true; if (lastUrl) URL.revokeObjectURL(lastUrl); };
}

export default {
  mount(root) {
    root.innerHTML = `
      <div class="page-head">
        <div><h1>Securitate <em>casă</em></h1><div class="sub" id="sec-sub">Armare, alerte și notificări pe telefon</div></div>
        <div class="grow"></div>
        <div class="actions"><button class="btn ghost hidden" id="sec-settings">${icon('settings')}Setări</button></div>
      </div>
      <div class="page-scroll">
        <div class="sec-grid">
          <div class="card sec-state" id="sec-state"></div>
          <div class="card sec-cam hidden" id="sec-cam">
            <div class="cam-box"><img id="sec-img" alt="" aria-label="Imagine live de la camera din casă" />
              <div class="live" id="sec-live"><i></i><span>Se conectează…</span></div></div>
          </div>
          <div class="card hidden" id="sec-clip"></div>
          <div class="card hidden" id="sec-push"></div>
        </div>
      </div>`;

    const stateEl = $('#sec-state', root);
    const camEl = $('#sec-cam', root);
    const pushEl = $('#sec-push', root);
    let sec = null;
    let deadline = null;
    let stopFeed = null;
    const clipEl = $('#sec-clip', root);
    let clip = null;
    let clipPlaying = false;
    let clipMode = '';

    // Clipul incidentului: 10 s dinainte de prima mișcare + 20 s după, filmate de camera din casă
    function renderClip() {
      const show = !!clip && canCamera();
      clipEl.classList.toggle('hidden', !show);
      if (!show) { clipEl.innerHTML = ''; clipPlaying = false; clipMode = ''; return; }
      const wait = Math.ceil((Date.parse(clip.ready_at) - Date.now()) / 1000);
      if (wait > 0) {
        clipPlaying = false;
        if (clipMode === 'wait') { $('#sec-clip-wait', clipEl).textContent = wait; return; }
        clipMode = 'wait';
        clipEl.innerHTML = `<div class="card-head"><h2>${icon('camera', 'style="width:16px;height:16px"')}Ce a declanșat alerta</h2></div>
          <div class="small muted">Se înregistrează… gata în <b id="sec-clip-wait">${wait}</b> s.</div>`;
        return;
      }
      if (clipPlaying || clipMode === 'ready') return;
      clipMode = 'ready';
      clipEl.innerHTML = `<div class="card-head"><h2>${icon('camera', 'style="width:16px;height:16px"')}Ce a declanșat alerta</h2></div>
        <div class="small muted" style="line-height:1.5">Înregistrare de la cameră: 10 secunde dinainte de prima mișcare și 20 după.</div>
        <div class="sec-actions"><button class="btn primary" data-c="play">${icon('camera')}Vezi înregistrarea</button></div>`;
    }
    clipEl.addEventListener('click', (e) => {
      if (!e.target.closest('[data-c="play"]') || !clip) return;
      clipPlaying = true;
      clipMode = 'play';
      clipEl.innerHTML = `<div class="card-head"><h2>${icon('camera', 'style="width:16px;height:16px"')}Ce a declanșat alerta</h2></div>
        <div class="cam-box"><img alt="Înregistrarea incidentului" src="/api/vision/clip?name=${encodeURIComponent(clip.name)}&t=${Date.now()}" /></div>
        <div class="sec-actions"><button class="btn" data-c="play">Redă din nou</button></div>`;
      clipEl.querySelector('img').onerror = () => {
        clipPlaying = false;
        clipEl.querySelector('.cam-box').outerHTML = '<div class="notice warn"><div>Înregistrarea nu este disponibilă.</div></div>';
      };
    });
    let renderedKey = '';
    let busy = false;

    $('#sec-settings', root).onclick = () => openSettings(() => sec);

    const remaining = () => (deadline === null ? null : Math.max(0, Math.ceil((deadline - Date.now()) / 1000)));

    async function withCode(title, hint, path) {
      const code = await askCode(title, hint);
      if (code === null) return;
      try {
        await api.post(path, { code });
        toast(path.endsWith('resolve') ? 'Incident închis — sistemul rămâne armat' : 'Sistem dezarmat', 'ok', 3000);
      } catch (e) { toast(e.message, 'error'); }
    }

    function buttons(state) {
      const out = [];
      if (state === 'disarmed') out.push(`<button class="btn big primary" data-a="arm">${icon('lock')}Armează</button>`);
      if (state === 'exit_delay') out.push(`<button class="btn big" data-a="cancel">${icon('x')}Anulează armarea</button>`);
      if (HAS_INCIDENT.includes(state)) {
        out.push(`<button class="btn big primary" data-a="resolve">${icon('check')}E ok — rămâne armat</button>`);
        if (state !== 'escalated') out.push(`<button class="btn big danger" data-a="escalate">${icon('sos')}Trimite la pază</button>`);
      }
      if (state !== 'disarmed' && state !== 'exit_delay') out.push(`<button class="btn big ghost" data-a="disarm">${icon('unlock')}Dezarmează</button>`);
      return out.join('');
    }

    function renderState() {
      if (!sec) { stateEl.innerHTML = '<div class="tiny muted">Se încarcă…</div>'; return; }
      const info = STATE_INFO[sec.state] || STATE_INFO.disarmed;
      const inc = sec.incident;
      const sources = (inc?.sources || []).map((s) => SOURCE_LABELS[s] || s).join(' + ');
      const hints = [];
      if (sec.state === 'disarmed' && !isDevice()) hints.push('Poți arma și apropiind același card de două ori de cititor.');
      if (sec.state !== 'disarmed' && sec.state !== 'exit_delay' && !isDevice()) {
        hints.push(sec.card_presented ? 'Card recunoscut — introdu codul pentru dezarmare.' : 'Pentru dezarmare de pe panou: apropie întâi cardul, apoi introdu codul.');
      }
      if (sec.armed && !sec.camera_ok) hints.push('Camera nu raportează: senzorul de mișcare singur pornește alerta.');
      if (sec.cooldown_remaining_sec > 0 && sec.state === 'armed') hints.push('Pauză după „E ok”: mișcarea este ignorată încă puțin.');
      stateEl.innerHTML = `
        <div class="sec-top">
          <div class="sec-orb ${info.tone}">${icon(sec.state === 'disarmed' ? 'unlock' : HAS_INCIDENT.includes(sec.state) ? 'alert' : 'shield')}</div>
          <div class="grow">
            <div class="sec-title ${info.tone}">${esc(info.title)}</div>
            <div class="small muted" style="line-height:1.5">${esc(info.text)}</div>
          </div>
          <div class="sec-count hidden" id="sec-count"><b></b><span></span></div>
        </div>
        ${inc ? `<div class="notice ${sec.state === 'suspect' ? '' : 'warn'}">${icon('motion')}<div>
          ${sources ? `Văzut de: <b>${esc(sources)}</b>` : 'Incident deschis'}${inc.started_at ? ` · ${esc(fmtTime(inc.started_at))}` : ''}
          ${inc.reason ? `<br>Motiv: ${esc(REASON_LABELS[inc.reason] || inc.reason)}` : ''}</div></div>` : ''}
        ${inc?.dispatch && DISPATCH_INFO[inc.dispatch.status] ? `<div class="notice ${DISPATCH_INFO[inc.dispatch.status][0] === 'ok' ? '' : 'warn'}">${icon('send')}<div><b>${esc(DISPATCH_INFO[inc.dispatch.status][1])}</b>${inc.dispatch.at ? ` · ${esc(fmtTime(inc.dispatch.at))}` : ''}${inc.dispatch.status === 'pending' && sec.monitoring?.link === 'down' ? '<br>Dispeceratul nu răspunde; se reîncearcă.' : ''}</div></div>` : ''}
        ${sec.armed_by && sec.armed ? `<div class="tiny muted">Armat de ${esc(sec.armed_by)}${sec.armed_at ? ` la ${esc(fmtTime(sec.armed_at))}` : ''}</div>` : ''}
        <div class="sec-actions">${buttons(sec.state)}</div>
        ${LINK_INFO[sec.monitoring?.link] ? `<div class="tiny ${sec.monitoring.link === 'down' ? 'sec-bad' : 'muted'}">${esc(LINK_INFO[sec.monitoring.link])}${sec.monitoring.encrypted ? ' · criptată' : ''}</div>` : ''}
        ${hints.map((h) => `<div class="tiny muted">${esc(h)}</div>`).join('')}`;
      tick();
    }

    function tick() {
      const box = $('#sec-count', stateEl);
      if (!box || !sec) return;
      const left = remaining();
      const label = COUNTDOWN_LABEL[sec.state];
      box.classList.toggle('hidden', left === null || !label);
      if (left !== null && label) {
        box.querySelector('b').textContent = left >= 60 ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : `${left}s`;
        box.querySelector('span').textContent = label;
      }
    }
    const timer = setInterval(() => { tick(); if (clip && !clipPlaying) renderClip(); }, 500);

    stateEl.addEventListener('click', async (e) => {
      const a = e.target.closest('[data-a]')?.dataset.a;
      if (!a || busy) return;
      busy = true;
      try {
        if (a === 'arm') {
          if (!can('user')) { toast('Armarea cere un utilizator autentificat (card sau PIN).', 'info'); return; }
          // Confirmarea „Casa securizată!” și blocarea panoului vin din access.js (watchArming)
          markArmingHere();
          await guard(api.post('/api/security/arm'));
        } else if (a === 'cancel') {
          await guard(api.post('/api/security/disarm'), 'Armare anulată');
        } else if (a === 'resolve') {
          await withCode('E totul în regulă?', 'Introdu codul ca să închizi incidentul. Sistemul rămâne armat.', '/api/security/resolve');
        } else if (a === 'disarm') {
          await withCode('Dezarmare', isDevice() ? 'Introdu codul pentru dezarmare.' : 'Apropie cardul de cititor, apoi introdu codul.', '/api/security/disarm');
        } else if (a === 'escalate') {
          if (!can('user')) { toast('Trimiterea la pază cere un utilizator autentificat (card sau PIN).', 'info'); return; }
          if (await confirmModal('Trimiți alerta la pază?', 'Firma de pază va fi anunțată imediat, fără să mai aștepte expirarea timpului.', 'Trimite la pază', true)) {
            await guard(api.post('/api/security/escalate'), 'Escaladare pornită');
          }
        }
      } finally { busy = false; }
    });

    // ------------------------------------------------ Notificări pe telefon
    async function renderPush() {
      if (!isDevice()) { pushEl.classList.add('hidden'); return; }
      pushEl.classList.remove('hidden');
      let st;
      try { st = await pushState(); } catch { st = { support: 'unsupported', permission: 'default', subscribed: false }; }
      const blocked = st.support !== 'ok' ? PUSH_HELP[st.support] : st.permission === 'denied' ? PUSH_HELP.denied : '';
      pushEl.innerHTML = `
        <div class="card-head"><h2>${icon('bell', 'style="width:16px;height:16px"')}Notificări pe acest telefon</h2></div>
        <div class="small muted" style="line-height:1.5">${st.subscribed
          ? 'Pornite. Alertele critice (alarmă, gaz) ajung pe acest telefon chiar cu aplicația închisă.'
          : 'Oprite. Fără notificări, afli de o alertă doar dacă ai aplicația deschisă.'}</div>
        ${blocked ? `<div class="notice warn">${icon('info')}<div>${esc(blocked)}</div></div>` : ''}
        <div class="sec-actions">
          ${st.subscribed
            ? `<button class="btn" data-p="test">${icon('send')}Trimite o probă</button><button class="btn ghost" data-p="off">Oprește</button>`
            : `<button class="btn primary" data-p="on" ${st.support !== 'ok' ? 'disabled' : ''}>${icon('bell')}Pornește notificările</button>`}
        </div>`;
    }
    pushEl.addEventListener('click', async (e) => {
      const p = e.target.closest('[data-p]')?.dataset.p;
      if (!p) return;
      try {
        if (p === 'on') { await enablePush(); toast('Notificări pornite pe acest telefon', 'ok'); }
        if (p === 'off') { await disablePush(); toast('Notificări oprite', 'info'); }
        if (p === 'test') { await sendTestPush(); toast('Probă trimisă — ar trebui să apară în câteva secunde', 'ok'); }
      } catch (err) { toast(err.message, 'error', 7000); }
      renderPush();
    });
    renderPush();

    return {
      update(s) {
        const next = s?.security;
        if (!next) return;
        sec = next;
        deadline = next.seconds_remaining === null || next.seconds_remaining === undefined ? null : Date.now() + next.seconds_remaining * 1000;
        const key = JSON.stringify([next.state, next.incident, next.card_presented, next.camera_ok, next.armed_by, next.cooldown_remaining_sec > 0, s?.access?.level, next.monitoring?.link]);
        if (key !== renderedKey) { renderedKey = key; renderState(); } else tick();

        $('#sec-settings', root).classList.toggle('hidden', !can('admin'));
        const nextClip = next.incident?.clip || null;
        if (nextClip?.name !== clip?.name) { clip = nextClip; clipPlaying = false; clipMode = ''; renderClip(); }

        // Camera live apare cât timp există un incident (și profilul are voie să o vadă)
        const wantCam = HAS_INCIDENT.includes(next.state) && canCamera();
        camEl.classList.toggle('hidden', !wantCam);
        if (wantCam && !stopFeed) stopFeed = startFeed($('#sec-img', root), $('#sec-live span', root));
        if (!wantCam && stopFeed) { stopFeed(); stopFeed = null; }
      },
      destroy() {
        clearInterval(timer);
        stopFeed?.();
      },
    };
  },
};
