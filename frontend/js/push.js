// Notificări pe telefon (Web Push): abonarea browserului la hub.
import { api } from './api.js';

const SW_URL = '/app/sw.js';
const SW_SCOPE = '/app/';

/** 'ok' sau motivul pentru care notificările nu pot fi pornite pe acest ecran. */
export function pushSupport() {
  if (!window.isSecureContext) return 'insecure';
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return 'unsupported';
  return 'ok';
}

export const PUSH_HELP = {
  insecure: 'Notificările merg doar prin adresa HTTPS (accesul de la distanță). Asociază telefonul din nou folosind codul QR după pornirea accesului de la distanță.',
  unsupported: 'Browserul acesta nu poate primi notificări. Pe iPhone: deschide în Safari, „Partajează” → „Adaugă pe ecranul principal”, apoi pornește aplicația de acolo.',
  denied: 'Notificările sunt blocate pentru această aplicație. Permite-le din setările telefonului, apoi încearcă din nou.',
};

function registration() {
  return navigator.serviceWorker.register(SW_URL, { scope: SW_SCOPE });
}

function keyBytes(b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** Starea pe acest telefon: { support, permission, subscribed }. */
export async function pushState() {
  const support = pushSupport();
  if (support !== 'ok') return { support, permission: 'default', subscribed: false };
  const reg = await registration();
  const sub = await reg.pushManager.getSubscription();
  let known = false;
  if (sub) {
    try { known = ((await api.get('/api/push/status')).endpoints || []).includes(sub.endpoint); } catch { known = false; }
  }
  return { support, permission: Notification.permission, subscribed: !!sub && known };
}

export async function enablePush() {
  const support = pushSupport();
  if (support !== 'ok') throw new Error(PUSH_HELP[support]);
  const permission = await Notification.requestPermission();
  if (permission !== 'granted') throw new Error(PUSH_HELP.denied);

  const { public_key: publicKey } = await api.get('/api/push/status');
  const reg = await registration();
  await navigator.serviceWorker.ready;
  const options = { userVisibleOnly: true, applicationServerKey: keyBytes(publicKey) };
  let sub;
  try {
    sub = await reg.pushManager.subscribe(options);
  } catch (e) {
    // Abonament vechi, făcut cu altă cheie a hub-ului: îl înlocuim
    const old = await reg.pushManager.getSubscription();
    if (!old) throw e;
    await old.unsubscribe();
    sub = await reg.pushManager.subscribe(options);
  }
  const json = sub.toJSON();
  await api.post('/api/push/subscribe', { endpoint: json.endpoint, keys: json.keys });
}

export async function disablePush() {
  if (pushSupport() !== 'ok') return;
  const reg = await registration();
  const sub = await reg.pushManager.getSubscription();
  await api.post('/api/push/unsubscribe', sub ? { endpoint: sub.endpoint } : {});
  if (sub) await sub.unsubscribe();
}

export function sendTestPush() {
  return api.post('/api/push/test');
}
