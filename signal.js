// Signal-style protocol: X3DH key agreement + Double Ratchet.
// Runs on WebCrypto, so the same file works in the browser and in Node tests.
// shortcut: in-memory only, keys are not wiped from memory (JS cannot), demo-scale.

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

export const MAX_SKIP = 64;          // max messages skipped in one chain
export const MAX_STORED_SKIPPED = 256; // total cap on stored skipped keys

// ---------- small helpers ----------

export function b64(buf) {
  const b = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000)
    s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
function concat(...arrs) {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

async function genX() {
  return subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
}
async function pubRaw(pair) {
  return new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
}
async function dh(pair, pubBytes) {
  const pub = await subtle.importKey("raw", pubBytes, { name: "X25519" }, false, []);
  return new Uint8Array(
    await subtle.deriveBits({ name: "X25519", public: pub }, pair.privateKey, 256),
  );
}
async function hkdf(ikm, salt, info, len) {
  const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: te.encode(info) }, key, len * 8,
  ));
}
async function hmacByte(keyBytes, byte) {
  const k = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, new Uint8Array([byte])));
}

// AES-256-GCM with key and IV derived from the one-time message key.
async function aeadKey(mk) {
  const okm = await hkdf(mk, new Uint8Array(32), "msg", 44);
  const key = await subtle.importKey("raw", okm.subarray(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  return { key, iv: okm.subarray(32, 44) };
}
async function aeadEncrypt(mk, plain, ad) {
  const { key, iv } = await aeadKey(mk);
  return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: ad }, key, plain));
}
async function aeadDecrypt(mk, ct, ad) {
  const { key, iv } = await aeadKey(mk);
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv, additionalData: ad }, key, ct));
}

// ---------- identity and prekeys ----------

export async function createIdentity() {
  const sign = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const dhPair = await genX();
  return {
    sign, dh: dhPair,
    edPub: new Uint8Array(await subtle.exportKey("raw", sign.publicKey)),
    dhPub: await pubRaw(dhPair),
  };
}

export async function makeOpks(prekeyState, n) {
  const pubs = [];
  for (let i = 0; i < n; i++) {
    const id = prekeyState.nextOpkId++;
    const pair = await genX();
    prekeyState.opks.set(id, pair);
    pubs.push({ id, pub: b64(await pubRaw(pair)) });
  }
  return pubs;
}

export async function createPrekeyState(identity, numOpks = 10) {
  const spk = await genX();
  const spkPub = await pubRaw(spk);
  const spkSig = new Uint8Array(await subtle.sign("Ed25519", identity.sign.privateKey, spkPub));
  const state = { spk, opks: new Map(), nextOpkId: 0 };
  const opkPubs = await makeOpks(state, numOpks);
  state.bundle = {
    ik: b64(identity.edPub),
    ikDh: b64(identity.dhPub),
    spk: b64(spkPub),
    spkSig: b64(spkSig),
    opks: opkPubs, // server hands these out one at a time
  };
  return state;
}

// ---------- X3DH ----------

const F = new Uint8Array(32).fill(0xff); // domain separator per the X3DH spec

async function x3dhSecret(parts) {
  return hkdf(concat(F, ...parts), new Uint8Array(32), "X3DH", 32);
}

// Alice starts a session from Bob's published bundle (with at most one opk in it).
export async function initiateSession(identity, bundle) {
  const theirIk = unb64(bundle.ik);
  const theirIkDh = unb64(bundle.ikDh);
  const spk = unb64(bundle.spk);
  const ikKey = await subtle.importKey("raw", theirIk, { name: "Ed25519" }, false, ["verify"]);
  if (!(await subtle.verify("Ed25519", ikKey, unb64(bundle.spkSig), spk)))
    throw new Error("bad signed-prekey signature");

  const ek = await genX();
  const parts = [await dh(identity.dh, spk), await dh(ek, theirIkDh), await dh(ek, spk)];
  const opk = bundle.opks[0];
  if (opk) parts.push(await dh(ek, unb64(opk.pub)));
  const sk = await x3dhSecret(parts);

  // Double Ratchet init (Alice): Bob's signed prekey is his first ratchet key.
  const dhs = await genX();
  const state = {
    DHs: dhs, DHsPub: await pubRaw(dhs), DHr: spk,
    RK: sk, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0,
    skipped: new Map(),
    ad: concat(identity.edPub, theirIk),
  };
  [state.RK, state.CKs] = await kdfRk(state.RK, await dh(state.DHs, state.DHr));
  return {
    session: state,
    x3dh: { ik: b64(identity.edPub), ikDh: b64(identity.dhPub), ek: b64(await pubRaw(ek)), opkId: opk ? opk.id : null },
  };
}

// Bob builds his side from Alice's first envelope. Uses up the one-time prekey.
export async function respondSession(identity, prekeyState, x3dh) {
  const theirIk = unb64(x3dh.ik);
  const ek = unb64(x3dh.ek);
  const parts = [
    await dh(prekeyState.spk, unb64(x3dh.ikDh)),
    await dh(identity.dh, ek),
    await dh(prekeyState.spk, ek),
  ];
  if (x3dh.opkId !== null && x3dh.opkId !== undefined) {
    const opk = prekeyState.opks.get(x3dh.opkId);
    if (!opk) throw new Error("unknown or already-used one-time prekey");
    parts.push(await dh(opk, ek));
    prekeyState.opks.delete(x3dh.opkId); // one-time: gone for good
  }
  const sk = await x3dhSecret(parts);
  return {
    DHs: prekeyState.spk, DHsPub: unb64(prekeyState.bundle.spk), DHr: null,
    RK: sk, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0,
    skipped: new Map(),
    ad: concat(theirIk, identity.edPub),
  };
}

// ---------- Double Ratchet ----------

async function kdfRk(rk, dhOut) {
  const okm = await hkdf(dhOut, rk, "ratchet", 64);
  return [okm.subarray(0, 32), okm.subarray(32, 64)];
}
async function kdfCk(ck) {
  return [await hmacByte(ck, 2), await hmacByte(ck, 1)]; // [next ck, mk]
}
function headerAd(state, header) {
  return concat(state.ad, te.encode(JSON.stringify(header)));
}

export async function encrypt(state, text) {
  let mk;
  [state.CKs, mk] = await kdfCk(state.CKs);
  const header = { dh: b64(state.DHsPub), pn: state.PN, n: state.Ns };
  state.Ns++;
  return { header, ct: b64(await aeadEncrypt(mk, te.encode(text), headerAd(state, header))) };
}

async function skipKeys(state, until) {
  if (state.CKr === null) return;
  if (state.Nr + MAX_SKIP < until) throw new Error("too many skipped messages");
  while (state.Nr < until) {
    let mk;
    [state.CKr, mk] = await kdfCk(state.CKr);
    state.skipped.set(`${b64(state.DHr)}|${state.Nr}`, mk);
    state.Nr++;
  }
  // total cap across all chains: drop oldest so a flood can't grow memory forever
  while (state.skipped.size > MAX_STORED_SKIPPED)
    state.skipped.delete(state.skipped.keys().next().value);
}

export async function decrypt(state, msg) {
  const { header } = msg;
  const ct = unb64(msg.ct);
  // Work on a copy; commit only after the auth tag checks out, so a forged
  // message can never wreck the session (Signal spec, "Decrypting messages").
  const s = { ...state, skipped: new Map(state.skipped) };

  let mk;
  const skippedKey = `${header.dh}|${header.n}`;
  if (s.skipped.has(skippedKey)) {
    mk = s.skipped.get(skippedKey);
    s.skipped.delete(skippedKey);
  } else {
    if (s.DHr === null || header.dh !== b64(s.DHr)) {
      await skipKeys(s, header.pn); // keys from the old receiving chain
      // DH ratchet step
      s.PN = s.Ns; s.Ns = 0; s.Nr = 0;
      s.DHr = unb64(header.dh);
      [s.RK, s.CKr] = await kdfRk(s.RK, await dh(s.DHs, s.DHr));
      s.DHs = await genX();
      s.DHsPub = await pubRaw(s.DHs);
      [s.RK, s.CKs] = await kdfRk(s.RK, await dh(s.DHs, s.DHr));
    }
    await skipKeys(s, header.n);
    [s.CKr, mk] = await kdfCk(s.CKr);
    s.Nr++;
  }
  const plain = await aeadDecrypt(mk, ct, headerAd(s, header)); // throws on tamper
  Object.assign(state, s); // commit
  return td.decode(plain);
}
