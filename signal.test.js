import { test } from "node:test";
import assert from "node:assert/strict";
import { createIdentity, createPrekeyState, initiateSession, respondSession, encrypt, decrypt, MAX_SKIP } from "./signal.js";

// Fresh Alice→Bob pair with sessions on both sides.
async function pair() {
  const [a, b] = [await createIdentity(), await createIdentity()];
  const bPre = await createPrekeyState(b, 2);
  const bundle = { ...bPre.bundle, opks: bPre.bundle.opks.slice(0, 1) }; // server hands out one
  const { session: alice, x3dh } = await initiateSession(a, bundle);
  const first = await encrypt(alice, "hi bob");
  const bob = await respondSession(b, bPre, x3dh);
  assert.equal(await decrypt(bob, first), "hi bob");
  return { a, b, bPre, alice, bob, x3dh, first };
}

test("round trip, both directions, several turns", async () => {
  const { alice, bob } = await pair();
  for (let i = 0; i < 3; i++) {
    assert.equal(await decrypt(alice, await encrypt(bob, `b${i}`)), `b${i}`);
    assert.equal(await decrypt(bob, await encrypt(alice, `a${i}`)), `a${i}`);
  }
});

test("out-of-order and dropped messages", async () => {
  const { alice, bob } = await pair();
  const m1 = await encrypt(alice, "one");
  const m2 = await encrypt(alice, "two (will arrive last)");
  const m3 = await encrypt(alice, "three");
  assert.equal(await decrypt(bob, m3), "three");
  assert.equal(await decrypt(bob, m1), "one");
  assert.equal(await decrypt(bob, m2), "two (will arrive last)");
  // dropped: m4 never arrives, m5 still decrypts
  await encrypt(alice, "four (lost)");
  const m5 = await encrypt(alice, "five");
  assert.equal(await decrypt(bob, m5), "five");
});

test("tampered message is rejected and the session survives", async () => {
  const { alice, bob } = await pair();
  const msg = await encrypt(alice, "real");
  const forged = { header: { ...msg.header, n: msg.header.n + 1 }, ct: msg.ct };
  await assert.rejects(decrypt(bob, forged));
  const flipped = { header: msg.header, ct: msg.ct.slice(0, -4) + "AAA=" };
  await assert.rejects(decrypt(bob, flipped));
  // fix 1: failed decrypts must not move the ratchet
  assert.equal(await decrypt(bob, msg), "real");
  assert.equal(await decrypt(alice, await encrypt(bob, "still alive")), "still alive");
});

test("bad signed-prekey signature is rejected", async () => {
  const [a, b, mallory] = [await createIdentity(), await createIdentity(), await createIdentity()];
  const bPre = await createPrekeyState(b, 1);
  const evil = await createPrekeyState(mallory, 1);
  const swapped = { ...bPre.bundle, spk: evil.bundle.spk, spkSig: evil.bundle.spkSig };
  await assert.rejects(initiateSession(a, swapped), /signature/);
});

test("a one-time prekey cannot be used twice", async () => {
  const { b, bPre, x3dh } = await pair();
  await assert.rejects(respondSession(b, bPre, x3dh), /one-time/);
});

test("forward secrecy: used keys are gone, replay fails", async () => {
  const { alice, bob } = await pair();
  const msg = await encrypt(alice, "secret");
  assert.equal(await decrypt(bob, msg), "secret");
  assert.equal(bob.skipped.size, 0); // nothing cached
  await assert.rejects(decrypt(bob, msg)); // the message key no longer exists
});

test("post-compromise security: a stolen state goes stale after healing", async () => {
  const { alice, bob } = await pair();
  const stolen = { ...bob, skipped: new Map(bob.skipped) }; // attacker copies Bob's state
  // Healing needs Bob to mix in fresh randomness: that happens when he
  // DH-ratchets (t2) and Alice then ratchets onto his new key (t4).
  assert.equal(await decrypt(alice, await encrypt(bob, "t1")), "t1");
  assert.equal(await decrypt(bob, await encrypt(alice, "t2")), "t2");
  assert.equal(await decrypt(alice, await encrypt(bob, "t3")), "t3");
  const healed = await encrypt(alice, "t4: attacker locked out");
  assert.equal(await decrypt(bob, healed), "t4: attacker locked out");
  await assert.rejects(decrypt(stolen, healed));
});

test("skipping past MAX_SKIP is refused", async () => {
  const { alice, bob } = await pair();
  for (let i = 0; i < MAX_SKIP + 1; i++) await encrypt(alice, "x");
  const far = await encrypt(alice, "too far");
  await assert.rejects(decrypt(bob, far), /skipped/);
});

test("session without a one-time prekey still works", async () => {
  const [a, b] = [await createIdentity(), await createIdentity()];
  const bPre = await createPrekeyState(b, 0);
  const { session: alice, x3dh } = await initiateSession(a, { ...bPre.bundle, opks: [] });
  const first = await encrypt(alice, "no opk left");
  const bob = await respondSession(b, bPre, x3dh);
  assert.equal(await decrypt(bob, first), "no opk left");
});
