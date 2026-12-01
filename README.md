# E2EE Messages

Signal-style end-to-end encrypted chat: X3DH key agreement + Double Ratchet,
with an iMessage-style web UI. No dependencies — Node's WebCrypto does all the crypto.

## Run

```
node server.js
```

Open http://localhost:3000 in two browser windows, join with two names, and chat.
The layout works in phone-sized windows. The server only listens on this computer,
and browsers allow WebCrypto only on HTTPS or localhost, so a real phone would need HTTPS.

**Three-person demo:** open http://localhost:3000/demo to see Samhith's, Abhinay's
and Lokesh's phones side by side. Each one generates its own keys, and you can type
in any of them. The panel underneath shows what the relay receives on each send
(the server also prints it to its console).

## Files

- `signal.js` — the protocol: X3DH, Double Ratchet (forward secrecy, post-compromise
  security, out-of-order messages, skipped-key caps, commit-on-success decryption).
  Same file runs in the browser and in Node.
- `server.js` — untrusted relay: stores key bundles, hands out each one-time prekey
  once, queues encrypted envelopes for offline users. Never sees plaintext.
- `public/` — the web client (UI + session handling).
- `signal.test.js` — `node --test`: round trips, out-of-order/dropped messages,
  tamper rejection, bad-signature rejection, one-time-prekey reuse, forward
  secrecy/replay, post-compromise healing, MAX_SKIP, no-opk fallback.

## Known security bugs (not fixed yet)

- The sender's identity is not verified: the Ed25519 identity key is not bound to the
  X25519 key used in X3DH, so a sender can claim someone else's identity key.
- A forged first message is saved as the session before it is verified (and can use up a
  one-time prekey), which blocks the real contact.
- Concurrent `encrypt` calls on one session reuse the same AES-GCM key and IV.
- `GET /bundle/%` crashes the server.

## Known limits (by design, demo scale)

- Everything is in memory: reloading a page makes a new identity, and old sessions
  with that person break.
- No accounts: anyone can claim any name.
- The server also delivers the app's JavaScript, so a malicious server could send code
  that leaks messages.
- The server sees who messages whom, when, and each message's exact length.
- No safety-number verification, so a malicious server could swap keys (MITM).
- One device per user, one-to-one chats only.

## Deploy on Render

1. On render.com: **New → Web Service**, connect the `Messaging_App` GitHub repo.
2. Runtime **Node**, build command `npm install`, start command `npm start`, free instance.
3. Open the `https://….onrender.com` URL it gives you; everyone uses that same link.

Render sets `PORT`, which makes the server listen publicly. It has no login: anyone with
the link can join under any name, and `/demo` shows who messages whom (never message text).
Chats live only in each browser tab, and the free tier sleeps when idle, so restarts clear users.
