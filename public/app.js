import * as sig from "/signal.js";

let me = null, identity, prekeys, current = null;
const sessions = new Map(); // peer -> ratchet state
const chats = new Map();    // peer -> [{who, text}]
const $ = (id) => document.getElementById(id);

async function post(url, data) {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data) });
  if (!r.ok) throw new Error((await r.json()).error ?? r.status);
  return r.json();
}
const chat = (peer) => chats.get(peer) ?? chats.set(peer, []).get(peer);

function renderPeople(names) {
  const ul = $("people");
  ul.innerHTML = "";
  for (const n of names.filter((n) => n !== me)) {
    const li = document.createElement("li");
    li.className = n === current ? "active" : "";
    const last = chat(n).at(-1);
    li.innerHTML = `<div class="avatar"></div><div class="meta"><div class="name"></div><div class="preview"></div></div>`;
    li.querySelector(".avatar").textContent = n[0].toUpperCase();
    li.querySelector(".name").textContent = n;
    li.querySelector(".preview").textContent = last ? last.text : "Tap to start an encrypted chat";
    li.onclick = () => openChat(n);
    ul.append(li);
  }
}

function renderMsgs() {
  const box = $("msgs");
  box.innerHTML = "";
  for (const m of chat(current)) {
    const d = document.createElement("div");
    d.className = `bubble ${m.who}`;
    d.textContent = m.text;
    box.append(d);
  }
  box.scrollTop = box.scrollHeight;
}

function openChat(peer) {
  current = peer;
  $("app").classList.add("in-chat");
  $("chat").classList.remove("empty");
  $("peer-name").textContent = peer;
  $("peer-avatar").textContent = peer[0].toUpperCase();
  renderMsgs();
  refreshPeople();
  $("text").focus();
}

let knownUsers = [];
const refreshPeople = () => renderPeople(knownUsers);

async function receive({ from, envelope }) {
  try {
    if (!sessions.has(from)) {
      if (!envelope.x3dh) throw new Error("message for a session this tab doesn't have");
      sessions.set(from, await sig.respondSession(identity, prekeys, envelope.x3dh));
    }
    chat(from).push({ who: "them", text: await sig.decrypt(sessions.get(from), envelope.msg) });
  } catch (e) {
    chat(from).push({ who: "error", text: `⚠︎ Couldn't decrypt a message (${e.message})` });
  }
  if (current === from) renderMsgs();
  refreshPeople();
}

async function send(text) {
  const to = current;
  let envelope;
  if (!sessions.has(to)) {
    const r = await fetch(`/bundle/${encodeURIComponent(to)}`);
    if (!r.ok) throw new Error("peer not found");
    const { session, x3dh } = await sig.initiateSession(identity, await r.json());
    sessions.set(to, session);
    envelope = { x3dh, msg: await sig.encrypt(session, text) };
  } else {
    envelope = { msg: await sig.encrypt(sessions.get(to), text) };
  }
  await post("/send", { from: me, to, envelope });
  chat(to).push({ who: "me", text });
  renderMsgs();
  refreshPeople();
}

$("join-form").onsubmit = async (e) => {
  e.preventDefault();
  me = $("join-name").value.trim();
  identity = await sig.createIdentity();
  prekeys = await sig.createPrekeyState(identity, 10);
  await post("/register", { user: me, bundle: prekeys.bundle });
  const es = new EventSource(`/events/${encodeURIComponent(me)}`);
  es.addEventListener("msg", (ev) => receive(JSON.parse(ev.data)));
  es.addEventListener("users", (ev) => { knownUsers = JSON.parse(ev.data); refreshPeople(); });
  es.addEventListener("opk-low", async () => {
    await post("/opks", { user: me, opks: await sig.makeOpks(prekeys, 10) });
  });
  $("join").hidden = true;
  $("app").hidden = false;
  $("me-name").textContent = me;
};

$("composer").onsubmit = async (e) => {
  e.preventDefault();
  const text = $("text").value.trim();
  if (!text || !current) return;
  $("text").value = "";
  try { await send(text); } catch (err) {
    chat(current).push({ who: "error", text: `⚠︎ Not sent (${err.message})` });
    renderMsgs();
  }
};
$("back").onclick = () => { current = null; $("app").classList.remove("in-chat"); $("chat").classList.add("empty"); refreshPeople(); };

// Clears this tab's history only; the ratchet session stays so new messages still decrypt.
$("delete-chat").onclick = () => {
  if (!confirm(`Delete your chat with ${current}? This can't be undone.`)) return;
  chats.delete(current);
  renderMsgs();
  refreshPeople();
};

// ?name=X auto-joins, so the demo page can show several views at once
const auto = new URLSearchParams(location.search).get("name");
if (auto) { $("join-name").value = auto; $("join-form").requestSubmit(); }
