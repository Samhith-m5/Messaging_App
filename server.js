// Untrusted relay: stores key bundles, hands out one-time prekeys (each only
// once), and forwards/queues encrypted envelopes. It never sees plaintext.
// shortcut: in-memory, no auth, anyone can claim any name — demo-scale by design.
import http from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";

const PORT = process.env.PORT ?? 3000;
// A host like Render sets PORT and needs the server reachable; locally it stays on this computer only.
const HOST = process.env.PORT ? "0.0.0.0" : "127.0.0.1";
const users = new Map(); // name -> { bundle, opks:[{id,pub}], queue:[], sse:res|null }
const wire = new Set(); // demo pages watching what the relay receives

const FILES = {
  "/": ["public/index.html", "text/html"],
  "/app.js": ["public/app.js", "text/javascript"],
  "/style.css": ["public/style.css", "text/css"],
  "/signal.js": ["signal.js", "text/javascript"],
  "/demo": ["public/demo.html", "text/html"],
};

function json(res, code, body) {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}
function body(req) {
  return new Promise((resolve, reject) => {
    let data = "", n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > 1e6) { reject(new Error("too big")); req.destroy(); }
      data += c;
    });
    req.on("end", () => { try { resolve(JSON.parse(data)); } catch (e) { reject(e); } });
  });
}
function push(user, event, data) {
  const line = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  if (user.sse) user.sse.write(line);
  else if (event === "msg") user.queue.push(line);
}
function broadcastUsers() {
  for (const u of users.values()) push(u, "users", [...users.keys()]);
}

http.createServer(async (req, res) => {
  const urlPath = req.url.split("?")[0];
  const [route, name] = urlPath.split("/").filter(Boolean).length
    ? ["/" + urlPath.split("/")[1], decodeURIComponent(urlPath.split("/")[2] ?? "")]
    : ["/", ""];
  try {
    if (req.method === "GET" && FILES[urlPath]) {
      const [file, type] = FILES[urlPath];
      res.writeHead(200, { "content-type": type });
      return res.end(await readFile(path.join(import.meta.dirname, file)));
    }
    if (req.method === "POST" && req.url === "/register") {
      const { user, bundle } = await body(req);
      if (typeof user !== "string" || !user || user.length > 32 || !bundle)
        return json(res, 400, { error: "bad register" });
      users.set(user, { bundle: { ...bundle, opks: undefined }, opks: bundle.opks ?? [], queue: [], sse: null });
      broadcastUsers();
      return json(res, 200, { ok: true });
    }
    if (req.method === "GET" && route === "/bundle") {
      const u = users.get(name);
      if (!u) return json(res, 404, { error: "no such user" });
      const opk = u.opks.shift(); // handed out once, then gone
      if (u.opks.length < 3) push(u, "opk-low", { left: u.opks.length });
      return json(res, 200, { ...u.bundle, opks: opk ? [opk] : [] });
    }
    if (req.method === "POST" && req.url === "/opks") {
      const { user, opks } = await body(req);
      const u = users.get(user);
      if (!u || !Array.isArray(opks)) return json(res, 400, { error: "bad opks" });
      u.opks.push(...opks.slice(0, 100));
      return json(res, 200, { ok: true });
    }
    if (req.method === "POST" && req.url === "/send") {
      const received = await body(req);
      const { from, to, envelope } = received;
      const seen = JSON.stringify(received); // the whole body, nothing filtered out
      console.log("relay sees:", seen);
      for (const w of wire) w.write(`data: ${seen}\n\n`);
      const u = users.get(to);
      if (!u) return json(res, 404, { error: "no such user" });
      push(u, "msg", { from, envelope });
      return json(res, 200, { ok: true });
    }
    if (req.method === "GET" && urlPath === "/wire") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.flushHeaders();
      wire.add(res);
      req.on("close", () => wire.delete(res));
      return;
    }
    if (req.method === "GET" && route === "/events") {
      const u = users.get(name);
      if (!u) return json(res, 404, { error: "register first" });
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      u.sse = res;
      for (const line of u.queue.splice(0)) res.write(line);
      broadcastUsers();
      req.on("close", () => { if (u.sse === res) u.sse = null; });
      return;
    }
    json(res, 404, { error: "not found" });
  } catch {
    json(res, 400, { error: "bad request" });
  }
}).listen(PORT, HOST, () => // no auth, and /wire shows all traffic: public only when deployed on purpose
  console.log(`relay on http://${HOST}:${PORT}`));
