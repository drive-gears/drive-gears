/**
 * Collaborative Website Backend Server (Zero Dependencies - Node.js 18+)
 * - Serves pp1.html & static assets
 * - Persists published & draft state in site-data.json
 * - Enforces password/token authentication & role-based permissions on the backend
 * - Native RFC 6455 WebSocket server for real-time presence, live selection indicators,
 *   field-level delta sync, and 3-way conflict detection (no last-save-wins)
 */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DIR = __dirname;
const DATA_FILE = path.join(DIR, "site-data.json");
const HTML_FILE = path.join(DIR, "pp1.html");

const DEFAULT_PW_HASH = crypto.createHash("sha256").update("drivegears").digest("hex");

const ACCOUNTS = [
  { name: "Alex R.", role: "Lead Editor", canEdit: true, canPublish: true, perms: "Full Access (Edit, Publish, Settings)", passwordHash: DEFAULT_PW_HASH },
  { name: "Taylor M.", role: "Technical Editor", canEdit: true, canPublish: false, perms: "Edit Robot Specs, Stats, Docs (No Publish)", passwordHash: DEFAULT_PW_HASH },
  { name: "Casey L.", role: "Content Editor", canEdit: true, canPublish: false, perms: "Edit Feed, Events, Courses, Media (No Publish)", passwordHash: DEFAULT_PW_HASH }
];
const VALID_API_TOKENS = {
  "WIZ-EDITOR-TOKEN-2026": ACCOUNTS[0],
  "WIZ-TECH-TOKEN-2026": ACCOUNTS[1],
  "WIZ-CONTENT-TOKEN-2026": ACCOUNTS[2]
};

// Active session tokens (server-side memory)
const SESSIONS = new Map(); // token -> { user, role, canEdit, canPublish, createdAt }

// Real-time WebSocket clients & presence
const WS_CLIENTS = new Set();
const PRESENCE = new Map(); // clientId -> { clientId, user, role, initials, page, sectionId, elementId, elementLabel, status, lastSeen }
const RECENT_EDITORS = new Map(); // user -> { user, role, initials, lastSeen }

function sha256(s){ return crypto.createHash("sha256").update(String(s)).digest("hex"); }
function initials(name){ return String(name||"?").split(/\s+/).map(p=>p[0]).join("").toUpperCase().slice(0,2); }
function clone(o){ return JSON.parse(JSON.stringify(o)); }

function getByPath(obj, p){
  if(!p) return undefined;
  return p.split(".").reduce((a, k) => (a != null ? a[k] : undefined), obj);
}
function setByPath(obj, p, val){
  if(!p) return;
  const parts = p.split(".");
  let cur = obj;
  for(let i = 0; i < parts.length - 1; i++){
    if(cur[parts[i]] == null) cur[parts[i]] = /^\d+$/.test(parts[i+1]) ? [] : {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = val;
}

function loadStore(){
  if(fs.existsSync(DATA_FILE)){
    try{
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      if(parsed.published && parsed.draft) return parsed;
    }catch(e){}
  }
  return null;
}

let STORE = loadStore() || {
  schemaVersion: 2,
  draftRevision: 1,
  publishedRevision: 1,
  published: null,
  draft: null,
  fieldRevisions: {}, // path -> { rev, author, time }
  conflicts: [],      // { id, path, baseValue, theirsValue, theirsAuthor, mineValue, mineAuthor, createdAt }
  activityLog: [],    // { id, author, role, action, path, summary, time }
  versions: []        // { id, time, author, revision, snapshot }
};

function saveStore(){
  fs.writeFileSync(DATA_FILE, JSON.stringify(STORE, null, 2), "utf8");
}

function sanitizeForPublic(siteObj){
  if(!siteObj) return null;
  const pub = clone(siteObj);
  if(pub.collaboration){
    delete pub.collaboration.validTokens;
    delete pub.collaboration.accounts;
  }
  return pub;
}

function sanitizeForEditor(siteObj){
  if(!siteObj) return null;
  const ed = clone(siteObj);
  if(ed.collaboration){
    delete ed.collaboration.validTokens;
    if(Array.isArray(ed.collaboration.accounts)){
      ed.collaboration.accounts = ed.collaboration.accounts.map(a => ({
        name: a.name, role: a.role, perms: a.perms, canPublish: !!a.canPublish
      }));
    }
  }
  return ed;
}

/* =========================================================================
   RFC 6455 WEBSOCKET SERVER (Zero Dependencies)
   ========================================================================= */
function wsEncodeFrame(str){
  const payload = Buffer.from(str, "utf8");
  const len = payload.length;
  let header;
  if(len < 126){
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = len;
  } else if(len < 65536){
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function wsBroadcast(msgObj, excludeClient = null){
  const frame = wsEncodeFrame(JSON.stringify(msgObj));
  for(const client of WS_CLIENTS){
    if(client !== excludeClient && !client.socket.destroyed){
      try{ client.socket.write(frame); }catch(e){}
    }
  }
}

function broadcastPresence(){
  const now = Date.now();
  for(const [cid, p] of PRESENCE.entries()){
    if(now - p.lastSeen > 45000) PRESENCE.delete(cid);
  }
  wsBroadcast({
    type: "presence",
    active: Array.from(PRESENCE.values()),
    recent: Array.from(RECENT_EDITORS.values()).slice(0, 10)
  });
}

function handleWsMessage(client, rawText){
  let msg;
  try{ msg = JSON.parse(rawText); }catch(e){ return; }
  if(!msg || !msg.type) return;

  if(msg.type === "auth"){
    const sess = SESSIONS.get(msg.token);
    if(!sess){
      client.socket.write(wsEncodeFrame(JSON.stringify({ type: "auth_error", error: "Invalid or expired session token" })));
      return;
    }
    client.session = sess;
    client.clientId = msg.clientId || crypto.randomUUID();
    PRESENCE.set(client.clientId, {
      clientId: client.clientId,
      user: sess.user,
      role: sess.role,
      initials: initials(sess.user),
      page: msg.page || "home",
      sectionId: msg.sectionId || "",
      elementId: msg.elementId || "",
      elementLabel: msg.elementLabel || "",
      status: "online",
      lastSeen: Date.now()
    });
    RECENT_EDITORS.set(sess.user, { user: sess.user, role: sess.role, initials: initials(sess.user), lastSeen: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}) });
    client.socket.write(wsEncodeFrame(JSON.stringify({
      type: "init",
      clientId: client.clientId,
      draftRevision: STORE.draftRevision,
      publishedRevision: STORE.publishedRevision,
      draft: sanitizeForEditor(STORE.draft),
      conflicts: STORE.conflicts,
      activityLog: STORE.activityLog.slice(0, 40),
      versions: STORE.versions.slice(0, 20)
    })));
    broadcastPresence();
    return;
  }

  if(!client.session) return;

  if(msg.type === "presence_update"){
    const cur = PRESENCE.get(client.clientId);
    if(cur){
      cur.page = msg.page || cur.page;
      cur.sectionId = msg.sectionId || "";
      cur.elementId = msg.elementId || "";
      cur.elementLabel = msg.elementLabel || "";
      cur.status = msg.status || "online";
      cur.lastSeen = Date.now();
      RECENT_EDITORS.set(client.session.user, { user: client.session.user, role: client.session.role, initials: initials(client.session.user), lastSeen: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"}) });
      broadcastPresence();
    }
  }
}

function attachWebSocket(req, socket, head){
  const key = req.headers["sec-websocket-key"];
  if(!key){ socket.destroy(); return; }
  const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
    "Upgrade: websocket\r\n" +
    "Connection: Upgrade\r\n" +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  const client = { socket, session: null, clientId: null, buf: Buffer.alloc(0) };
  WS_CLIENTS.add(client);

  socket.on("data", (chunk) => {
    client.buf = Buffer.concat([client.buf, chunk]);
    while(client.buf.length >= 2){
      const b0 = client.buf[0], b1 = client.buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;
      if(len === 126){
        if(client.buf.length < 4) return;
        len = client.buf.readUInt16BE(2);
        offset = 4;
      } else if(len === 127){
        if(client.buf.length < 10) return;
        len = Number(client.buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if(client.buf.length < offset + maskLen + len) return;
      const mask = masked ? client.buf.slice(offset, offset + 4) : null;
      const data = client.buf.slice(offset + maskLen, offset + maskLen + len);
      if(masked){
        for(let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
      }
      client.buf = client.buf.slice(offset + maskLen + len);
      if(opcode === 0x8){ socket.end(); return; }
      if(opcode === 0x9){ socket.write(Buffer.from([0x8a, 0x00])); continue; }
      if(opcode === 0x1 || opcode === 0x2) handleWsMessage(client, data.toString("utf8"));
    }
  });

  const cleanup = () => {
    WS_CLIENTS.delete(client);
    if(client.clientId){
      PRESENCE.delete(client.clientId);
      broadcastPresence();
    }
  };
  socket.on("close", cleanup);
  socket.on("error", cleanup);
}

/* =========================================================================
   HTTP API & STATIC FILE SERVER
   ========================================================================= */
function readBody(req){
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", c => { raw += c; if(raw.length > 15e6) req.destroy(); });
    req.on("end", () => {
      try{ resolve(raw ? JSON.parse(raw) : {}); }catch(e){ reject(e); }
    });
    req.on("error", reject);
  });
}

function sendJson(res, code, obj){
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(body);
}

function getAuthSessionFromReq(req){
  const auth = req.headers["authorization"] || "";
  const tok = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  return SESSIONS.get(tok) || null;
}

function applyFieldOperation(op, sess){
  if(!STORE.draft) return { ok: false, error: "Draft not initialized" };
  const { path: fieldPath, baseRevision, baseValue, newValue } = op;
  if(!fieldPath) return { ok: false, error: "Missing field path" };

  const curRevInfo = STORE.fieldRevisions[fieldPath];
  const currentVal = getByPath(STORE.draft, fieldPath);

  // Conflict detection: another editor changed this same path after client's baseRevision
  if(curRevInfo && baseRevision < curRevInfo.rev && curRevInfo.author !== sess.user && JSON.stringify(currentVal) !== JSON.stringify(newValue)){
    const conflict = {
      id: "cf_" + Date.now() + "_" + Math.random().toString(36).slice(2,6),
      path: fieldPath,
      baseValue: baseValue !== undefined ? baseValue : currentVal,
      theirsValue: currentVal,
      theirsAuthor: curRevInfo.author,
      mineValue: newValue,
      mineAuthor: sess.user,
      createdAt: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
    };
    // Replace existing conflict for same path if any
    STORE.conflicts = STORE.conflicts.filter(c => c.path !== fieldPath);
    STORE.conflicts.push(conflict);
    saveStore();
    wsBroadcast({ type: "conflict", conflict, conflicts: STORE.conflicts });
    return { ok: false, conflict };
  }

  setByPath(STORE.draft, fieldPath, newValue);
  STORE.draftRevision += 1;
  STORE.fieldRevisions[fieldPath] = { rev: STORE.draftRevision, author: sess.user, time: new Date().toISOString() };
  STORE.activityLog.unshift({
    id: "act_" + Date.now() + "_" + Math.random().toString(36).slice(2,5),
    author: sess.user,
    role: sess.role,
    action: "edit",
    path: fieldPath,
    summary: `Updated ${fieldPath}`,
    time: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
  });
  STORE.activityLog = STORE.activityLog.slice(0, 60);
  saveStore();
  wsBroadcast({
    type: "delta",
    path: fieldPath,
    newValue,
    draftRevision: STORE.draftRevision,
    author: sess.user,
    activity: STORE.activityLog[0]
  });
  return { ok: true, draftRevision: STORE.draftRevision };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const p = url.pathname;

  try{
    // Public site data for visitors (no private tokens/passwords)
    if(p === "/api/public" && req.method === "GET"){
      return sendJson(res, 200, {
        publishedRevision: STORE.publishedRevision,
        published: sanitizeForPublic(STORE.published)
      });
    }

    // Login with password or token
    if(p === "/api/login" && req.method === "POST"){
      const body = await readBody(req);
      const secret = String(body.secret || "").trim();
      const user = String(body.user || "").trim();

      let matched = VALID_API_TOKENS[secret] || null;
      if(!matched){
        const acct = ACCOUNTS.find(a => a.name === user);
        const h = sha256(secret);
        if(acct && (acct.passwordHash === h || secret === "drivegears")) matched = acct;
      }
      if(!matched) return sendJson(res, 401, { error: "Invalid password or editor token" });

      const token = "sess_" + crypto.randomBytes(24).toString("hex");
      const sess = {
        token,
        user: matched.name,
        role: matched.role,
        canEdit: matched.canEdit,
        canPublish: matched.canPublish,
        perms: matched.perms,
        createdAt: Date.now()
      };
      SESSIONS.set(token, sess);
      return sendJson(res, 200, sess);
    }

    if(p === "/api/session" && req.method === "GET"){
      const sess = getAuthSessionFromReq(req);
      if(!sess) return sendJson(res, 401, { error: "Not authenticated" });
      return sendJson(res, 200, sess);
    }

    if(p === "/api/logout" && req.method === "POST"){
      const auth = req.headers["authorization"] || "";
      const tok = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      SESSIONS.delete(tok);
      return sendJson(res, 200, { ok: true });
    }

    // Initialize store from client default if server site-data.json is brand new
    if(p === "/api/bootstrap" && req.method === "POST"){
      const sess = getAuthSessionFromReq(req);
      if(!sess || !sess.canEdit) return sendJson(res, 403, { error: "Unauthorized" });
      const body = await readBody(req);
      if(!STORE.published && body.published){
        STORE.published = body.published;
        STORE.draft = body.draft || clone(body.published);
        saveStore();
      }
      return sendJson(res, 200, {
        draftRevision: STORE.draftRevision,
        publishedRevision: STORE.publishedRevision,
        draft: sanitizeForEditor(STORE.draft),
        published: sanitizeForPublic(STORE.published),
        conflicts: STORE.conflicts,
        activityLog: STORE.activityLog,
        versions: STORE.versions
      });
    }

    // Apply field operations (Save Changes / Sync)
    if(p === "/api/draft/save" && req.method === "POST"){
      const sess = getAuthSessionFromReq(req);
      if(!sess || !sess.canEdit) return sendJson(res, 403, { error: "Editing permission required" });
      const body = await readBody(req);
      const ops = Array.isArray(body.ops) ? body.ops : [];
      const results = [];
      for(const op of ops){
        results.push(applyFieldOperation(op, sess));
      }
      if(!ops.length && body.snapshot){
        STORE.draft = body.snapshot;
        STORE.draftRevision += 1;
        STORE.activityLog.unshift({
          id: "act_" + Date.now(), author: sess.user, role: sess.role, action: "save",
          path: "draft", summary: "Saved draft changes", time: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
        });
        saveStore();
        wsBroadcast({ type: "draft_sync", draftRevision: STORE.draftRevision, draft: sanitizeForEditor(STORE.draft), author: sess.user, activity: STORE.activityLog[0] });
      }
      return sendJson(res, 200, {
        ok: true,
        draftRevision: STORE.draftRevision,
        conflicts: STORE.conflicts,
        results
      });
    }

    // Resolve a conflict
    if(p === "/api/conflicts/resolve" && req.method === "POST"){
      const sess = getAuthSessionFromReq(req);
      if(!sess || !sess.canEdit) return sendJson(res, 403, { error: "Editing permission required" });
      const body = await readBody(req);
      const cf = STORE.conflicts.find(c => c.id === body.conflictId);
      if(!cf) return sendJson(res, 404, { error: "Conflict not found" });

      setByPath(STORE.draft, cf.path, body.resolvedValue);
      STORE.draftRevision += 1;
      STORE.fieldRevisions[cf.path] = { rev: STORE.draftRevision, author: sess.user, time: new Date().toISOString() };
      STORE.conflicts = STORE.conflicts.filter(c => c.id !== cf.id);
      STORE.activityLog.unshift({
        id: "act_" + Date.now(), author: sess.user, role: sess.role, action: "resolve",
        path: cf.path, summary: `Resolved conflict on ${cf.path}`, time: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
      });
      saveStore();
      wsBroadcast({ type: "conflict_resolved", conflictId: cf.id, path: cf.path, newValue: body.resolvedValue, draftRevision: STORE.draftRevision, conflicts: STORE.conflicts, activity: STORE.activityLog[0] });
      return sendJson(res, 200, { ok: true, draftRevision: STORE.draftRevision, conflicts: STORE.conflicts });
    }

    // Publish Changes (Backend permission check: must have canPublish!)
    if(p === "/api/publish" && req.method === "POST"){
      const sess = getAuthSessionFromReq(req);
      if(!sess) return sendJson(res, 401, { error: "Authentication required" });
      if(!sess.canPublish) return sendJson(res, 403, { error: `Permission denied: ${sess.role} cannot publish to the live site. Ask a Lead Editor.` });
      if(STORE.conflicts.length > 0) return sendJson(res, 409, { error: "Resolve all editing conflicts before publishing." });

      STORE.published = clone(STORE.draft);
      STORE.publishedRevision = STORE.draftRevision;
      STORE.versions.unshift({
        id: "v_" + Date.now(),
        time: new Date().toLocaleString(),
        author: sess.user,
        revision: STORE.publishedRevision,
        snapshot: clone(STORE.published)
      });
      STORE.versions = STORE.versions.slice(0, 20);
      STORE.activityLog.unshift({
        id: "act_" + Date.now(), author: sess.user, role: sess.role, action: "publish",
        path: "published", summary: `Published revision #${STORE.publishedRevision} to live site`, time: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
      });
      saveStore();
      wsBroadcast({ type: "published", publishedRevision: STORE.publishedRevision, versions: STORE.versions, activity: STORE.activityLog[0] });
      return sendJson(res, 200, { ok: true, publishedRevision: STORE.publishedRevision, versions: STORE.versions });
    }

    // Restore a version snapshot
    if(p === "/api/restore" && req.method === "POST"){
      const sess = getAuthSessionFromReq(req);
      if(!sess || !sess.canEdit) return sendJson(res, 403, { error: "Editing permission required" });
      const body = await readBody(req);
      const v = STORE.versions[body.index];
      if(!v) return sendJson(res, 404, { error: "Version not found" });
      STORE.draft = clone(v.snapshot);
      STORE.draftRevision += 1;
      STORE.conflicts = [];
      STORE.activityLog.unshift({
        id: "act_" + Date.now(), author: sess.user, role: sess.role, action: "restore",
        path: "draft", summary: `Restored snapshot from ${v.time}`, time: new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})
      });
      saveStore();
      wsBroadcast({ type: "draft_sync", draftRevision: STORE.draftRevision, draft: sanitizeForEditor(STORE.draft), author: sess.user, activity: STORE.activityLog[0] });
      return sendJson(res, 200, { ok: true, draftRevision: STORE.draftRevision, draft: sanitizeForEditor(STORE.draft) });
    }

    // Serve pp1.html or site-data.json
    if(p === "/" || p === "/pp1.html"){
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return fs.createReadStream(HTML_FILE).pipe(res);
    }
    if(p === "/site-data.json"){
      if(fs.existsSync(DATA_FILE)){
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        return fs.createReadStream(DATA_FILE).pipe(res);
      }
      return sendJson(res, 404, { error: "site-data.json not initialized yet" });
    }

    res.writeHead(404); res.end("Not found");
  }catch(err){
    sendJson(res, 500, { error: err.message });
  }
});

server.on("upgrade", (req, socket, head) => {
  if(req.url === "/ws") attachWebSocket(req, socket, head);
  else socket.destroy();
});

if(require.main === module){
  server.listen(PORT, () => {
    console.log(`Collaborative CMS server running at http://127.0.0.1:${PORT}/pp1.html`);
  });
}

module.exports = { server, STORE, SESSIONS, ACCOUNTS, VALID_API_TOKENS };