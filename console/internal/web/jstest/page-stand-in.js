// SPDX-License-Identifier: GPL-2.0-only
// The stand-in browser of the page tests, built from the real template.
"use strict";
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const dir = path.join(__dirname, "../..");
const read = function (p) { return fs.readFileSync(path.join(dir, p), "utf8"); };
const VOID = { meta: 1, link: 1, input: 1, img: 1, br: 1, hr: 1 };

// ghost answers anything: a call gives itself, a property gives itself, text gives "".
function ghost() {
  const f = function () { return g; };
  const g = new Proxy(f, {
    get(t, k) { return k === Symbol.toPrimitive ? function () { return ""; } : typeof k === "symbol" ? undefined : k === "then" ? undefined : g; },
    set() { return true; },
    construct() { return g; },
  });
  return g;
}

// The selectors the page uses, as a browser reads them: a list (","), each a chain of
// descendants (" ") of compounds of tag, #id, .class, [attr] and [attr=value]. Anything else
// throws, so that a selector the stand-in cannot read is never answered by a ghost (which
// would hide a null the real page gives).
function compound(s) {
  const c = { tag: null, id: null, cls: [], attrs: [] };
  const re = /^([a-zA-Z][a-zA-Z0-9-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="?([^"\]]*)"?)?\]/g;
  let m, at = 0;
  while (at < s.length && (re.lastIndex = at, m = re.exec(s)) && m.index === at) {
    if (m[1]) c.tag = m[1].toLowerCase();
    else if (m[2]) c.id = m[2];
    else if (m[3]) c.cls.push(m[3]);
    else c.attrs.push([m[4], m[5]]);
    at = re.lastIndex;
  }
  if (at !== s.length || s === "") throw new Error("stand-in: selector not understood: " + s);
  return c;
}
function attrOf(x, k) {
  if (k.indexOf("data-") === 0) {
    const d = k.slice(5).replace(/-(\w)/g, function (_, ch) { return ch.toUpperCase(); });
    return d in x.dataset ? String(x.dataset[d]) : undefined;
  }
  if (k === "id") return x.id || undefined;
  if (k === "class") return x.className || x.attrs.class;
  return k in x.attrs ? x.attrs[k] : undefined;
}
function matchCompound(x, c) {
  if (x.tag === "#text") return false;
  if (c.tag && x.tag !== c.tag) return false;
  if (c.id && x.id !== c.id) return false;
  const cls = ((x.className || "") + " " + (x.attrs.class || "")).split(/\s+/);
  for (const k of c.cls) if (cls.indexOf(k) < 0) return false;
  for (const [k, v] of c.attrs) {
    const got = attrOf(x, k);
    if (got === undefined || (v !== undefined && got !== v)) return false;
  }
  return true;
}
function matches(x, sel) {
  return sel.split(",").some(function (part) {
    const chain = part.trim().split(/\s+/).map(compound);
    if (!matchCompound(x, chain[chain.length - 1])) return false;
    let i = chain.length - 2;
    for (let a = x.parent; a && i >= 0; a = a.parent) if (matchCompound(a, chain[i])) i--;
    return i < 0;
  });
}

const CONTROLS = { input: 1, select: 1, textarea: 1, button: 1, fieldset: 1 };

function makeNode(tag, attrs) {
  let self, text = "";
  const n = { tag, attrs: attrs || {}, kids: [], parent: null, dataset: {}, hidden: false, value: "", checked: false,
    disabled: false, className: "", listeners: {}, style: {}, title: "", offsetWidth: 0,
    classList: { toggle() { }, add() { }, remove() { }, contains() { return false; } } };
  Object.keys(n.attrs).forEach(function (k) {
    if (k.indexOf("data-") === 0) n.dataset[k.slice(5).replace(/-(\w)/g, function (_, c) { return c.toUpperCase(); })] = n.attrs[k];
  });
  n.id = n.attrs.id || "";
  n.hidden = "hidden" in n.attrs;
  if ("value" in n.attrs) n.value = n.attrs.value;
  // As a browser's: setting the text takes the children away.
  Object.defineProperty(n, "textContent", { enumerable: true,
    get() { return n.kids.length ? n.kids.map(function (k) { return k.textContent; }).join("") : text; },
    set(v) { n.kids.slice().forEach(function (k) { k.parent = null; }); n.kids.length = 0; text = String(v); } });
  Object.defineProperty(n, "firstChild", { get() { return n.kids[0] || null; } });
  Object.defineProperty(n, "children", { get() { return n.kids.filter(function (k) { return k.tag !== "#text"; }); } });
  Object.defineProperty(n, "childElementCount", { get() { return n.children.length; } });
  Object.defineProperty(n, "parentNode", { get() { return n.parent; } });
  Object.defineProperty(n, "parentElement", { get() { return n.parent; } });
  // A form's controls, as form.elements: by index, and by name.
  Object.defineProperty(n, "elements", { get() {
    const list = n.all().filter(function (x) { return CONTROLS[x.tag]; });
    list.namedItem = function (name) { return list.filter(function (x) { return x.attrs.name === name; })[0] || null; };
    return list;
  } });
  n.setAttribute = function (k, v) { n.attrs[k] = v; };
  n.getAttribute = function (k) { return k in n.attrs ? n.attrs[k] : null; };
  n.addEventListener = function (ev, f) { (n.listeners[ev] = n.listeners[ev] || []).push(f); };
  n.appendChild = function (c) { if (c.parent) c.remove(); c.parent = self; n.kids.push(c); return c; };
  n.insertBefore = function (c) { return n.appendChild(c); };
  n.replaceChild = function (c, was) { if (c.parent) c.remove(); n.kids[n.kids.indexOf(was)] = c; c.parent = self; was.parent = null; return was; };
  n.remove = function () { if (n.parent) { n.parent.kids.splice(n.parent.kids.indexOf(self), 1); n.parent = null; } };
  n.all = function () { return n.kids.reduce(function (a, k) { return a.concat([k], k.all()); }, []); };
  n.connected = function () { for (let x = self; x; x = x.parent) if (x.tag === "html") return true; return false; };
  n.matches = function (s) { return matches(self, s); };
  n.querySelectorAll = function (s) { return n.all().filter(function (x) { return matches(x, s); }); };
  n.querySelector = function (s) { return n.querySelectorAll(s)[0] || null; };
  n.closest = function (s) { for (let x = self; x; x = x.parent) if (matches(x, s)) return x; return null; };
  n.focus = n.click = n.scrollIntoView = function () { };
  self = new Proxy(n, { get(t, k) { return k in t ? t[k] : typeof k === "symbol" || k === "then" ? undefined : ghost(); } });
  return self;
}

// parse builds the tree of the template, its Go actions left out (the Role is admin).
function parse(html, values) {
  html = html.replace(/\{\{\s*\.(\w+)\s*\}\}/g, function (_, k) { return values[k] || ""; }).replace(/\{\{.*?\}\}/g, "");
  const root = makeNode("html", {});
  const stack = [root];
  let body = null;
  const re = /<(\/?)([a-zA-Z0-9]+)((?:[^>"]|"[^"]*")*)>/g;
  let m;
  while ((m = re.exec(html))) {
    const tag = m[2].toLowerCase();
    if (m[1]) {
      for (let i = stack.length - 1; i > 0; i--) if (stack[i].tag === tag) { stack.length = i; break; }
      continue;
    }
    if (tag === "html") continue;
    const attrs = {};
    m[3].replace(/([\w:-]+)(?:="([^"]*)")?/g, function (_, k, v) { attrs[k] = v === undefined ? "" : v.replace(/&#34;|&quot;/g, '"'); });
    const n = makeNode(tag, attrs);
    stack[stack.length - 1].appendChild(n);
    if (tag === "body") body = n;
    if (!VOID[tag]) stack.push(n);
  }
  return { root, body };
}

// run loads the page's scripts as the browser does (the template's order) and gives what
// happened: requests made, errors thrown, the page.
// ports: what /api/ports answers (none when not given); every request is kept in calls
// with its method and body.
// answers: a URL's own answer (any JSON), over the stand-in's.
// opts.store: the browser's localStorage (none kept: a store that holds nothing).
// opts.noTerm: the terminal's library (xterm.js, FitAddon, termtools.js's SLCTerm) is not
// there, as on the real page until console.js loads it; the WebSockets made are counted in
// sockets. opts.firstPorts: first.js ran first (SLCFirstPorts holds the ports it asked for).
async function run(offers, ports, answers, opts) {
  opts = opts || {};
  const { root, body } = parse(read("web/templates/console.html"), { User: "admin", Role: "admin", Host: "", Offers: offers, Assets: "0123456789abcdef" });
  if (offers === null) delete body.dataset.offers;
  const errors = [], requests = [], calls = [], timers = [], dcl = [], keys = [];
  const onRej = function (e) { errors.push("rejected: " + (e && e.stack || e)); };
  process.on("unhandledRejection", onRej);
  const sockets = [], scripts = [];
  const doc = { readyState: "interactive", body, head: root.querySelector("head"), title: "", documentElement: root,
    getElementById: function (id) { return root.all().filter(function (x) { return x.id === id; })[0] || null; },
    querySelectorAll: function (s) { return root.querySelectorAll(s); },
    querySelector: function (s) { return root.querySelector(s); },
    createElement: function (tag) { return makeNode(tag, {}); },
    createTextNode: function () { return makeNode("#text", {}); },
    addEventListener: function (ev, f) { if (ev === "DOMContentLoaded") dcl.push(f); else (doc.listeners[ev] = doc.listeners[ev] || []).push(f); },
    listeners: {},
    dispatchEvent: function (ev) { (doc.listeners[ev.type] || []).forEach(function (f) { f(ev); }); },
    cookie: "" };
  const store = opts.store || { getItem() { return null; }, setItem() { }, removeItem() { } };
  const ctx = {
    document: doc, window: ghost(), location: { host: "unit", href: "", reload() { }, pathname: "/" },
    localStorage: store, sessionStorage: store, navigator: { userAgent: "" },
    Terminal: ghost(), FitAddon: ghost(), SLCKeys: keysStandIn(keys), SLCTerm: ghost(), WebSocket: ghost(), Notification: ghost(),
    matchMedia: function () { return { matches: false, addEventListener() { }, addListener() { } }; },
    ResizeObserver: function () { return { observe() { }, disconnect() { } }; },
    alert() { }, confirm() { return false; }, prompt() { return null; },
    Event, Number, Date, JSON, Math, Array, Object, String, Promise, encodeURIComponent, parseInt, isNaN, Uint8Array, TextEncoder, TextDecoder,
    URL, Blob: function () { }, Error,
    FormData: class { constructor() { this.parts = []; } append(k, v, n) { this.parts.push([k, v, n]); } },
    setInterval(f, ms) { timers.push({ f, ms, every: true }); return timers.length; }, clearInterval() { },
    setTimeout(f, ms) { timers.push({ f, ms }); return timers.length; }, clearTimeout() { },
    requestAnimationFrame() { return 0; }, cancelAnimationFrame() { },
    fetch: async function (url, opts) {
      requests.push(String(url));
      const call = { url: String(url), method: (opts && opts.method) || "GET", body: opts && opts.body };
      calls.push(call);
      // An answer "__unreachable": the unit does not answer (fetch fails). An answer with
      // __status: that status, the rest of it as the body (an error's).
      if (answers && answers[call.url] === "__unreachable") throw new TypeError("Failed to fetch");
      const given = answers && answers[call.url];
      if (given && typeof given === "object" && given.__status) {
        const errBody = Object.assign({}, given);
        delete errBody.__status;
        return { ok: false, status: given.__status, json: async function () { return errBody; }, text: async function () { return ""; }, headers: { get() { return null; } } };
      }
      const answer = function () {
        if (answers && answers[call.url] !== undefined) return JSON.parse(JSON.stringify(answers[call.url]));
        if (call.url === "/api/ports" && ports) return JSON.parse(JSON.stringify(ports));
        const put = /^\/api\/ports\/(\d+)$/.exec(call.url);
        if (put && call.method === "PUT" && ports) return JSON.parse(JSON.stringify(ports.filter(function (p) { return p.n === Number(put[1]); })[0]));
        return /^\/api\/(ports|devices|tags|users)$/.test(call.url) ? [] : {};
      };
      return { ok: true, status: 200, json: async function () { return answer(); }, text: async function () { const a = answer(); return typeof a === "string" ? a : JSON.stringify(a); }, headers: { get() { return null; } } };
    },
    console: { log() { }, error(...a) { errors.push("console.error " + a.join(" ")); }, warn() { } },
  };
  if (opts.noTerm) {
    delete ctx.Terminal;
    delete ctx.FitAddon;
    delete ctx.SLCTerm;
    ctx.WebSocket = function (url) { sockets.push(url); return ghost(); };
    ctx.WebSocket.OPEN = 1;
  }
  if (opts.firstPorts) {
    ctx.SLCFirstPorts = Promise.resolve({ ok: true, status: 200, json: async function () { return JSON.parse(JSON.stringify(opts.firstPorts)); },
      text: async function () { return ""; }, headers: { get() { return null; } } });
  }
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  const tick = function () { return new Promise(function (r) { setImmediate(r); }); };
  try {
    for (const f of ["webterm/term/logic.js", "web/static/ui.js", "webterm/term/keys.js", "webterm/term/termtools.js", "web/static/console.js"]) {
      if (f.endsWith("keys.js") || f.endsWith("termtools.js")) continue; // stand-ins: SLCKeys, SLCTerm
      try { vm.runInContext(read(f), ctx, { filename: f }); } catch (e) { errors.push(f + ": " + e.stack); }
    }
    // The scripts console.js adds at once: a browser may run them before or after the
    // document is ready (opts.lateScripts).
    const added = function () {
      doc.head.kids.filter(function (k) { return k.tag === "script" && typeof k.src === "string"; }).forEach(function (k) {
        const f = "web" + k.src.replace(/\?.*/, "");
        scripts.push(k.src);
        try { vm.runInContext(read(f), ctx, { filename: f }); } catch (e) { errors.push(f + ": " + e.stack); }
      });
    };
    if (!opts.lateScripts) added();
    dcl.forEach(function (f) { try { f(); } catch (e) { errors.push("DOMContentLoaded: " + e.stack); } });
    if (opts.lateScripts) added();
    for (let i = 0; i < 5; i++) await tick();
    timers.slice().forEach(function (t) { try { t.f(); } catch (e) { errors.push("timer: " + e.stack); } });
    for (let i = 0; i < 5; i++) await tick();
  } finally {
    process.off("unhandledRejection", onRej);
  }
  return { errors, requests, calls, doc, ctx, keys, timers, sockets, scripts };
}

// rowsFit (E-34): every row the Keys and Systems tables draw has as many cells as its table
// has columns (its colgroup's, and its header's): a fixed layout gives an extra cell no width.
function rowsFit(doc) {
  for (const id of ["key-list", "sys-list"]) {
    const body = doc.getElementById(id);
    const table = body.parent;
    const cols = table.querySelectorAll("col").length;
    assert.ok(cols > 0, id + ": no colgroup");
    assert.equal(table.querySelectorAll("th").length, cols, id + ": header and colgroup differ");
    body.querySelectorAll("tr").forEach(function (tr) {
      assert.equal(tr.querySelectorAll("td").length, cols, id + ": a row of " + tr.querySelectorAll("td").length + " cells, not " + cols + ": " + tr.textContent);
    });
  }
}

// noFingerprintsAndTitles (E-31): no cell of the tab's tables shows a fingerprint; each
// cell that may be shortened (class "cut") carries its full text in its title.
function noFingerprintsAndTitles(doc) {
  const cellsOf = doc.querySelectorAll("#key-list td").concat(doc.querySelectorAll("#sys-list td"));
  assert.ok(cellsOf.length > 0);
  cellsOf.forEach(function (td) {
    assert.ok(td.textContent.indexOf("SHA256:") < 0, "a fingerprint in plain view: " + td.textContent);
    if ((td.className || "").split(" ").indexOf("cut") >= 0) {
      assert.ok(td.title && td.title.indexOf(td.textContent) >= 0, "a shortened cell without its text in the title: " + td.textContent + " / " + td.title);
    }
  });
  const cut = cellsOf.filter(function (td) { return (td.className || "").split(" ").indexOf("cut") >= 0; });
  assert.ok(cut.length > 0, "no cell may be shortened");
}

// keysStandIn is SLCKeys as a ghost that keeps what each Keys menu was attached with.
function keysStandIn(keys) {
  const g = ghost();
  return new Proxy(g, { get(t, k) { return k === "attach" ? function (btn, opts) { keys.push(opts); } : g[k]; } });
}

const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (r) { setImmediate(r); }); };
// fire runs a node's listeners, as the browser does for an event, and waits for what they ask.
async function fire(node, ev, more) {
  const e = Object.assign({ stopPropagation() { }, preventDefault() { }, target: node, key: "" }, more);
  (node.listeners[ev] || []).forEach(function (f) { f(e); });
  await ticks();
}

module.exports = { read, ghost, makeNode, parse, run, rowsFit, noFingerprintsAndTitles, fire, ticks };
