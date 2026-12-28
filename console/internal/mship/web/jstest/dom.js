// SPDX-License-Identifier: GPL-2.0-only
// A small stand-in for the browser's DOM, enough for mothership's page scripts in node's
// tests: elements with classes, attributes, data-*, children, text, events that bubble, and
// the simple selectors the scripts use (#id, .class, tag, [attr], [attr="v"] and tag.class,
// one compound selector at a time). Not a test file itself (node --test runs *.test.js).
"use strict";

function Classes(e) { this.e = e; }
Classes.prototype.list = function () { return this.e.className.split(/\s+/).filter(Boolean); };
Classes.prototype.contains = function (c) { return this.list().indexOf(c) >= 0; };
Classes.prototype.add = function () {
  const l = this.list();
  for (const c of arguments) if (l.indexOf(c) < 0) l.push(c);
  this.e.className = l.join(" ");
};
Classes.prototype.remove = function () {
  const out = Array.from(arguments);
  this.e.className = this.list().filter(function (c) { return out.indexOf(c) < 0; }).join(" ");
};
Classes.prototype.toggle = function (c, on) {
  if (on === undefined) on = !this.contains(c);
  if (on) this.add(c); else this.remove(c);
  return on;
};

class Text {
  constructor(t) { this.data = String(t); this.parentNode = null; this.nodeType = 3; }
  get textContent() { return this.data; }
}

class Element {
  constructor(doc, tag) {
    this.ownerDocument = doc;
    this.tagName = tag.toUpperCase();
    this.nodeType = 1;
    this.childNodes = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.className = "";
    this.classList = new Classes(this);
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.tabIndex = -1;
    const styles = {};
    this.style = { setProperty: function (k, v) { styles[k] = v; }, getPropertyValue: function (k) { return styles[k] || ""; } };
  }
  get id() { return this.attrs.id || ""; }
  set id(v) { this.attrs.id = v; }
  get href() { return this.attrs.href || ""; }
  set href(v) { this.attrs.href = v; }
  get type() { return this.attrs.type || ""; }
  set type(v) { this.attrs.type = v; }
  get title() { return this.attrs.title || ""; }
  set title(v) { this.attrs.title = v; }
  get children() { return this.childNodes.filter(function (n) { return n.nodeType === 1; }); }
  get firstChild() { return this.childNodes[0] || null; }
  get firstElementChild() { return this.children[0] || null; }
  get childElementCount() { return this.children.length; }
  get parentElement() { return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null; }
  get textContent() { return this.childNodes.map(function (n) { return n.textContent; }).join(""); }
  set textContent(t) {
    this.childNodes.forEach(function (n) { n.parentNode = null; });
    this.childNodes = [];
    if (t !== "" && t !== null && t !== undefined) this.appendChild(new Text(t));
  }
  setAttribute(k, v) {
    v = String(v);
    if (k === "class") { this.className = v; return; }
    this.attrs[k] = v;
    if (k.indexOf("data-") === 0) this.dataset[k.slice(5).replace(/-([a-z])/g, function (_, c) { return c.toUpperCase(); })] = v;
  }
  getAttribute(k) {
    if (k === "class") return this.className;
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  hasAttribute(k) { return this.getAttribute(k) !== null; }
  removeAttribute(k) { delete this.attrs[k]; }
  appendChild(n) {
    if (typeof n === "string") n = new Text(n);
    if (n.parentNode) n.parentNode.removeChild(n);
    n.parentNode = this;
    this.childNodes.push(n);
    return n;
  }
  cloneNode(deep) {
    const c = new Element(this.ownerDocument, this.tagName.toLowerCase());
    c.className = this.className;
    Object.assign(c.attrs, this.attrs);
    if (deep) this.childNodes.forEach(function (n) { c.appendChild(n.nodeType === 3 ? new Text(n.data) : n.cloneNode(true)); });
    return c;
  }
  append() { for (const n of arguments) this.appendChild(n); }
  insertBefore(n, ref) {
    if (!ref) return this.appendChild(n);
    if (n.parentNode) n.parentNode.removeChild(n);
    n.parentNode = this;
    this.childNodes.splice(this.childNodes.indexOf(ref), 0, n);
    return n;
  }
  removeChild(n) {
    const i = this.childNodes.indexOf(n);
    if (i >= 0) this.childNodes.splice(i, 1);
    n.parentNode = null;
    return n;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  replaceChildren() { this.textContent = ""; this.append.apply(this, arguments); }
  contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
  addEventListener(type, f) { (this.listeners[type] = this.listeners[type] || []).push(f); }
  removeEventListener(type, f) {
    const l = this.listeners[type] || [];
    const i = l.indexOf(f);
    if (i >= 0) l.splice(i, 1);
  }
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    // The path up to the document (only for an element in it), or this alone.
    const path = [];
    for (let x = this; x; x = x.parentNode) path.push(x);
    const d = this.ownerDocument;
    if (path[path.length - 1] === d.root) path.push(d);
    for (const x of (ev.bubbles === false ? [this] : path)) {
      if (ev.stopped) break;
      ev.currentTarget = x;
      (x.listeners[ev.type] || []).slice().forEach(function (f) { f.call(x, ev); });
    }
    return !ev.defaultPrevented;
  }
  focus() { if (this.ownerDocument) this.ownerDocument.activeElement = this; }
  blur() { if (this.ownerDocument && this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = null; }
  click() { return this.dispatchEvent(event("click")); }
  matches(sel) { return matches(this, sel); }
  closest(sel) { for (let x = this; x && x.nodeType === 1; x = x.parentNode) if (x.matches(sel)) return x; return null; }
  all() {
    const out = [];
    (function walk(n) { n.children.forEach(function (k) { out.push(k); walk(k); }); })(this);
    return out;
  }
  querySelectorAll(sel) {
    const parts = sel.split(",").map(function (s) { return s.trim(); });
    return this.all().filter(function (e) { return parts.some(function (p) { return e.matches(p); }); });
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

// matches supports one compound selector: tag, #id, .class (any number) and [attr] or
// [attr="v"] (any number), in any mix.
function matches(e, sel) {
  const re = /([a-zA-Z][\w-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g;
  let m, used = 0;
  while ((m = re.exec(sel)) !== null) {
    used += m[0].length;
    if (m[1] && e.tagName !== m[1].toUpperCase()) return false;
    if (m[2] && e.id !== m[2]) return false;
    if (m[3] && !e.classList.contains(m[3])) return false;
    if (m[4]) {
      const v = e.getAttribute(m[4]);
      if (v === null || (m[5] !== undefined && v !== m[5])) return false;
    }
  }
  if (used !== sel.length) throw new Error("dom stand-in: selector not supported: " + sel);
  return true;
}

function event(type, props) {
  const ev = { type: type, bubbles: true, defaultPrevented: false, stopped: false, target: null };
  ev.preventDefault = function () { ev.defaultPrevented = true; };
  ev.stopPropagation = function () { ev.stopped = true; };
  return Object.assign(ev, props || {});
}

class Document {
  constructor() {
    this.listeners = {};
    this.activeElement = null;
    this.root = new Element(this, "html");
    this.body = new Element(this, "body");
    this.root.appendChild(this.body);
  }
  createElement(tag) { return new Element(this, tag); }
  createTextNode(t) { return new Text(t); }
  getElementById(id) { return this.root.all().find(function (e) { return e.id === id; }) || null; }
  querySelector(sel) { return this.root.querySelector(sel); }
  querySelectorAll(sel) { return this.root.querySelectorAll(sel); }
  addEventListener(type, f) { (this.listeners[type] = this.listeners[type] || []).push(f); }
  removeEventListener(type, f) {
    const l = this.listeners[type] || [];
    const i = l.indexOf(f);
    if (i >= 0) l.splice(i, 1);
  }
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    ev.currentTarget = this;
    (this.listeners[ev.type] || []).slice().forEach(function (f) { f.call(this, ev); }, this);
    return !ev.defaultPrevented;
  }
}

// h builds an element: h(doc, "a#x.y.z", {href: "/"}, [kids or text]).
function h(doc, spec, attrs, kids) {
  const m = /^([a-z0-9]+)((?:[#.][\w-]+)*)$/.exec(spec);
  const e = doc.createElement(m[1]);
  (m[2].match(/[#.][\w-]+/g) || []).forEach(function (p) {
    if (p[0] === "#") e.id = p.slice(1); else e.classList.add(p.slice(1));
  });
  Object.keys(attrs || {}).forEach(function (k) {
    if (k === "hidden") e.hidden = !!attrs[k]; else e.setAttribute(k, attrs[k]);
  });
  (kids || []).forEach(function (k) { e.appendChild(typeof k === "string" ? doc.createTextNode(k) : k); });
  return e;
}

class CustomEvent {
  constructor(type, init) {
    const self = this;
    Object.assign(this, event(type, { bubbles: !!(init && init.bubbles) }));
    this.detail = init && init.detail;
    this.cancelable = !!(init && init.cancelable);
    this.preventDefault = function () { if (self.cancelable) self.defaultPrevented = true; };
    this.stopPropagation = function () { self.stopped = true; };
  }
}

// storage is a stand-in for sessionStorage.
function storage(init) {
  const m = Object.assign({}, init || {});
  return {
    data: m,
    getItem: function (k) { return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; },
    setItem: function (k, v) { m[k] = String(v); },
    removeItem: function (k) { delete m[k]; },
  };
}

module.exports = { Document, Element, Text, CustomEvent, event, h, storage };
