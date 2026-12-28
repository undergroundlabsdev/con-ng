// SPDX-License-Identifier: GPL-2.0-only
// mothership's front page (templates/home.html): the Branches button slides down the tree
// of branches, ports and constellations (GET /api/tree/{id}, one branch at a time, and its
// filter GET /api/tree?q=), and the strip holds the person's bookmarked ports, each with its
// state as its unit answers (GET /api/bookmarks), then the pinned constellations (GET
// /api/pinned): asked at once, then every 10 s.
//
// Opening a port fires the event "ms:open" on document, detail {device, port, label},
// cancelable: the terminal windows (windows.js) take it and call preventDefault; when
// nobody does, the port's link is followed instead. A bookmark set or cleared (here or in a
// window's header) is the event "ms:bookmark", detail {device, port, on}: the tree and the
// strip show it. The session's end is the event "ms:gone" (the windows close their sockets).
//
// Only what is on screen is asked for: the strip every 10 s; the tree's open branches
// every 10 s while the tree is shown; the filter 300 ms after the last key. A 401 means the
// session ended: the page goes to /login, once, and stops asking. Names and what units tell
// are put in as text (textContent), never as HTML; a colour only after M.colorOK.
"use strict";
var Home = (function () {
  var POLL = 10000, QUIET = 300;
  var btn = document.getElementById("branchesbtn");
  var tree = document.getElementById("tree");
  var list = document.getElementById("treelist");
  var qBox = document.getElementById("treeq");
  var note = document.getElementById("treenote");
  var msg = document.getElementById("treemsg");
  var strip = document.getElementById("strip");
  var marks = document.getElementById("marks");
  var pinnedBox = document.getElementById("pinnedc");

  var root = tree.getAttribute("data-root") || "";
  var rootName = tree.getAttribute("data-root-name") || "Root";
  var state = M.treeState(sessionStore(), root);
  var nodes = {};    // branch id -> its last answer
  var parents = {};  // branch id -> its parent's id, as the answers tell
  var loading = {};  // branch id -> asked, not answered yet
  var shown = false; // the tree is down
  var query = "";    // the filter, as last asked
  var found = null;  // its answer, while the filter is not empty
  var focusTo = "";  // the item to focus once drawn (openTree(id))
  var gone = false;  // the session ended: on the way to /login
  var treeTimer = null, qTimer = null, stripTimer = null;

  function sessionStore() {
    try { return sessionStorage; } catch (e) { return null; } // refused by the browser's settings
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function enc(s) { return encodeURIComponent(s); }
  function portHref(device, port) { return "/d/" + enc(device) + "/p/" + port; }

  // chip is a tag: its name on its colour, in the ink that reads on it (as the unit's).
  function chip(t) {
    var c = el("span", "tagchip", t.name);
    if (M.colorOK(t.color)) c.style.background = t.color;
    if (M.colorOK(t.ink)) c.style.color = t.ink;
    return c;
  }
  function chips(tags) {
    var box = el("span", "tags");
    (tags || []).forEach(function (t) { box.appendChild(chip(t)); });
    return box;
  }

  function show(p, text) {
    p.textContent = text || "";
    p.hidden = !text;
  }

  // --- Asking mothership. ---
  function toLogin() {
    if (gone) return;
    gone = true;
    clearInterval(stripTimer);
    clearInterval(treeTimer);
    clearTimeout(qTimer);
    document.dispatchEvent(new CustomEvent("ms:gone"));
    location.assign("/login");
  }
  // failed turns an answer that is not 2xx into an error with the server's reason.
  function failed(r) {
    if (r.status === 401) toLogin();
    return r.json().then(function (j) { return j && j.error; }, function () { return ""; }).then(function (why) {
      var e = new Error(why || "mothership answered HTTP " + r.status + ".");
      e.status = r.status;
      throw e;
    });
  }
  function getJSON(url) {
    if (gone) return Promise.reject(new Error("not logged in"));
    return fetch(url, { cache: "no-store", credentials: "same-origin" }).then(function (r) {
      return r.ok ? r.json() : failed(r);
    });
  }
  function postJSON(url, body) {
    if (gone) return Promise.reject(new Error("not logged in"));
    return fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body) }).then(function (r) {
      if (!r.ok) return failed(r);
    });
  }

  // openPort asks for the port's terminal window (or its link, when no window takes it).
  function openPort(device, port, label) {
    var ev = new CustomEvent("ms:open", { detail: { device: device, port: port, label: label || "" }, cancelable: true });
    if (document.dispatchEvent(ev)) location.assign(portHref(device, port));
  }
  // plainClick is a click the page takes; with a modifier it is the browser's (a new tab).
  function plainClick(ev) {
    return !(ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey || (ev.button !== undefined && ev.button !== 0));
  }

  // --- The strip: the person's bookmarks, then the pinned constellations, as tiles. ---
  // markTile is a bookmarked port (as templates/home.html draws it: keep the two alike): a
  // link when it can be opened now, else not.
  function markTile(b) {
    var cls = "mtile port " + (b.access ? "" : "closed ") + (b.online ? "up" : "down") + (b.alert ? " bad" : "");
    var a;
    if (b.access) {
      a = el("a", cls);
      a.href = portHref(b.device, M.portRef(b.port, b.usb));
    } else {
      a = el("div", cls);
      a.title = "This port cannot be opened now.";
    }
    a.setAttribute("data-device", b.device);
    a.setAttribute("data-port", String(M.portRef(b.port, b.usb)));
    a.appendChild(el("span", "name", b.label));
    a.appendChild(el("span", "state", b.state));
    if (b.tags && b.tags.length) a.appendChild(chips(b.tags));
    return a;
  }
  function constTile(c) {
    var a = el("a", "mtile constellation" + (c.bad ? " bad" : ""));
    a.href = "/c/" + enc(c.id);
    if (M.colorOK(c.color)) a.style.setProperty("--c", c.color);
    a.appendChild(el("span", "name", c.name));
    a.appendChild(el("span", "count", c.count));
    return a;
  }
  function drawStrip(list) {
    marks.textContent = "";
    if (!list.length) marks.appendChild(el("p", "dim empty", "No bookmarked ports yet: ☆ a port in the Branches tree to keep it here."));
    list.forEach(function (b) { marks.appendChild(markTile(b)); });
  }
  function drawPinned(list) {
    pinnedBox.textContent = "";
    list.forEach(function (c) { pinnedBox.appendChild(constTile(c)); });
  }
  function refreshStrip() {
    return Promise.all([getJSON("/api/bookmarks"), getJSON("/api/pinned")]).then(function (both) {
      drawStrip(both[0] || []);
      drawPinned(both[1] || []);
      strip.classList.remove("stale");
    }, function () {
      if (!gone) strip.classList.add("stale"); // shown as not current until a poll succeeds
    });
  }
  strip.addEventListener("click", function (ev) {
    var a = ev.target.closest ? ev.target.closest("a.port") : null;
    if (!a || !plainClick(ev)) return;
    ev.preventDefault();
    var name = a.querySelector(".name");
    openPort(a.getAttribute("data-device"), M.refOf(a.getAttribute("data-port")), name ? name.textContent : "");
  });

  // --- The tree. ---
  // Each item is an <li role="treeitem"> with data-key: "b:ID" a branch, "p:DEVICE:N" a
  // port, "c:ID" a constellation, "g:PATH" a path in the filter's answer.
  function item(key, cls) {
    var li = el("li", cls);
    li.setAttribute("role", "treeitem");
    li.tabIndex = -1;
    li.dataset.key = key;
    return li;
  }
  function dimItem(text, cls) {
    var li = el("li", "dim tnote" + (cls ? " " + cls : ""), text);
    li.setAttribute("role", "none");
    return li;
  }

  function branchItem(b) {
    var n = nodes[b.id], open = state.isOpen(b.id);
    var name = n ? n.name : b.name;
    var li = item("b:" + b.id, "tbranch");
    li.dataset.id = b.id;
    li.setAttribute("aria-expanded", open ? "true" : "false");
    var row = el("div", "trow");
    row.appendChild(el("span", "twisty", open ? "▾" : "▸"));
    var sw = el("span", "swatch");
    var color = n ? n.color : b.color;
    if (M.colorOK(color)) sw.style.background = color;
    row.appendChild(sw);
    row.appendChild(el("span", "bname", name));
    if (b.count) {
      var c = el("span", "count", b.count);
      c.title = "ports online / ports";
      row.appendChild(c);
    }
    if (n ? n.admin : b.admin) { // the parent's answer says so before this one is asked
      var g = el("a", "gear", "⚙");
      g.href = "/b/" + enc(b.id) + "/edit";
      g.title = "Manage " + name;
      g.setAttribute("aria-label", g.title);
      g.tabIndex = -1;
      row.appendChild(g);
    }
    li.appendChild(row);
    if (!open) return li;
    var group = el("ul", "tgroup");
    group.setAttribute("role", "group");
    if (!n) {
      group.appendChild(dimItem("Asking…"));
    } else {
      if (n.note) group.appendChild(dimItem(n.note, "bnote"));
      n.branches.forEach(function (c) { group.appendChild(branchItem(c)); });
      n.units.forEach(function (u) {
        if (!u.ports.length) {
          group.appendChild(dimItem(u.name + ": no ports known" + (u.online ? "" : u.since ? " (offline since " + u.since + ")" : " (offline)")));
        }
        u.ports.forEach(function (p) { group.appendChild(portItem(u.id, p)); });
      });
      n.constellations.forEach(function (c) { group.appendChild(constItem(c)); });
      if (group.childNodes.length === (n.note ? 1 : 0)) group.appendChild(dimItem(n.path_only ? "Nothing here for you." : "Nothing here yet."));
    }
    li.appendChild(group);
    return li;
  }

  function portItem(device, p) {
    var ref = M.portRef(p.n, p.usb);
    var li = item("p:" + device + ":" + ref, "tport" + (p.access ? "" : " off"));
    li.dataset.device = device;
    li.dataset.port = String(ref);
    li.dataset.marked = p.bookmarked ? "1" : "";
    if (p.access) li.dataset.access = p.access;
    var mk = M.portMark(p);
    var row = el("div", "trow");
    var dot = el("span", "pdot st-" + mk.cls, mk.glyph);
    dot.title = mk.text;
    row.appendChild(dot);
    var label;
    if (p.access) {
      label = el("a", "plabel", p.label);
      label.href = portHref(device, ref);
      label.tabIndex = -1;
    } else {
      label = el("span", "plabel", p.label);
      label.title = "This port cannot be opened now.";
    }
    row.appendChild(label);
    row.appendChild(el("span", "pstate", p.state));
    if (p.tags && p.tags.length) row.appendChild(chips(p.tags));
    if (p.kind === "system") {
      li.dataset.system = "1"; // a defined system: no bookmark
    } else {
      var star = el("button", "star plain", p.bookmarked ? "★" : "☆");
      star.type = "button";
      star.tabIndex = -1;
      star.title = p.bookmarked ? "Remove the bookmark (b)" : "Bookmark this port (b)";
      star.setAttribute("aria-label", star.title);
      star.setAttribute("aria-pressed", p.bookmarked ? "true" : "false");
      row.appendChild(star);
    }
    li.appendChild(row);
    return li;
  }

  function constItem(c) {
    var li = item("c:" + c.id, "tconst");
    var row = el("div", "trow");
    var a = el("a", "cname", "✦ " + c.name);
    a.href = "/c/" + enc(c.id);
    a.tabIndex = -1;
    row.appendChild(a);
    row.appendChild(el("span", "count", "(" + c.count + ")"));
    li.appendChild(row);
    return li;
  }

  // drawMatches draws the filter's answer: its ports under their branches' paths.
  function drawMatches() {
    var groups = [], byPath = {};
    found.matches.forEach(function (m) {
      var p = M.pathText(m.path);
      if (!byPath[p]) {
        byPath[p] = { path: p, list: [] };
        groups.push(byPath[p]);
      }
      byPath[p].list.push(m);
    });
    groups.forEach(function (g) {
      var li = item("g:" + g.path, "tpath");
      li.setAttribute("aria-expanded", "true");
      li.appendChild(el("div", "trow pathname", g.path));
      var ul = el("ul", "tgroup");
      ul.setAttribute("role", "group");
      g.list.forEach(function (m) { ul.appendChild(portItem(m.unit.id, m.port)); });
      li.appendChild(ul);
      list.appendChild(li);
    });
  }

  function keyOf(e) { return e && e.dataset && e.dataset.key || ""; }
  function items() { return Array.prototype.slice.call(list.querySelectorAll('li[role="treeitem"]')); }
  function itemByKey(key) {
    var all = items();
    for (var i = 0; i < all.length; i++) if (all[i].dataset.key === key) return all[i];
    return null;
  }
  function focusItem(li) {
    items().forEach(function (x) { x.tabIndex = -1; });
    li.tabIndex = 0;
    li.focus();
  }

  // render draws the tree (or the filter's answer) again, keeping the focus where it was.
  function render() {
    var had = list.contains(document.activeElement) ? keyOf(document.activeElement) : "";
    list.textContent = "";
    if (found) drawMatches();
    else if (query) list.appendChild(dimItem("Searching…"));
    else list.appendChild(branchItem({ id: root, name: rootName }));
    var to = focusTo && itemByKey(focusTo);
    if (focusTo && !to && !asking()) focusTo = ""; // it will not be drawn: never take the focus later
    if (to) {
      focusTo = "";
      focusItem(to);
    } else if (had && itemByKey(had)) {
      focusItem(itemByKey(had));
    } else if (items().length) {
      items()[0].tabIndex = 0;
    }
  }

  // onScreen are the open branches shown: Root, if open, and the open ones within.
  function onScreen() {
    var out = [];
    (function walk(id, depth) {
      if (depth > 1000 || !state.isOpen(id)) return;
      out.push(id);
      if (nodes[id]) nodes[id].branches.forEach(function (c) { walk(c.id, depth + 1); });
    })(root, 0);
    return out;
  }

  // asking says whether a branch's answer is awaited (one that may draw more items).
  function asking() {
    for (var id in loading) if (loading[id]) return true;
    return false;
  }

  function load(id) {
    if (loading[id] || gone) return;
    loading[id] = true;
    getJSON("/api/tree/" + enc(id)).then(function (n) {
      loading[id] = false;
      nodes[id] = n;
      n.branches.forEach(function (c) { parents[c.id] = id; });
      tree.classList.remove("stale");
      if (!shown) return;
      // Its open sub-branches not asked for yet (opened before, or by ?tree=), asked before
      // the drawing, so that a focus waiting for one of them is kept.
      n.branches.forEach(function (c) { if (state.isOpen(c.id) && !nodes[c.id]) load(c.id); });
      render();
    }, function (e) {
      loading[id] = false;
      if (gone) return;
      if (e.status === 404) { // gone, or no longer to be seen
        delete nodes[id];
        state.set(id, false);
        if (shown) render();
        return;
      }
      tree.classList.add("stale");
    });
  }
  function refreshTree() {
    if (!shown || gone || query) return; // while filtering, the tree is not on screen
    onScreen().forEach(load);
  }

  function setOpen(id, on) {
    state.set(id, on);
    render();
    if (on) load(id);
  }

  function openTree(branchID) {
    if (gone) return;
    if (branchID) { // open the way to it, as far as the answers tell
      for (var id = branchID, i = 0; id && i < 1000; id = parents[id], i++) state.set(id, true);
      focusTo = "b:" + branchID;
    }
    if (!shown) {
      shown = true;
      tree.classList.add("open");
      btn.setAttribute("aria-expanded", "true");
      treeTimer = setInterval(refreshTree, POLL);
      if (qBox.value.trim() || query) { // the filter's answer of before may be old: ask again
        found = null;
        search();
      }
    }
    refreshTree(); // first, so that the drawing knows what is being asked
    render();
    if (!branchID) qBox.focus();
  }
  function closeTree() {
    if (!shown) return;
    shown = false;
    tree.classList.remove("open");
    btn.setAttribute("aria-expanded", "false");
    clearInterval(treeTimer);
    treeTimer = null;
    clearTimeout(qTimer); // a search typed, not sent yet: not sent
    focusTo = "";
    if (tree.contains(document.activeElement)) btn.focus();
  }

  // toggleMark sets or clears the port's bookmark; ms:bookmark then shows it everywhere.
  function toggleMark(li) {
    var device = li.dataset.device, port = M.refOf(li.dataset.port), on = !li.dataset.marked;
    show(msg, "");
    postJSON("/api/bookmarks", { device: device, port: port, on: on }).then(function () {
      document.dispatchEvent(new CustomEvent("ms:bookmark", { detail: { device: device, port: port, on: on } }));
    }, function (e) {
      if (!gone) show(msg, e.message);
    });
  }
  // A bookmark set or cleared, here or in a window: the tree shows it, the strip is asked again.
  document.addEventListener("ms:bookmark", function (ev) {
    var d = ev.detail || {};
    marked(d.device, d.port, !!d.on);
    if (shown) render();
    refreshStrip();
  });
  // marked notes a bookmark in the answers kept, so that the tree shows it at once.
  function marked(device, port, on) {
    function each(p) { if (M.portRef(p.n, p.usb) === port) p.bookmarked = on; }
    Object.keys(nodes).forEach(function (id) {
      nodes[id].units.forEach(function (u) { if (u.id === device) u.ports.forEach(each); });
    });
    if (found) found.matches.forEach(function (m) { if (m.unit.id === device) each(m.port); });
  }

  // activate is Enter or a click on an item: a branch opens or closes, a port opens, a
  // constellation's page opens.
  function activate(li, ev) {
    var key = keyOf(li);
    if (key.indexOf("b:") === 0) {
      setOpen(li.dataset.id, !state.isOpen(li.dataset.id));
    } else if (key.indexOf("p:") === 0) {
      if (!li.dataset.access) return;
      if (ev) ev.preventDefault();
      closeTree();
      openPort(li.dataset.device, M.refOf(li.dataset.port), li.querySelector(".plabel").textContent);
    } else if (key.indexOf("c:") === 0 && !ev) {
      location.assign(li.querySelector("a.cname").getAttribute("href"));
    }
  }

  list.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest) return;
    var li = t.closest("li");
    if (!li || !keyOf(li)) return;
    if (t.closest("button.star")) {
      ev.preventDefault();
      toggleMark(li);
      return;
    }
    if (t.closest("a.gear") || t.closest("a.cname")) return; // their links
    if (!plainClick(ev) && t.closest("a")) return; // a new tab
    if (keyOf(li).indexOf("p:") === 0 && !t.closest(".plabel")) return;
    activate(li, ev);
  });

  tree.addEventListener("keydown", function (ev) {
    var t = ev.target;
    if (t === qBox) {
      if (ev.key === "ArrowDown" && items().length) {
        ev.preventDefault();
        focusItem(items()[0]);
      }
      return;
    }
    var li = t.closest ? t.closest("li") : null;
    if (!li || !keyOf(li) || ev.altKey || ev.ctrlKey || ev.metaKey) return;
    var all = items(), i = all.indexOf(li), key = keyOf(li), branch = key.indexOf("b:") === 0;
    switch (ev.key) {
      case "ArrowDown":
        if (i < all.length - 1) focusItem(all[i + 1]);
        break;
      case "ArrowUp":
        if (i > 0) focusItem(all[i - 1]); else qBox.focus();
        break;
      case "Home":
        focusItem(all[0]);
        break;
      case "End":
        focusItem(all[all.length - 1]);
        break;
      case "ArrowRight":
        if (branch && !state.isOpen(li.dataset.id)) {
          focusTo = key;
          setOpen(li.dataset.id, true);
        } else {
          var first = li.querySelector('li[role="treeitem"]');
          if (first) focusItem(first);
        }
        break;
      case "ArrowLeft":
        if (branch && state.isOpen(li.dataset.id)) {
          focusTo = key;
          setOpen(li.dataset.id, false);
        } else {
          var up = li.parentNode && li.parentNode.closest ? li.parentNode.closest("li") : null;
          if (up) focusItem(up);
        }
        break;
      case "Enter":
        if (branch) focusTo = key;
        activate(li);
        break;
      case "b":
        if (key.indexOf("p:") === 0 && !li.dataset.system) toggleMark(li);
        break;
      default:
        return;
    }
    ev.preventDefault();
  });

  // --- The filter. ---
  function search() {
    var q = qBox.value.trim();
    query = q;
    if (q) focusTo = ""; // the tree is not on screen while filtering
    if (!q) {
      found = null;
      show(note, "");
      render();
      refreshTree();
      return;
    }
    getJSON("/api/tree?q=" + enc(q)).then(function (a) {
      if (q !== query) return; // a later one is on its way
      found = a;
      found.matches = found.matches || [];
      show(note, M.filterNote(found));
      render();
    }, function (e) {
      if (q === query && !gone) show(note, e.message);
    });
  }
  qBox.addEventListener("input", function () {
    clearTimeout(qTimer);
    qTimer = setTimeout(search, QUIET);
  });

  // --- Opening and closing: the button, Escape, a press outside. ---
  // On this page the Branches link is a button (Enter clicks a link; Space is added here).
  btn.setAttribute("role", "button");
  btn.setAttribute("aria-controls", "tree");
  btn.setAttribute("aria-expanded", "false");
  function toggleTree() { if (shown) closeTree(); else openTree(); }
  btn.addEventListener("click", function (ev) {
    ev.preventDefault();
    toggleTree();
  });
  btn.addEventListener("keydown", function (ev) {
    if (ev.key === " ") {
      ev.preventDefault();
      toggleTree();
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (shown && ev.key === "Escape") { // the focus goes back to the button if it was in the tree
      ev.preventDefault();
      closeTree();
    }
  });
  document.addEventListener("mousedown", function (ev) {
    if (shown && !tree.contains(ev.target) && !btn.contains(ev.target)) closeTree();
  });

  // The page given ?tree=ID opens the tree at once, along the branch's path.
  if (tree.getAttribute("data-show")) {
    var path = (tree.getAttribute("data-open") || "").split(" ").filter(Boolean);
    path.forEach(function (id) { state.set(id, true); });
    openTree(path[path.length - 1]);
  }
  refreshStrip(); // the page's tiles come without the units' answers
  stripTimer = setInterval(refreshStrip, POLL);

  return { openTree: openTree, closeTree: closeTree, refreshStrip: refreshStrip, open: openPort, loggedOut: toLogin };
})();
