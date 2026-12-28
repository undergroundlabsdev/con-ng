// SPDX-License-Identifier: GPL-2.0-only
// The Neighbours tab of Settings, Network: who was heard by LLDP and CDP on the Ethernet
// ports, and the settings for listening and sending. Loaded by console.js only where the unit
// offers it; it makes its tab itself, so that a unit without it has nothing of it. What the
// neighbours say comes from strangers: it is only ever put in as text.
// A unit with too little memory to listen offers "neighbours-send" instead: the settings for
// sending, and one sentence in place of the list.
"use strict";
(function () {
  var form = document.getElementById("net-form");
  if (!form) return;
  var root = form.querySelector("[data-tabs]"), socks = ["eth0", "eth1"], boxes = {}, filled = false;
  var listens = SLCUI.offered("neighbours"), off = {}; // off: what is said of listening, kept where it cannot be set

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }
  function add(to, kids) { kids.forEach(function (k) { to.appendChild(k); }); return to; }
  function tick(name, text) {
    var l = el("label", undefined, "check"), b = el("input");
    b.type = "checkbox";
    b.setAttribute("name", "neigh_" + name);
    boxes[name] = b;
    return add(l, [b, el("span", " " + text)]);
  }

  var pane = el("div");
  pane.dataset.pane = "neighbours";
  pane.id = "neighbours";
  pane.hidden = true;
  var state = el("p", "", "dim"), table = el("table", undefined, "users"), list = el("tbody"), head = el("tr");
  state.setAttribute("role", "status");
  ["Port", "Neighbour", "Its port", "VLAN", "Heard"].forEach(function (h) { head.appendChild(el("th", h)); });
  add(table, [add(el("thead"), [head]), list]);
  table.hidden = true;
  if (listens) add(pane, [
    el("p", "Switches and other devices that announce themselves on the unit's Ethernet ports by LLDP or CDP. " +
      "Anyone on the segment can send these, under any name: a hint for finding a cable, no proof of what is there.", "dim"),
    state, table]);
  else add(pane, [
    el("p", "There is no list of neighbours: this unit has too little memory to listen for them, so it only sends. " +
      "The switch's own list shows this unit once it sends by LLDP or CDP.", "dim")]);
  socks.forEach(function (s) {
    var f = el("fieldset");
    add(f, [el("legend", s)]);
    if (listens) add(f, [tick(s + "_listen", "Listen (sends nothing)")]);
    add(pane, [add(f, [tick(s + "_lldp", "Send LLDP"), tick(s + "_cdp", "Send CDP")])]);
  });
  add(pane, [
    el("p", "Sending tells everyone on that port's segment the unit's name and model, that it runs con-ng and is an end device, and the port's name, MAC address and own IP " +
      "addresses (the first IPv4 and IPv6, never the other port's), every " + (listens ? "30 seconds (LLDP) or 60 (CDP)" : "60 seconds") + ". That helps on a switch's neighbour list, and helps someone looking for a console server too. Off unless set.", "dim"),
    tick("version", "Send the exact software version too (for audits; it also tells which faults the unit may have)")]);

  function ago(s) { return s < 120 ? s + " s ago" : Math.floor(s / 60) + " min ago"; }
  function row(n) {
    var tr = el("tr"), name = add(el("td"), [el("div", n.name)]), port = el("td", n.port);
    name.title = (n.system ? n.system + "\n" : "") + "sent from " + (n.mac || "?");
    if (n.port_desc && n.port_desc !== n.port) port.title = n.port_desc;
    var more = [n.model || "", (n.addresses || []).join(", ")].filter(Boolean).join(" · ");
    if (more) name.appendChild(el("div", more, "dim"));
    return add(tr, [el("td", n.on), name, port, el("td", n.vlan ? String(n.vlan) : ""), el("td", n.protocol + ", " + ago(n.age))]);
  }
  function draw(d) {
    list.textContent = "";
    (d.neighbours || []).forEach(function (n) { list.appendChild(row(n)); });
    table.hidden = !(d.neighbours || []).length;
    var more = Object.keys(d.more || {}).map(function (p) { return p + " has more neighbours than are kept."; }).join(" ");
    state.textContent = d.why ? "Neighbours: " + d.why + "." : more || (table.hidden ? "No neighbour heard yet." : "");
  }
  async function look() {
    if (!listens) return;
    var d;
    try {
      var r = await fetch("/api/neighbours", { credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login"; return; }
      d = await r.json();
      if (!r.ok) d = { why: (d && d.error) || "refused" };
    } catch (e) { d = { why: "the unit did not answer" }; }
    draw(d);
  }
  function shown() { return !pane.hidden && pane.offsetParent !== null; }

  var button = el("button", "Neighbours");
  button.type = "button";
  button.dataset.tab = "neighbours";
  button.setAttribute("role", "tab");
  button.addEventListener("click", function () {
    root.showTab("neighbours");
    look();
  });
  root.querySelector(".tabbar").appendChild(button);
  root.appendChild(pane);
  if (listens) setInterval(function () { if (shown()) look(); }, 10000);

  SLCSettings.netPart({
    fill: function (c) {
      var n = c.neighbours || {};
      socks.forEach(function (s) {
        var p = n[s] || {};
        off[s] = !!p.off;
        if (listens) boxes[s + "_listen"].checked = !p.off;
        boxes[s + "_lldp"].checked = !!p.send_lldp;
        boxes[s + "_cdp"].checked = !!p.send_cdp;
      });
      boxes.version.checked = !!n.send_version;
      filled = true;
    },
    // Not filled yet: left out, and the unit keeps what it has.
    read: function (body) {
      if (!filled) return;
      body.neighbours = { send_version: boxes.version.checked };
      socks.forEach(function (s) {
        body.neighbours[s] = { off: listens ? !boxes[s + "_listen"].checked : off[s], send_lldp: boxes[s + "_lldp"].checked, send_cdp: boxes[s + "_cdp"].checked };
      });
    },
  });
})();
