// SPDX-License-Identifier: GPL-2.0-only
// The locked frame's one way out: a message port from con-ng's page. What draws the screen
// (made for a WebSocket) gets that port as one.
//
//   conngScreen.ready    a promise of {Socket, wasm, options, say, does, gather}, once the page has sent the port
//   Socket               stands in for WebSocket: one connection, already chosen by the page;
//                        the address given to it is not looked at
//   wasm                 the viewer's WebAssembly, an ArrayBuffer, or null
//   options              what the page says of the screen (view only, quality ...)
//   say(word, value)     tells the page: "here" (port.js itself, once it has
//                        the port), "ready", "size" {w, h}, "failed", "power",
//                        "exit" (the device ended it), "cipher" (an iLO wants its old encryption),
//                        and for RDP "over" (Windows ended it: its reason, a number),
//                        "redirected", "heavy", "notext" (it takes no text as keys);
//                        "stop" (port.js itself: Esc while text is typed)
//   does({word: f})      what the page's buttons do: {t: "do", word, value} calls f(value). What
//                        was asked before is done then
//   gather(f)            what f sends goes to the unit as one message
//
// While the page types a text ({t: "hold", on}, its words "text" between the two), the person's
// keys wait outside: f "hold" lets go of those that are held, and a new one is not heard.
"use strict";
(function (root) {
  var CONNECTING = 0, OPEN = 1, CLOSING = 2, CLOSED = 3;

  function start(win) {
    var port = null, socket = null, early = [], give, buttons = null, asked = [], held = false, gathered = null;
    var ready = new Promise(function (resolve) { give = resolve; });

    function press(word, value) {
      if (!buttons) asked.push([word, value]);
      else if (Object.prototype.hasOwnProperty.call(buttons, word)) buttons[word](value);
    }
    function does(what) { buttons = what; asked.splice(0).forEach(function (a) { press(a[0], a[1]); }); }
    win.addEventListener("keydown", function (e) { // before the viewer's own listeners
      if (!held) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      if (e.key === "Escape") say("stop");
    }, true);
    function gather(f) {
      gathered = [];
      try { f(); } finally {
        var all = gathered, n = 0;
        gathered = null;
        var one = new Uint8Array(all.reduce(function (sum, b) { return sum + b.byteLength; }, 0));
        all.forEach(function (b) { one.set(new Uint8Array(b), n); n += b.byteLength; });
        if (n) port.postMessage({ t: "data", d: one.buffer }, [one.buffer]);
      }
    }

    function heard(e) {
      if (e.data && e.data.t === "do") { press(e.data.word, e.data.value); return; }
      if (e.data && e.data.t === "hold") { if ((held = !!e.data.on)) press("hold"); return; }
      if (socket) socket._heard(e.data);
      else if (early) early.push(e.data); // the page's connection may be there before the socket is
    }

    win.addEventListener("message", function (e) {
      // Only the page around the frame, and only once: no other window, no second port.
      if (port || e.source !== win.parent || !e.data || e.data.t !== "port" || e.ports.length !== 1) return;
      port = e.ports[0];
      port.onmessage = heard;
      port.postMessage({ t: "say", word: "here" }); // so that the page knows at once that the frame was loaded
      give({ Socket: Socket, wasm: e.data.wasm || null, options: e.data.options || {}, say: say, does: does, gather: gather });
    });

    function say(word, value) { port.postMessage({ t: "say", word: word, value: value }); }

    class Socket extends EventTarget {
      constructor() {
        super();
        if (!port || socket) throw new Error("a screen has one connection");
        socket = this;
        this.url = "";
        this.protocol = "";
        this.extensions = "";
        this.binaryType = "blob";
        this.readyState = CONNECTING;
        this.bufferedAmount = 0;
        this.onopen = this.onmessage = this.onclose = this.onerror = null;
        this._queue = null;
        // as a WebSocket: nothing happens before whoever made it could set its listeners
        setTimeout(function () { var was = early; early = null; was.forEach(function (m) { socket._heard(m); }); }, 0);
      }
      _tell(ev) {
        var on = this["on" + ev.type];
        if (typeof on === "function") on.call(this, ev);
        this.dispatchEvent(ev);
      }
      _heard(m) {
        if (early) { early.push(m); return; }
        if (!m || this.readyState === CLOSED) return;
        if (m.t === "open" && this.readyState === CONNECTING) {
          this.readyState = OPEN;
          this._tell(new Event("open"));
        } else if (m.t === "data" && this.readyState === OPEN) {
          this._tell(new MessageEvent("message", { data: this.binaryType === "blob" ? new Blob([m.d]) : m.d }));
        } else if (m.t === "close") {
          this.readyState = CLOSED;
          this._tell(new CloseEvent("close", { code: m.code || 1006, reason: m.reason || "", wasClean: m.code === 1000 }));
        }
      }
      send(d) {
        if (this.readyState === CONNECTING) throw new DOMException("not open yet", "InvalidStateError");
        if (this.readyState !== OPEN) return;
        if (typeof d === "string") throw new TypeError("a screen's connection has bytes only");
        var self = this, isBlob = d instanceof Blob, n = isBlob ? d.size : d.byteLength;
        if (n === undefined) throw new TypeError("not bytes");
        // A copy, as WebSocket makes one: the caller may use its buffer again.
        var bytes = isBlob ? d.arrayBuffer() : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength).slice().buffer : d.slice(0);
        // A Blob is read later: what is sent after it waits, so that the order stays.
        if (!isBlob && !this._queue && gathered) { gathered.push(bytes); return; }
        if (!isBlob && !this._queue) { port.postMessage({ t: "data", d: bytes }, [bytes]); return; }
        this.bufferedAmount += n;
        var mine = this._queue = Promise.all([bytes, this._queue]).then(function (v) {
          self.bufferedAmount -= n;
          if (self._queue === mine) self._queue = null;
          if (self.readyState < CLOSED) port.postMessage({ t: "data", d: v[0] }, [v[0]]);
        });
      }
      close() {
        if (this.readyState >= CLOSING) return;
        this.readyState = CLOSING;
        Promise.resolve(this._queue).then(function () { port.postMessage({ t: "close" }); });
      }
    }
    [Socket, Socket.prototype].forEach(function (o) { Object.assign(o, { CONNECTING: CONNECTING, OPEN: OPEN, CLOSING: CLOSING, CLOSED: CLOSED }); });

    return { ready: ready };
  }

  if (typeof module !== "undefined" && module.exports) module.exports = { start: start };
  else {
    // WebRTC could send to any address, and Chrome does not know the policy's word
    // for it (webrtc 'block'). So it is gone before a viewer runs, and cannot be put back.
    ["RTCPeerConnection", "webkitRTCPeerConnection", "mozRTCPeerConnection"].forEach(function (n) {
      Object.defineProperty(root, n, { value: undefined, writable: false, configurable: false });
    });
    root.conngScreen = start(root);
  }
})(typeof self !== "undefined" ? self : this);
