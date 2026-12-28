// SPDX-License-Identifier: GPL-2.0-only
// The RDP viewer itself, in a Worker of its own: a hostile Windows can make it compute for hours
// with a few hundred bytes, and in Firefox the page around the frame would stand still with it. So
// rdp.js, in the frame, ends this Worker when one call takes too long; its memory has a maximum
// of its own (tools/ironrdp/build.sh).
//
//   in    {t: "start", wasm, width, height, plain}
//         {t: "call", f, a: [...]}   a method of the viewer's (tools/ironrdp/src/lib.rs)
//   out   {t: "done", ...}   after each of them, once: what came of it, all in one message
//           out: [ArrayBuffer]  for the server      size: {w, h}       the desktop's
//           pointer: {w, h, x, y, d} or true or false (the browser's own, or none)
//           notext: true         the server takes no text as keys: this one was not sent
//           over: {why, reason}  ended: nothing comes after it
//           part: {x, y, w, h, d}  a part of the picture, and no other before {t: "drawn"} has
//                                  come for it
"use strict";
(function (root) {
  var CHUNK = 32768;               // of what goes to the server
  var MAX_OUT = 1 << 20;           // in one call: a viewer's answers are small
  var FULL = 200 << 20;            // of the 256 MB of memory

  // board has the desktop's points; the page gets one part of them at a time. No OffscreenCanvas:
  // in Firefox the screen stayed black after about one opening in 50, until something changed.
  function board() {
    var w = 0, h = 0, back = null, dirty = null, away = false;
    return {
      size: function (nw, nh) {
        w = nw; h = nh; dirty = back = null; // the old one's memory first
        back = new Uint8ClampedArray(w * h * 4);
      },
      draw: function (b, x, y, bw, bh) {
        if (x + bw > w || y + bh > h) return;
        for (var r = 0; r < bh; r++) back.set(b.subarray(r * bw * 4, (r + 1) * bw * 4), ((y + r) * w + x) * 4);
        dirty = !dirty ? [x, y, x + bw, y + bh] : [Math.min(dirty[0], x), Math.min(dirty[1], y), Math.max(dirty[2], x + bw), Math.max(dirty[3], y + bh)];
      },
      // part is what changed, if the page has drawn the last one
      part: function () {
        if (!dirty || away) return null;
        var d = dirty, p = { x: d[0], y: d[1], w: d[2] - d[0], h: d[3] - d[1] };
        var out = new Uint8ClampedArray(p.w * p.h * 4);
        for (var r = 0; r < p.h; r++) { var at = ((p.y + r) * w + p.x) * 4; out.set(back.subarray(at, at + p.w * 4), r * p.w * 4); }
        dirty = null;
        away = true;
        p.d = out.buffer;
        return p;
      },
      drawn: function () { away = false; }
    };
  }

  // make is the Worker's work: load gives the viewer's program, post sends to the frame.
  function make(load, post) {
    var viewer = null, memory = null, pic = null, over = false, now = null;
    function fresh() { return { out: [], n: 0, size: undefined, pointer: undefined, over: undefined }; }
    function end(why, reason) { if (!over) { over = true; now.over = { why: why, reason: reason || 0 }; } }
    var page = {
      send: function (b) {
        if ((now.n += b.length) > MAX_OUT) throw new Error("too many answers");
        var last = now.out[now.out.length - 1];
        if (!last || last.n + b.length > CHUNK) now.out.push(last = { n: 0, d: new Uint8Array(Math.max(CHUNK, b.length)) });
        last.d.set(b, last.n);
        last.n += b.length;
      },
      size: function (w, h) { pic.size(w, h); now.size = { w: w, h: h }; },
      draw: function (b, x, y, w, h) { pic.draw(b, x, y, w, h); },
      pointer: function (b, w, h, x, y) { now.pointer = w > 256 || h > 256 ? true : { w: w, h: h, x: x, y: y, d: b.slice().buffer }; },
      pointerPlain: function (on) { now.pointer = !!on; },
      loggedIn: function () {},
      ended: function (why, reason, text) { if (text) console.error("the RDP viewer:", text); end(why, reason); }
    };
    function done() {
      var m = { t: "done" }, give = [];
      m.out = now.out.map(function (o) { var b = o.d.buffer.slice(0, o.n); give.push(b); return b; });
      if (now.size) m.size = now.size;
      if (now.pointer !== undefined) { m.pointer = now.pointer; if (now.pointer.d) give.push(now.pointer.d); }
      if (now.notext) m.notext = true;
      if (now.over) m.over = now.over;
      var p = pic && pic.part();
      if (p) { m.part = p; give.push(p.d); }
      post(m, give);
    }
    return async function (m) {
      if (m.t === "drawn") { // no call: there is a message only if there is more to draw
        pic.drawn();
        var p = pic.part();
        if (p) post({ t: "more", part: p }, [p.d]);
        return;
      }
      if (over) return;
      now = fresh();
      try {
        if (m.t === "start") {
          pic = board();
          var v = await load(m.wasm);
          memory = v.memory;
          viewer = new v.Rdp(page, m.width, m.height, m.plain);
        } else if (viewer[m.f].apply(viewer, m.a) === false && m.f === "text") now.notext = true;
      } catch (e) { // a trap: the viewer's memory is not to be trusted any more
        console.error("the RDP viewer stopped:", e);
        now.out = [];
        end(memory && memory.buffer.byteLength > FULL || /too many/.test(e.message) ? "heavy" : "broken");
      }
      done();
    };
  }

  if (typeof module !== "undefined" && module.exports) module.exports = { board: board, make: make };
  else {
    var f = make(async function (wasm) {
      var x = await wasm_bindgen({ module_or_path: wasm }); // con-ng-rdp.js; "let", so not root's
      return { memory: x.memory, Rdp: wasm_bindgen.Rdp };
    }, function (m, give) { root.postMessage(m, give); });
    var turn = Promise.resolve(); // what comes while the viewer is being started waits
    root.onmessage = function (e) { turn = turn.then(function () { return f(e.data); }); };
  }
})(typeof self !== "undefined" ? self : this);
