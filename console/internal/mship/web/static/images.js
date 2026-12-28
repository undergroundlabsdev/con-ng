// SPDX-License-Identifier: GPL-2.0-only
// The page Images: the form's words go first, with the sizes of the files, then each file as the
// body of a request of its own.
"use strict";
(function () {
  const form = document.getElementById("imageform");
  if (!form) return;
  const state = document.getElementById("imagestate"), fail = document.getElementById("imageerror");
  const button = form.querySelector("button");
  let busy = false;

  function family() { return form.elements.family.value; }
  function shown() {
    for (const l of form.querySelectorAll("label[data-family]")) l.hidden = l.dataset.family !== family();
  }
  form.elements.family.addEventListener("change", shown);
  shown();

  function error(text) {
    fail.textContent = text || "";
    fail.hidden = !text;
  }

  async function send(path, init) {
    let r, body = null;
    try {
      r = await fetch(path, Object.assign({ method: "POST", credentials: "same-origin", cache: "no-store" }, init));
    } catch (e) {
      throw new Error("The connection broke off, or mothership ended it: is it the right file?");
    }
    if (r.status === 401) { location.assign("/login"); throw new Error("Not logged in."); }
    try { body = await r.json(); } catch (e) { /* said below */ }
    if (!r.ok) throw new Error(body && body.error || "HTTP " + r.status);
    return body;
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (busy) return;
    error("");
    const words = new URLSearchParams(), files = {};
    for (const [k, v] of new FormData(form)) if (typeof v === "string") words.append(k, v);
    for (const l of form.querySelectorAll("label[data-family]")) {
      if (l.dataset.family !== family()) continue;
      const i = l.querySelector("input"), f = i.files[0];
      if (!f) { error("Choose the file: " + l.textContent.trim() + "."); return; }
      files[i.name] = f;
      words.append(i.name, String(f.size));
    }
    busy = button.disabled = true;
    try {
      const up = await send("/images", { body: words });
      for (const kind of up.kinds) {
        state.textContent = "Sending the " + kind + ", " + (files[kind].size / 1048576).toFixed(1) + " MB. Leave this page open.";
        await send("/images/" + up.id + "/" + kind, { body: files[kind], headers: { "Content-Type": "application/octet-stream" } });
      }
      location.assign("/images");
    } catch (e) {
      state.textContent = "";
      error(e.message);
    } finally {
      busy = button.disabled = false;
      for (const n of ["password", "code"]) if (form.elements[n]) form.elements[n].value = "";
    }
  });
})();
