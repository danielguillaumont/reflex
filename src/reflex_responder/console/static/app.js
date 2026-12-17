// Arc, the console (BUILD_PLAN 24). Reads one bundle and draws it. Text is only ever set with
// textContent: the bundle holds log text an attacker can write.
"use strict";
(function () {
  function load() {
    var inline = document.getElementById("bundle");
    if (inline) return Promise.resolve(JSON.parse(inline.textContent));
    return fetch("bundle.json", { credentials: "same-origin", cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error("bundle: " + r.status);
      return r.json();
    });
  }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  load().then(function (b) {
    var app = document.getElementById("app");
    app.replaceChildren(el("h1", null, b.title));
  }).catch(function (e) {
    document.getElementById("app").replaceChildren(el("p", "loading", String(e)));
  });
})();
