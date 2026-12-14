// ==UserScript==
// @name         atur-tracker companion
// @namespace    atur
// @version      0.1.0
// @description  Fallback resource capture → atur scan ingest
// @match        *://*/*
// @grant        none
// ==/UserScript==

(function () {
  const INGEST = "{{INGEST_URL}}";
  const origin = location.origin;

  function post(ev) {
    try {
      fetch(INGEST, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.assign({ tabOrigin: origin }, ev)),
        mode: "cors",
        keepalive: true,
      }).catch(function () {});
    } catch (_) {}
  }

  function sweep() {
    try {
      var entries = performance.getEntriesByType("resource");
      for (var i = 0; i < entries.length; i++) {
        var e = entries[i];
        if (!e.name || !/^https?:/i.test(e.name)) continue;
        post({ url: e.name, method: "GET", duration_ms: Math.round(e.duration) });
      }
    } catch (_) {}
  }

  setInterval(sweep, 2500);
  sweep();
})();
