/* Fallback: performance resource entries + fetch hook → background. */

(function () {
  function send(url, method, status, duration_ms) {
    try {
      chrome.runtime.sendMessage({
        type: "atur-resource",
        url,
        method: method || "GET",
        status,
        duration_ms,
      });
    } catch (_) {}
  }

  function sweep() {
    try {
      const entries = performance.getEntriesByType("resource");
      for (const e of entries) {
        if (!e.name || !/^https?:/i.test(e.name)) continue;
        send(e.name, "GET", undefined, Math.round(e.duration));
      }
    } catch (_) {}
  }

  const origFetch = window.fetch;
  if (typeof origFetch === "function") {
    window.fetch = function () {
      const args = arguments;
      const started = performance.now();
      let url = "";
      try {
        url = typeof args[0] === "string" ? args[0] : args[0] && args[0].url;
      } catch (_) {}
      return origFetch.apply(this, args).then((resp) => {
        send(url || resp.url, "GET", resp.status, Math.round(performance.now() - started));
        return resp;
      });
    };
  }

  setInterval(sweep, 2000);
  sweep();
})();
