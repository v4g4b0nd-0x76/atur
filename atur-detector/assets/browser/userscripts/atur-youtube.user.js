// ==UserScript==
// @name         atur YouTube ad prune
// @namespace    https://github.com/v4g4b0nd-0x76/atur
// @version      0.0.2
// @description  Prune Innertube ad scheduling fields (fallback when filter list scriptlets unavailable)
// @match        https://www.youtube.com/*
// @match        https://m.youtube.com/*
// @match        https://youtube.com/*
// @grant        none
// @run-at       document-start
// ==/UserScript==
(function () {
  "use strict";
  const KEYS = ["adPlacements", "playerAds", "adSlots", "adBreaks"];
  function prune(obj) {
    if (!obj || typeof obj !== "object") return obj;
    for (const k of KEYS) {
      if (k in obj) {
        try {
          delete obj[k];
        } catch (_) {}
      }
    }
    return obj;
  }
  const origParse = JSON.parse;
  JSON.parse = function () {
    const v = origParse.apply(this, arguments);
    try {
      if (v && typeof v === "object") prune(v);
      if (v && v.playerResponse) prune(v.playerResponse);
    } catch (_) {}
    return v;
  };
  try {
    if (window.ytInitialPlayerResponse) prune(window.ytInitialPlayerResponse);
  } catch (_) {}
})();
