// ==UserScript==
// @name         atur Spotify telemetry mute
// @namespace    https://github.com/v4g4b0nd-0x76/atur
// @version      0.0.2
// @description  Block known Spotify ad/telemetry endpoints from fetch/XHR (web player)
// @match        https://open.spotify.com/*
// @grant        none
// @run-at       document-start
// ==/UserScript==
(function () {
  "use strict";
  const BLOCK = [/adeventtracker\.spotify\.com/i, /\/ads\//i, /pagead/i];
  function blocked(url) {
    return BLOCK.some((re) => re.test(String(url)));
  }
  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    const url = typeof input === "string" ? input : input && input.url;
    if (url && blocked(url)) {
      return Promise.resolve(new Response("{}", { status: 200 }));
    }
    return origFetch.apply(this, arguments);
  };
  const XO = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__atur_block = blocked(url);
    return XO.apply(this, arguments);
  };
  const XS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function () {
    if (this.__atur_block) {
      return;
    }
    return XS.apply(this, arguments);
  };
})();
