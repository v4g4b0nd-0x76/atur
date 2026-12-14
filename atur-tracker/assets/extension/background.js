/* atur-tracker companion — posts webRequest observations to local ingest. */

const DEFAULT_INGEST = "http://127.0.0.1:18765/ingest";

async function ingestUrl() {
  try {
    const r = await fetch(chrome.runtime.getURL("ingest.json"));
    if (r.ok) {
      const j = await r.json();
      if (j && j.ingestUrl) return j.ingestUrl;
    }
  } catch (_) {}
  try {
    const stored = await chrome.storage.local.get(["ingestUrl"]);
    if (stored.ingestUrl) return stored.ingestUrl;
  } catch (_) {}
  return DEFAULT_INGEST;
}

const tabOrigins = new Map();

chrome.tabs.onUpdated.addListener((tabId, _change, tab) => {
  if (tab && tab.url && /^https?:/i.test(tab.url)) {
    try {
      tabOrigins.set(tabId, new URL(tab.url).origin);
    } catch (_) {}
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabOrigins.delete(tabId);
});

function postEvent(ev) {
  ingestUrl()
    .then((url) =>
      fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(ev),
      })
    )
    .catch(() => {});
}

// Prove the companion is alive as soon as the service worker starts.
postEvent({
  url: "https://atur.local/companion-ready",
  method: "PING",
  status: 200,
  tabOrigin: "https://atur.local",
  tabId: -1,
});

if (chrome.webRequest && chrome.webRequest.onCompleted) {
  chrome.webRequest.onCompleted.addListener(
    (details) => {
      if (details.tabId < 0) return;
      const origin = tabOrigins.get(details.tabId) || null;
      postEvent({
        url: details.url,
        method: details.method,
        status: details.statusCode,
        tabOrigin: origin,
        tabId: details.tabId,
        type: details.type,
      });
    },
    { urls: ["<all_urls>"] }
  );
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "atur-resource") {
    const tabId = sender.tab ? sender.tab.id : -1;
    let origin = tabOrigins.get(tabId) || null;
    if (sender.tab && sender.tab.url) {
      try {
        origin = new URL(sender.tab.url).origin;
      } catch (_) {}
    }
    postEvent({
      url: msg.url,
      method: msg.method || "GET",
      status: msg.status,
      duration_ms: msg.duration_ms,
      tabOrigin: origin,
      tabId,
    });
    sendResponse({ ok: true });
  }
  return false;
});
