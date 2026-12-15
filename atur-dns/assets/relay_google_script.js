// Google Apps Script hop for atur-dns.
//
// Forwards AES-GCM encrypted DNS packets to your Cloudflare Worker.
// Never sees the domain — only an opaque HMAC tag for caching.
//
// SETUP:
// 1. script.google.com → New project → paste this as Code.gs
// 2. Project Settings → Script Properties → CF_WORKER_URL = https://your-worker.../
// 3. Deploy → New deployment → Web app
//      Execute as: Me
//      Who has access: Anyone
// 4. Copy the .../exec URL into atur [[dns.relays]] with transport = "apps_script"

const CACHE_TTL_SECONDS = 300;

function doPost(e) {
  try {
    const body = JSON.parse(e.postData.contents);
    const cacheKey = body.k;
    const dataB64 = body.data;
    if (!cacheKey || !dataB64) {
      return jsonResponse({ error: "bad request" });
    }

    const cache = CacheService.getScriptCache();
    const cached = cache.get(cacheKey);
    if (cached) {
      return jsonResponse({ data: cached });
    }

    const props = PropertiesService.getScriptProperties();
    const workerUrl = props.getProperty("CF_WORKER_URL");
    if (!workerUrl) {
      return jsonResponse({ error: "CF_WORKER_URL not configured" });
    }

    const bytes = Utilities.base64Decode(dataB64);
    const response = UrlFetchApp.fetch(workerUrl, {
      method: "post",
      contentType: "application/octet-stream",
      payload: bytes,
      muteHttpExceptions: true,
    });

    if (response.getResponseCode() !== 200) {
      return jsonResponse({
        error: "upstream error: " + response.getResponseCode(),
      });
    }

    const replyB64 = Utilities.base64Encode(response.getContent());
    cache.put(cacheKey, replyB64, CACHE_TTL_SECONDS);
    return jsonResponse({ data: replyB64 });
  } catch (err) {
    return jsonResponse({ error: String(err) });
  }
}

function jsonResponse(obj) {
  const output = ContentService.createTextOutput(JSON.stringify(obj));
  output.setMimeType(ContentService.MimeType.JSON);
  return output;
}
