/**
 * atur traffic relay — thin Google Apps Script hop.
 *
 * The script never looks at the URL or the page. It forwards one opaque
 * AES-GCM blob to your Cloudflare proxy Worker and returns the blob it gets
 * back. One base64 wrap, because Apps Script web apps only accept text.
 * No CacheService: tunnel bytes do not repeat, and a cache miss still costs
 * a UrlFetchApp quota unit.
 *
 * SETUP:
 * 1. script.google.com → New project → paste this as Code.gs
 * 2. Project Settings → Script Properties → CF_PROXY_URL
 *      = https://your-custom-domain/fetch
 * 3. Deploy → Web app → Execute as Me → Anyone
 * 4. atur-proxy relay setup apps-script --url 'https://script.google.com/macros/s/.../exec'
 */

function doPost(e) {
  try {
    const props = PropertiesService.getScriptProperties();
    const workerUrl = props.getProperty("CF_PROXY_URL");
    if (!workerUrl) return json_({ error: "CF_PROXY_URL not configured" });

    const body = JSON.parse(e.postData.contents);
    const dataB64 = body.d;
    if (!dataB64) return json_({ error: "bad request" });

    const response = UrlFetchApp.fetch(workerUrl, {
      method: "post",
      contentType: "application/octet-stream",
      payload: Utilities.base64Decode(dataB64),
      muteHttpExceptions: true,
      followRedirects: false,
    });

    const code = response.getResponseCode();
    if (code !== 200) return json_({ error: "upstream " + code });

    return json_({ d: Utilities.base64Encode(response.getContent()) });
  } catch (err) {
    return json_({ error: String(err) });
  }
}

function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(
    ContentService.MimeType.JSON,
  );
}
